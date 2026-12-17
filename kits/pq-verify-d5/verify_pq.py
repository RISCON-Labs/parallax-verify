#!/usr/bin/env python3
"""D5 Flagship IRC Kit: pq-verify (ISO C11 + Go Dual NIST PQC ACVP Verifier, v3).

Closes all Turn 12 findings (P12-H1, P12-H2, P12-M1..M3, P12-L1, P2-01..04):
- Materializes the pinned git commit via `git -c core.hooksPath=/dev/null archive <pin>` into
  a fresh disposable snapshot (rejecting symlinks & verifying exact 31-file tree SHA-256) and
  builds BOTH C11 and Go exclusively from that immutable snapshot — never from the working tree.
- Zero code imported from the repository under test: embeds an independently auditable raw
  NIST ACVP JSON -> CLI-protocol command & expected-output builder directly in this verifier.
- Hermetic allowlisted build environment (`GOWORK=off`, `GOENV=off`, `GOPROXY=off`,
  `GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly`, isolated `GOCACHE`/`GOPATH`/`HOME`/`TMPDIR`,
  cleared `CFLAGS`/`MAKEFLAGS`).
- Unified deadline budget propagated across stages; OSError/TimeoutExpired caught cleanly.
- Computed (non-hardcoded) receipt booleans; `kem_decap_expected_implicit_reject_shake256_hex`.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime, timezone

KIT_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_SOURCE = KIT_DIR / "source/pq-verify"
RELEASE_ID = "pq-verify-d5-v9"
POLICY_ID = "PARALLAX-M0-v9"
BUDGET_S = {"quick": 210, "full": 1350}
DEFAULT_MAX_REPO_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_REPO_ENTRIES = 2000
DEFAULT_MAX_REPO_DEPTH = 16
COPY_CHUNK_BYTES = 65536


class VerificationError(Exception):
    def __init__(self, code: str, detail: str = "", exit_code: int = 1) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.exit_code = exit_code


def redact_err(msg: str) -> str:
    msg = re.sub(r"/(Users|Volumes|opt|private|var|tmp|etc|usr)/[^\n:'\"]+", "<REDACTED_PATH>", msg)
    return msg[:220]


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def remaining_timeout(deadline: float, stage: str, cap: float) -> float:
    rem = deadline - time.monotonic()
    if rem <= 1.0:
        raise VerificationError("EXECUTION_BUDGET_EXCEEDED", stage, exit_code=2)
    return min(cap, rem)


def run_cmd(cmd: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None,
            input_text: str | None = None, timeout_s: float = 30.0, binary_stdout: bool = False, stage: str = "cmd"):
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=env,
            input=input_text,
            text=not binary_stdout,
            capture_output=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        raise VerificationError("SUBPROCESS_TIMEOUT", f"{stage}:{cmd[0]}", exit_code=2) from exc
    except OSError as exc:
        raise VerificationError("SUBPROCESS_UNAVAILABLE", f"{stage}:{cmd[0]}:{exc}", exit_code=2) from exc


ALLOWED_GIT_CONFIG_KEYS = {
    "core.repositoryformatversion",
    "core.filemode",
    "core.bare",
    "core.logallrefupdates",
    "core.ignorecase",
    "core.precomposeunicode",
    "core.autocrlf",
    "core.symlinks",
    "extensions.objectformat",
    "remote.origin.url",
    "remote.origin.fetch",
    "branch.main.remote",
    "branch.main.merge",
}


def minimal_env(work_dir: pathlib.Path) -> dict[str, str]:
    h = work_dir / "home"
    t = work_dir / "tmp"
    h.mkdir(parents=True, exist_ok=True)
    t.mkdir(parents=True, exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"),
        "HOME": str(h),
        "TMPDIR": str(t),
        "LC_ALL": "C",
        "LANG": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }


def inspect_untrusted_git_dir_pure_python(repo_dir: pathlib.Path) -> None:
    """Strictly inspect .git metadata in pure Python BEFORE executing ANY git binary.
    Rejects .git/commondir, .git/config.worktree, .git/objects/info/alternates, .git/info/attributes,
    nested .git entries, symlinks, and any local config key outside ALLOWED_GIT_CONFIG_KEYS."""
    git_dir = repo_dir / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise VerificationError("GIT_DIR_INVALID_OR_SYMLINK")
    for sub_rel in ("info", "objects", "objects/info", "hooks"):
        sp = git_dir / sub_rel
        if sp.is_symlink():
            raise VerificationError("GIT_SUBDIR_SYMLINK_FORBIDDEN", sub_rel)
    for forbidden_rel in ("commondir", "config.worktree", "objects/info/alternates", "info/attributes"):
        fp = git_dir / forbidden_rel
        if fp.exists() or fp.is_symlink():
            raise VerificationError("GIT_INDIRECTION_OR_ATTRIBUTES_FORBIDDEN", forbidden_rel)
    # Reject any nested .git file/dir inside repo_dir (submodule/gitlink config bypass prevention)
    for item in repo_dir.rglob(".git"):
        if item != git_dir:
            raise VerificationError("NESTED_GIT_FORBIDDEN", item.relative_to(repo_dir).as_posix())
    cfg_path = git_dir / "config"
    if cfg_path.is_symlink() or not cfg_path.is_file():
        raise VerificationError("GIT_CONFIG_MISSING_OR_SYMLINK")
    section = ""
    for raw_ln in cfg_path.read_text(encoding="utf-8", errors="strict").splitlines():
        ln = raw_ln.split("#", 1)[0].split(";", 1)[0].strip()
        if not ln:
            continue
        if ln.startswith("[") and ln.endswith("]"):
            inner = ln[1:-1].strip()
            m = re.fullmatch(r'([A-Za-z0-9.-]+)(?:\s+"([^"]+)")?', inner)
            if not m:
                raise VerificationError("GIT_CONFIG_UNEXPECTED_SECTION", inner)
            sec = m.group(1).lower()
            sub = m.group(2)
            section = f"{sec}.{sub}" if sub is not None else sec
            continue
        if "=" not in ln:
            raise VerificationError("GIT_CONFIG_UNEXPECTED_LINE", ln[:40])
        k = ln.split("=", 1)[0].strip().lower()
        full_key = f"{section}.{k}" if section else k
        if full_key not in ALLOWED_GIT_CONFIG_KEYS:
            raise VerificationError("GIT_CONFIG_FORBIDDEN_KEY", full_key)


def _check_copy_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise VerificationError("DEADLINE_EXCEEDED", "repo_copy")


def _copy_dir_fd_nofollow(src_fd: int, dst_dir: pathlib.Path, rel_prefix: str, depth: int, budget: dict) -> None:
    """Descriptor-relative O_NOFOLLOW recursive copy with deadline, byte, entry, and depth ceilings (P16-M1 / P16-L1 / P17-M1)."""
    try:
        if depth > budget["max_depth"]:
            raise VerificationError("SOURCE_REPO_DEPTH_LIMIT_EXCEEDED", f"{rel_prefix}: depth={depth}>{budget['max_depth']}")
        _check_copy_deadline(budget["deadline"])
        try:
            scandir_ctx = os.scandir(src_fd)
        except OSError as exc:
            raise VerificationError("SOURCE_REPO_ACQUISITION_ERROR", f"{rel_prefix or '.'}: {exc}") from exc

        try:
            with scandir_ctx as it:
                for entry in it:
                    name = entry.name
                    if name in (".", ".."):
                        continue
                    _check_copy_deadline(budget["deadline"])
                    budget["entries"] += 1
                    if budget["entries"] > budget["max_entries"]:
                        raise VerificationError(
                            "SOURCE_REPO_ENTRY_LIMIT_EXCEEDED",
                            f"entries={budget['entries']}>{budget['max_entries']}",
                        )
                    rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    try:
                        child_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=src_fd)
                    except OSError as exc:
                        if exc.errno == errno.ELOOP:
                            raise VerificationError("SOURCE_REPO_SYMLINK_FORBIDDEN", rel) from exc
                        raise VerificationError("SOURCE_REPO_ACQUISITION_ERROR", f"{rel}: {exc}") from exc

                    try:
                        st = os.fstat(child_fd)
                    except OSError as exc:
                        os.close(child_fd)
                        raise VerificationError("SOURCE_REPO_ACQUISITION_ERROR", f"{rel}: {exc}") from exc

                    if stat.S_ISDIR(st.st_mode):
                        dst_sub = dst_dir / name
                        try:
                            os.mkdir(dst_sub, 0o700)
                        except OSError as exc:
                            os.close(child_fd)
                            raise VerificationError("SOURCE_REPO_ACQUISITION_ERROR", f"{rel}: {exc}") from exc
                        _copy_dir_fd_nofollow(child_fd, dst_sub, rel, depth + 1, budget)  # callee owns and closes child_fd
                    elif stat.S_ISREG(st.st_mode):
                        dst_f = dst_dir / name
                        try:
                            with os.fdopen(child_fd, "rb") as src_fh:
                                dst_fd = os.open(str(dst_f), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                                with os.fdopen(dst_fd, "wb") as dst_fh:
                                    while True:
                                        _check_copy_deadline(budget["deadline"])
                                        chunk = src_fh.read(COPY_CHUNK_BYTES)
                                        if not chunk:
                                            break
                                        budget["bytes"] += len(chunk)
                                        if budget["bytes"] > budget["max_bytes"]:
                                            raise VerificationError(
                                                "SOURCE_REPO_BYTE_LIMIT_EXCEEDED",
                                                f"{rel}: bytes={budget['bytes']}>{budget['max_bytes']}",
                                            )
                                        dst_fh.write(chunk)
                                    os.fchmod(dst_fh.fileno(), (st.st_mode & 0o777) | 0o200)
                        except OSError as exc:
                            raise VerificationError("SOURCE_REPO_ACQUISITION_ERROR", f"{rel}: {exc}") from exc
                    else:
                        os.close(child_fd)
                        raise VerificationError("SOURCE_REPO_SPECIAL_FILE_FORBIDDEN", rel)
        except OSError as exc:
            raise VerificationError("SOURCE_REPO_ACQUISITION_ERROR", f"{rel_prefix or '.'}: {exc}") from exc
    finally:
        os.close(src_fd)


def copy_repo_to_private_snapshot(
    src_repo: pathlib.Path,
    dst_repo: pathlib.Path,
    deadline: float | None = None,
    max_bytes: int = DEFAULT_MAX_REPO_BYTES,
    max_entries: int = DEFAULT_MAX_REPO_ENTRIES,
    max_depth: int = DEFAULT_MAX_REPO_DEPTH,
) -> None:
    """Copy an untrusted source repository into an explicit 0700 private snapshot via descriptor-relative
    O_NOFOLLOW operations with strict deadline, byte, entry, and depth ceilings (P15-H1 / P16-M1 / P16-L1 / P17-M1)."""
    _check_copy_deadline(deadline)
    try:
        parent_st = os.stat(dst_repo.parent)
    except OSError as exc:
        raise VerificationError("PRIVATE_PARENT_INVALID", str(exc)) from exc
    if (parent_st.st_mode & 0o077) != 0:
        raise VerificationError("PRIVATE_PARENT_PERMS_TOO_OPEN", oct(parent_st.st_mode & 0o777))

    if src_repo.is_symlink() or src_repo.parent.is_symlink():
        raise VerificationError("SOURCE_REPO_SYMLINK_FORBIDDEN", src_repo.name)

    try:
        p_fd = os.open(str(src_repo.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise VerificationError("SOURCE_REPO_SYMLINK_FORBIDDEN", src_repo.parent.name) from exc
        raise VerificationError(
            "SOURCE_SNAPSHOT_MISSING",
            f"Parent directory invalid ({exc}); run fetch_source.sh or pass --source-dir",
            exit_code=2,
        ) from exc

    try:
        try:
            root_fd = os.open(src_repo.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=p_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise VerificationError("SOURCE_REPO_SYMLINK_FORBIDDEN", src_repo.name) from exc
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                raise VerificationError(
                    "SOURCE_SNAPSHOT_MISSING",
                    "Run fetch_source.sh or pass --source-dir pointing to pinned RISCON-Labs/pq-verify clone",
                    exit_code=2,
                ) from exc
            raise VerificationError("SOURCE_REPO_ACQUISITION_ERROR", str(exc)) from exc
    finally:
        os.close(p_fd)

    try:
        os.mkdir(dst_repo, 0o700)
    except OSError as exc:
        os.close(root_fd)
        raise VerificationError("PRIVATE_SNAPSHOT_CREATE_ERROR", str(exc)) from exc

    budget = {
        "bytes": 0,
        "entries": 0,
        "max_bytes": max_bytes,
        "max_entries": max_entries,
        "max_depth": max_depth,
        "deadline": deadline,
    }
    _copy_dir_fd_nofollow(root_fd, dst_repo, "", 0, budget)
    _check_copy_deadline(deadline)


def checked_git(repo_dir: pathlib.Path, env: dict[str, str], deadline: float, *args: str, binary_stdout: bool = False):
    res = run_cmd(
        [
            "git",
            "-c", "core.hooksPath=/dev/null",
            "-c", "core.fsmonitor=false",
            "-c", "core.autocrlf=false",
            "-c", "core.attributesFile=/dev/null",
            "-C", str(repo_dir),
            *args,
        ],
        cwd=repo_dir,
        env=env,
        timeout_s=remaining_timeout(deadline, "git", 30.0),
        binary_stdout=binary_stdout,
        stage="git",
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace") if binary_stdout else res.stderr
        raise VerificationError("GIT_COMMAND_FAILED", f"git {' '.join(args)}: {err.strip()}")
    return res.stdout if binary_stdout else res.stdout.strip()


def hash_snapshot_tree_on_disk(snap_dir: pathlib.Path) -> tuple[int, str]:
    records: list[str] = []
    for fp in sorted(snap_dir.rglob("*")):
        if fp.is_symlink():
            raise VerificationError("SNAPSHOT_SYMLINK_FORBIDDEN", fp.name)
        if not fp.is_file():
            continue
        rel = fp.relative_to(snap_dir).as_posix()
        if rel.startswith(("c11/", "go/", "vectors/")):
            data = fp.read_bytes()
            records.append(f"{rel}\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\n")
    records.sort()
    return len(records), hashlib.sha256("".join(records).encode("utf-8")).hexdigest()


def materialize_and_verify_snapshot(repo_dir: pathlib.Path, expected: dict, snap_dir: pathlib.Path, env: dict[str, str], deadline: float, private_parent: pathlib.Path) -> dict:
    # Copy untrusted repo into an explicit 0700 private snapshot with strict deadline & resource ceilings (P15-H1 / P16-M1 / P17-M1)
    repo_copy = private_parent / "repo_private_copy"
    copy_repo_to_private_snapshot(repo_dir, repo_copy, deadline=deadline)

    # Inspect private .git metadata in pure Python BEFORE executing ANY git binary
    inspect_untrusted_git_dir_pure_python(repo_copy)

    repo_resolved = repo_copy.resolve()
    git_dir_resolved = (repo_resolved / ".git").resolve()
    git_env = {
        **env,
        "GIT_DIR": str(git_dir_resolved),
        "GIT_WORK_TREE": str(repo_resolved),
        "GIT_CEILING_DIRECTORIES": str(private_parent.resolve()),
        "GIT_OPTIONAL_LOCKS": "0",
    }

    actual_git_dir = pathlib.Path(checked_git(repo_resolved, git_env, deadline, "rev-parse", "--absolute-git-dir")).resolve()
    if actual_git_dir != git_dir_resolved:
        raise VerificationError("GIT_DIR_BINDING_MISMATCH")

    toplevel = pathlib.Path(checked_git(repo_resolved, git_env, deadline, "rev-parse", "--show-toplevel")).resolve()
    if toplevel != repo_resolved:
        raise VerificationError("GIT_TOPLEVEL_MISMATCH")

    commit_sha = checked_git(repo_resolved, git_env, deadline, "rev-parse", "HEAD")
    commit_ok = commit_sha == expected["expected_repo_commit"]
    if not commit_ok:
        raise VerificationError("WRONG_SOURCE_COMMIT", f"got={commit_sha}")

    dirty = checked_git(repo_resolved, git_env, deadline, "status", "--porcelain", "--ignored", "--ignore-submodules=all")
    ls_flags = checked_git(repo_resolved, git_env, deadline, "ls-files", "-v")
    non_normal_flags = [ln for ln in ls_flags.splitlines() if ln and not ln.startswith("H ")]
    tree_clean = (not dirty) and (not non_normal_flags)
    if not tree_clean:
        raise VerificationError("DIRTY_OR_FLAGGED_SOURCE_TREE", (dirty.splitlines()[:1] + non_normal_flags[:1])[0])

    # Materialize immutable snapshot strictly from private git object database via `git archive`
    raw_tar = checked_git(repo_resolved, git_env, deadline, "archive", "--format=tar", commit_sha, binary_stdout=True)
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for m in tf.getmembers():
            if m.issym() or m.islnk():
                raise VerificationError("ARCHIVE_SYMLINK_FORBIDDEN", m.name)
            rel = pathlib.PurePosixPath(m.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise VerificationError("ARCHIVE_PATH_ESCAPE", m.name)
            if not m.isfile():
                continue
            if not m.name.startswith(("c11/", "go/", "vectors/")):
                continue
            dest = snap_dir / m.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(tf.extractfile(m).read())

    # Re-hash extracted snapshot tree directly on disk immediately before parsing & building (P13-M1)
    disk_count, tree_sha = hash_snapshot_tree_on_disk(snap_dir)
    archive_ok = (
        disk_count == expected["expected_archive_file_count"]
        and tree_sha == expected["expected_archive_tree_sha256"]
    )
    if not archive_ok:
        raise VerificationError("ARCHIVE_TREE_DIGEST_MISMATCH", f"files={disk_count} sha={tree_sha}")

    # Verify exact 8 NIST vector files inside the immutable snapshot BEFORE any parsing or building
    vdir = snap_dir / "vectors"
    pinned_vecs = expected["pinned_vectors"]
    actual_entries = [p for p in vdir.iterdir() if not p.name.startswith(".")]
    for p in actual_entries:
        if p.is_symlink() or not p.is_file():
            raise VerificationError("VECTOR_INVALID_TYPE", p.name)
    allowed_set = set(pinned_vecs.keys()) | {"MANIFEST.json"}
    if set(p.name for p in actual_entries) != allowed_set or len(pinned_vecs) != 8:
        raise VerificationError("VECTOR_SET_MISMATCH", f"found={len(actual_entries)}")

    input_hashes: dict[str, str] = {"archive_tree_sha256": tree_sha}
    indep_counts = {"FIPS203": 0, "FIPS204": 0, "FIPS205": 0}
    for fname, meta in sorted(pinned_vecs.items()):
        fp = vdir / fname
        if fp.stat().st_size != meta["bytes"]:
            raise VerificationError("VECTOR_SIZE_MISMATCH", fname)
        act_sha = sha256_file(fp)
        input_hashes[f"vectors/{fname}"] = act_sha
        if act_sha != meta["sha256"]:
            raise VerificationError("VECTOR_SHA256_MISMATCH", fname)
        doc = json.loads(fp.read_text(encoding="utf-8"))
        tc_count = sum(len(g.get("tests", [])) for g in doc.get("testGroups", []))
        if tc_count != meta["tests"]:
            raise VerificationError("INDEPENDENT_JSON_TEST_COUNT_MISMATCH", f"{fname}: {tc_count}!={meta['tests']}")
        indep_counts[meta["standard"]] += tc_count

    exp_c = expected["expected_counts"]
    manifest_ok = (
        len(pinned_vecs) == 8
        and indep_counts["FIPS203"] == exp_c["ml_kem_vectors"]
        and indep_counts["FIPS204"] == exp_c["ml_dsa_vectors"]
        and indep_counts["FIPS205"] == exp_c["slh_dsa_vectors"]
    )
    if not manifest_ok:
        raise VerificationError("INDEPENDENT_STANDARD_COUNT_MISMATCH", str(indep_counts))

    return {
        "commit_sha": commit_sha,
        "git_commit_pinned_ok": commit_ok,
        "git_tree_clean": tree_clean,
        "archive_tree_sha256": tree_sha,
        "archive_file_count": disk_count,
        "manifest_pinned_ok": manifest_ok,
        "vector_manifest_files": len(pinned_vecs),
        "input_sha256": input_hashes,
        "independent_json_counts": indep_counts,
    }


def _hex_or_dash(h: str | None) -> str:
    return "-" if not h else h.lower()


def build_acvp_commands_independent(vectors_dir: pathlib.Path) -> tuple[list[str], list[tuple[str, int, str]]]:
    """Independently derive (CLI command, (suite, tcId, expected_output)) directly from raw NIST ACVP JSONs.
    Zero Python code imported from the repository under test.
    """
    cmds: list[str] = []
    exps: list[tuple[str, int, str]] = []

    # FIPS 203: ML-KEM keyGen
    d = json.loads((vectors_dir / "ML-KEM-keyGen-FIPS203.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            cmds.append(f"KEM_KEYGEN {ps} {t['d'].lower()} {t['z'].lower()}")
            exps.append(("ML-KEM-keyGen", t["tcId"], f"OK {t['ek'].lower()} {t['dk'].lower()}"))

    # FIPS 203: ML-KEM encapDecap
    d = json.loads((vectors_dir / "ML-KEM-encapDecap-FIPS203.json").read_bytes())
    for g in d["testGroups"]:
        ps, fn = g["parameterSet"], g["function"]
        for t in g["tests"]:
            if fn == "encapsulation":
                cmds.append(f"KEM_ENCAP {ps} {t['ek'].lower()} {t['m'].lower()}")
                exps.append(("ML-KEM-encap", t["tcId"], f"OK {t['c'].lower()} {t['k'].lower()}"))
            elif fn == "decapsulation":
                cmds.append(f"KEM_DECAP {ps} {t['dk'].lower()} {t['c'].lower()}")
                exps.append(("ML-KEM-decap", t["tcId"], f"OK {t['k'].lower()}"))
            elif fn == "encapsulationKeyCheck":
                cmds.append(f"KEM_EK_CHECK {ps} {t['ek'].lower()}")
                exps.append(("ML-KEM-ekCheck", t["tcId"], "PASS" if t["testPassed"] else "FAIL"))
            elif fn == "decapsulationKeyCheck":
                cmds.append(f"KEM_DK_CHECK {ps} {t['dk'].lower()}")
                exps.append(("ML-KEM-dkCheck", t["tcId"], "PASS" if t["testPassed"] else "FAIL"))
            else:
                raise VerificationError("UNKNOWN_MLKEM_FUNCTION", fn)

    # FIPS 204: ML-DSA keyGen
    d = json.loads((vectors_dir / "ML-DSA-keyGen-FIPS204.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            cmds.append(f"DSA_KEYGEN {ps} {t['seed'].lower()}")
            exps.append(("ML-DSA-keyGen", t["tcId"], f"OK {t['pk'].lower()} {t['sk'].lower()}"))

    # FIPS 204: ML-DSA sigGen
    d = json.loads((vectors_dir / "ML-DSA-sigGen-FIPS204.json").read_bytes())
    for g in d["testGroups"]:
        ps, iface = g["parameterSet"], g["signatureInterface"]
        ext_mu = g.get("externalMu", False) is True or str(g.get("externalMu")) == "True"
        prehash = g.get("preHash", "none")
        m = "internal_mu" if (iface == "internal" and ext_mu) else ("internal" if iface == "internal" else ("prehash" if prehash == "preHash" else "pure"))
        for t in g["tests"]:
            halg = t.get("hashAlg", "none") or "none"
            msg_h = _hex_or_dash(t["mu"] if m == "internal_mu" else t["message"])
            cmds.append(f"DSA_SIGN {ps} {m} {halg} {t['sk'].lower()} {msg_h} {_hex_or_dash(t.get('context'))} {_hex_or_dash(t.get('rnd'))}")
            exps.append(("ML-DSA-sigGen", t["tcId"], f"OK {t['signature'].lower()}"))

    # FIPS 204: ML-DSA sigVer
    d = json.loads((vectors_dir / "ML-DSA-sigVer-FIPS204.json").read_bytes())
    for g in d["testGroups"]:
        ps, iface = g["parameterSet"], g["signatureInterface"]
        ext_mu = g.get("externalMu", False) is True or str(g.get("externalMu")) == "True"
        prehash = g.get("preHash", "none")
        m = "internal_mu" if (iface == "internal" and ext_mu) else ("internal" if iface == "internal" else ("prehash" if prehash == "preHash" else "pure"))
        for t in g["tests"]:
            halg = t.get("hashAlg", "none") or "none"
            msg_h = _hex_or_dash(t["mu"] if m == "internal_mu" else t["message"])
            cmds.append(f"DSA_VERIFY {ps} {m} {halg} {t['pk'].lower()} {msg_h} {_hex_or_dash(t.get('context'))} {t['signature'].lower()}")
            exps.append(("ML-DSA-sigVer", t["tcId"], "PASS" if t["testPassed"] else "FAIL"))

    # FIPS 205: SLH-DSA keyGen / sigGen / sigVer
    d = json.loads((vectors_dir / "SLH-DSA-keyGen-FIPS205.json").read_bytes())
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        for t in g["tests"]:
            cmds.append(f"SLH_KEYGEN {ps} {t['skSeed'].lower()} {t['skPrf'].lower()} {t['pkSeed'].lower()}")
            exps.append(("SLH-DSA-keyGen", t["tcId"], f"OK {t['pk'].lower()} {t['sk'].lower()}"))

    for fname, verb, suite, is_ver in (
        ("SLH-DSA-sigGen-FIPS205.json", "SLH_SIGN", "SLH-DSA-sigGen", False),
        ("SLH-DSA-sigVer-FIPS205.json", "SLH_VERIFY", "SLH-DSA-sigVer", True),
    ):
        d = json.loads((vectors_dir / fname).read_bytes())
        for g in d["testGroups"]:
            ps, iface = g["parameterSet"], g["signatureInterface"]
            prehash = g.get("preHash", "none")
            m = "internal" if iface == "internal" else ("prehash" if prehash == "preHash" else "pure")
            for t in g["tests"]:
                halg = t.get("hashAlg", "none") or "none"
                if is_ver:
                    cmds.append(f"{verb} {ps} {m} {halg} {t['pk'].lower()} {_hex_or_dash(t['message'])} {_hex_or_dash(t.get('context'))} {t['signature'].lower()}")
                    exps.append((suite, t["tcId"], "PASS" if t["testPassed"] else "FAIL"))
                else:
                    cmds.append(f"{verb} {ps} {m} {halg} {t['sk'].lower()} {_hex_or_dash(t['message'])} {_hex_or_dash(t.get('context'))} {_hex_or_dash(t.get('additionalRandomness'))}")
                    exps.append((suite, t["tcId"], f"OK {t['signature'].lower()}"))

    return cmds, exps


def clean_build_binaries(snap_dir: pathlib.Path, work_dir: pathlib.Path, base_env: dict[str, str], expected_tree_sha: str, deadline: float) -> tuple[pathlib.Path, pathlib.Path, dict]:
    for tool in ("make", "cc", "go"):
        if shutil.which(tool, path=base_env["PATH"]) is None:
            raise VerificationError("TOOLCHAIN_MISSING", tool, exit_code=2)

    # Re-verify snapshot tree on disk immediately prior to invoking compilers
    _, prebuild_sha = hash_snapshot_tree_on_disk(snap_dir)
    if prebuild_sha != expected_tree_sha:
        raise VerificationError("SNAPSHOT_MUTATED_BEFORE_BUILD")

    gocache = work_dir / "gocache"
    gopath = work_dir / "gopath"
    gocache.mkdir(parents=True, exist_ok=True)
    gopath.mkdir(parents=True, exist_ok=True)

    # Construct controlled offline Go env BEFORE invoking `go version` (P14-M1)
    go_env = {
        **base_env,
        "GOCACHE": str(gocache),
        "GOPATH": str(gopath),
        "GOTOOLCHAIN": "local",
        "GOPROXY": "off",
        "GOENV": "off",
        "GOWORK": "off",
        "GOFLAGS": "-mod=readonly",
    }
    cc_ver = run_cmd(["cc", "--version"], cwd=work_dir, env=base_env, timeout_s=remaining_timeout(deadline, "cc_ver", 10.0), stage="cc_ver").stdout.splitlines()[0].strip()
    go_ver = run_cmd(["go", "version"], cwd=work_dir, env=go_env, timeout_s=remaining_timeout(deadline, "go_ver", 10.0), stage="go_ver").stdout.strip()

    # Build C11 from immutable snapshot
    c11_dir = snap_dir / "c11"
    b_c11 = run_cmd(["make", "-B", "-C", str(c11_dir)], cwd=work_dir, env=base_env, timeout_s=remaining_timeout(deadline, "c11_build", 120.0), stage="c11_build")
    if b_c11.returncode != 0:
        raise VerificationError("C11_BUILD_FAILED", b_c11.stderr)
    bin_c11 = c11_dir / "build/pq_verify_c11"
    if not bin_c11.is_file():
        raise VerificationError("C11_BINARY_MISSING")

    # Build Go from immutable snapshot with hermetic offline flags
    bin_go = work_dir / "pq-verify-go"
    b_go = run_cmd(
        ["go", "build", "-trimpath", "-o", str(bin_go), "."],
        cwd=snap_dir / "go",
        env=go_env,
        timeout_s=remaining_timeout(deadline, "go_build", 120.0),
        stage="go_build",
    )
    if b_go.returncode != 0:
        raise VerificationError("GO_BUILD_FAILED", b_go.stderr)
    if not bin_go.is_file():
        raise VerificationError("GO_BINARY_MISSING")

    c11_sha = sha256_file(bin_c11)
    go_sha = sha256_file(bin_go)
    if c11_sha == go_sha:
        raise VerificationError("IDENTICAL_ENGINE_BINARIES")

    return bin_c11, bin_go, {
        "cc": cc_ver,
        "go": go_ver,
        "python": sys.version.split()[0],
        "bin_c11_sha256": c11_sha,
        "bin_go_sha256": go_sha,
    }


def run_batch(binary: pathlib.Path, commands: list[str], env: dict[str, str], timeout_s: float) -> list[str]:
    res = run_cmd([str(binary), "batch"], env=env, input_text="\n".join(commands) + "\n", timeout_s=timeout_s, stage=f"batch_{binary.name}")
    if res.returncode != 0:
        raise VerificationError("ENGINE_BATCH_NONZERO", f"{binary.name} rc={res.returncode} {res.stderr}")
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if len(lines) != len(commands):
        raise VerificationError("ENGINE_OUTPUT_COUNT_MISMATCH", f"{binary.name}: {len(lines)}!={len(commands)}")
    return lines


def run_one(binary: pathlib.Path, command: str, env: dict[str, str], deadline: float) -> str:
    out = run_batch(binary, [command], env=env, timeout_s=remaining_timeout(deadline, "neg_case", 30.0))
    if len(out) != 1:
        raise VerificationError("INVALID_SINGLE_CASE_OUTPUT")
    return out[0]


def mutate_hex_byte(hex_str: str, byte_index: int) -> str:
    raw = bytearray.fromhex(hex_str)
    if byte_index < 0:
        byte_index += len(raw)
    if not (0 <= byte_index < len(raw)):
        raise VerificationError("MUTATION_INDEX_OUT_OF_RANGE")
    raw[byte_index] ^= 0xFF
    return raw.hex()


def run_kit(source_dir: pathlib.Path, mode: str) -> tuple[int, dict]:
    t0 = time.monotonic()
    deadline = t0 + BUDGET_S[mode]
    expected = json.loads((KIT_DIR / "expected_metrics.json").read_text(encoding="utf-8"))
    exp_c = expected["expected_counts"]
    pin_neg = expected["pinned_negative_control_cases"]

    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        snap_dir = tdp / "snapshot"
        work_dir = tdp / "build"
        snap_dir.mkdir()
        work_dir.mkdir()
        base_env = minimal_env(work_dir)

        # 1. Materialize immutable git-archive snapshot & verify pins BEFORE any parsing or building
        pin_info = materialize_and_verify_snapshot(source_dir, expected, snap_dir, base_env, deadline, tdp)

        # 2. Independently build commands & expected outputs directly from raw NIST ACVP JSONs
        cmds, exps = build_acvp_commands_independent(snap_dir / "vectors")
        if len(cmds) != len(exps) or len(cmds) != exp_c["full_vectors_per_engine"]:
            raise VerificationError("TOTAL_COMMAND_COUNT_MISMATCH", f"{len(cmds)}/{len(exps)}")

        identities = [(e[0], e[1]) for e in exps]
        if len(identities) != len(set(identities)):
            raise VerificationError("DUPLICATE_VECTOR_IDENTITY")

        kem_idx = [i for i, c in enumerate(cmds) if c.startswith("KEM_")]
        dsa_idx = [i for i, c in enumerate(cmds) if c.startswith("DSA_")]
        slh_idx = [i for i, c in enumerate(cmds) if c.startswith("SLH_")]
        if (
            len(kem_idx) != exp_c["ml_kem_vectors"]
            or len(dsa_idx) != exp_c["ml_dsa_vectors"]
            or len(slh_idx) != exp_c["slh_dsa_vectors"]
            or (len(kem_idx) + len(dsa_idx) + len(slh_idx)) != exp_c["full_vectors_per_engine"]
        ):
            raise VerificationError("SUITE_COMMAND_PARTITION_MISMATCH")

        # 3. Hermetic build from verified immutable snapshot
        bin_c11, bin_go, env_info = clean_build_binaries(snap_dir, work_dir, base_env, pin_info["archive_tree_sha256"], deadline)

        if mode == "quick":
            sel_idx = kem_idx + dsa_idx
            exp_n = exp_c["quick_vectors_per_engine"]
            covered_stds = ["FIPS203", "FIPS204"]
        else:
            sel_idx = kem_idx + dsa_idx + slh_idx
            exp_n = exp_c["full_vectors_per_engine"]
            covered_stds = ["FIPS203", "FIPS204", "FIPS205"]

        if len(sel_idx) != exp_n:
            raise VerificationError("SELECTED_VECTOR_COUNT_MISMATCH", f"{len(sel_idx)}!={exp_n}")

        sel_cmds = [cmds[i] for i in sel_idx]
        sel_exps = [exps[i] for i in sel_idx]
        sel_exp_strs = [e[2] for e in sel_exps]

        out_c11 = run_batch(bin_c11, sel_cmds, env=base_env, timeout_s=remaining_timeout(deadline, "c11_batch", 600.0))
        out_go = run_batch(bin_go, sel_cmds, env=base_env, timeout_s=remaining_timeout(deadline, "go_batch", 600.0))

        c11_pass = sum(1 for o, e in zip(out_c11, sel_exp_strs) if o == e)
        go_pass = sum(1 for o, e in zip(out_go, sel_exp_strs) if o == e)
        parity_eq = sum(1 for a, b in zip(out_c11, out_go) if a == b)

        dsa_official_pass_ok = sum(
            1 for c, e, a, b in zip(sel_cmds, sel_exp_strs, out_c11, out_go)
            if c.startswith("DSA_VERIFY ") and e == "PASS" and a == "PASS" and b == "PASS"
        )
        dsa_official_fail_ok = sum(
            1 for c, e, a, b in zip(sel_cmds, sel_exp_strs, out_c11, out_go)
            if c.startswith("DSA_VERIFY ") and e == "FAIL" and a == "FAIL" and b == "FAIL"
        )

        c11_results_sha256 = hashlib.sha256(("\n".join(out_c11) + "\n").encode("ascii")).hexdigest()
        go_results_sha256 = hashlib.sha256(("\n".join(out_go) + "\n").encode("ascii")).hexdigest()
        exp_stream_sha = exp_c.get("expected_quick_results_sha256") if mode == "quick" else None

        positives_ok = (
            c11_pass == exp_n
            and go_pass == exp_n
            and parity_eq == exp_n
            and c11_results_sha256 == go_results_sha256
            and (exp_stream_sha is None or c11_results_sha256 == exp_stream_sha)
            and dsa_official_pass_ok == exp_c["dsa_verify_official_pass"]
            and dsa_official_fail_ok == exp_c["dsa_verify_official_fail"]
        )
        if not positives_ok:
            raise VerificationError("POSITIVE_ACVP_CONFORMANCE_FAILED", f"c11={c11_pass}/{exp_n} go={go_pass}/{exp_n}")

        # 4. Pinned Multi-Position Negative Controls + Independent FIPS 203 SHAKE256 Oracle
        dsa_target = next(
            (i for i, e in enumerate(sel_exps) if e[0] == pin_neg["dsa_verify_suite"] and e[1] == pin_neg["dsa_verify_tc_id"]),
            None,
        )
        if dsa_target is None or sel_exp_strs[dsa_target] != "PASS":
            raise VerificationError("PINNED_DSA_NEG_CASE_NOT_FOUND")
        dparts = sel_cmds[dsa_target].split()
        if len(dparts) != 8 or dparts[0] != "DSA_VERIFY" or dparts[1] != "ML-DSA-44" or len(dparts[4]) != 2624 or len(dparts[7]) != 4840:
            raise VerificationError("DSA_VERIFY_COMMAND_SCHEMA_MISMATCH", f"tokens={len(dparts)}")

        def check_dsa_mut(token_idx: int, byte_idx: int) -> tuple[bool, str, str]:
            mp = list(dparts)
            mp[token_idx] = mutate_hex_byte(mp[token_idx], byte_idx)
            mcmd = " ".join(mp)
            oc = run_one(bin_c11, mcmd, base_env, deadline)
            og = run_one(bin_go, mcmd, base_env, deadline)
            return (oc == "FAIL" and og == "FAIL"), oc, og

        neg1a_ok, neg1a_c, neg1a_g = check_dsa_mut(7, 0)
        neg1b_ok, neg1b_c, neg1b_g = check_dsa_mut(7, len(bytes.fromhex(dparts[7])) // 2)
        neg1c_ok, neg1c_c, neg1c_g = check_dsa_mut(5, 0)

        kem_target = next(
            (i for i, e in enumerate(sel_exps) if e[0] == pin_neg["kem_decap_suite"] and e[1] == pin_neg["kem_decap_tc_id"]),
            None,
        )
        if kem_target is None:
            raise VerificationError("PINNED_KEM_NEG_CASE_NOT_FOUND")
        kparts = sel_cmds[kem_target].split()
        if len(kparts) != 4 or kparts[0] != "KEM_DECAP":
            raise VerificationError("KEM_DECAP_COMMAND_SCHEMA_MISMATCH", f"tokens={len(kparts)}")
        dk_bytes = bytes.fromhex(kparts[2])
        mut_ct_hex = mutate_hex_byte(kparts[3], -1)
        indep_expected_ss = hashlib.shake_256(dk_bytes[-32:] + bytes.fromhex(mut_ct_hex)).hexdigest(32)
        if indep_expected_ss != pin_neg["kem_decap_expected_implicit_reject_shake256_hex"]:
            raise VerificationError("INDEPENDENT_FIPS203_ORACLE_PIN_MISMATCH")

        mut_kcmd = " ".join([kparts[0], kparts[1], kparts[2], mut_ct_hex])
        neg2_c = run_one(bin_c11, mut_kcmd, base_env, deadline)
        neg2_g = run_one(bin_go, mut_kcmd, base_env, deadline)
        expected_neg2_line = f"OK {indep_expected_ss}"
        neg2_ok = (neg2_c == expected_neg2_line and neg2_g == expected_neg2_line and expected_neg2_line != sel_exp_strs[kem_target])

    overall_pass = positives_ok and neg1a_ok and neg1b_ok and neg1c_ok and neg2_ok
    claim_type = (
        f"Conformance of two freshly built implementations (ISO C11 and Go, compiled from an immutable git-archive snapshot) "
        f"against official NIST ACVP vectors for {' + '.join(covered_stds)} ({exp_n} vectors x 2 engines = {exp_n * 2} "
        f"differential evaluations via independent embedded raw-JSON vector decoder), exact cross-engine output agreement, "
        f"multi-position ML-DSA tamper rejection, and independent stdlib SHAKE256 FIPS 203 implicit-rejection verification"
    )
    receipt = {
        "schema_version": "riscon.parallax.irc-receipt.v2",
        "run_id": uuid.uuid4().hex,
        "release_id": RELEASE_ID,
        "verification_policy": POLICY_ID,
        "asset_id": "pq-verify",
        "irc_track": "IRC-D5",
        "oracle_tier": expected["oracle_tier"],
        "oracle_by_claim": expected["oracle_by_claim"],
        "claim_type": claim_type,
        "non_claims": expected["non_claims"],
        "mode": mode,
        "mode_effective": mode,
        "covered_standards": covered_stds,
        "upstream_vector_source": expected["upstream_vector_source"],
        "repo_commit": pin_info["commit_sha"],
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_s": round(time.monotonic() - t0, 3),
        "environment": env_info,
        "input_sha256": pin_info["input_sha256"],
        "positives": {
            "git_commit_pinned_ok": pin_info["git_commit_pinned_ok"],
            "git_tree_clean": pin_info["git_tree_clean"],
            "archive_file_count": pin_info["archive_file_count"],
            "archive_tree_sha256": pin_info["archive_tree_sha256"],
            "manifest_pinned_ok": pin_info["manifest_pinned_ok"],
            "vector_manifest_files": pin_info["vector_manifest_files"],
            "independent_json_counts": pin_info["independent_json_counts"],
            "vectors_evaluated_per_engine": exp_n,
            "c11_passed": c11_pass,
            "go_passed": go_pass,
            "c11_go_exact_parity": parity_eq,
            "c11_results_sha256": c11_results_sha256,
            "go_results_sha256": go_results_sha256,
            "dsa_verify_official_pass_verified": dsa_official_pass_ok,
            "dsa_verify_official_fail_rejected": dsa_official_fail_ok,
        },
        "negative_controls": {
            "neg1a_mldsa_ctilde_first_byte_tamper_rejected": neg1a_ok,
            "neg1b_mldsa_z_mid_byte_tamper_rejected": neg1b_ok,
            "neg1c_mldsa_message_byte_tamper_rejected": neg1c_ok,
            "neg1_outputs": {"ctilde": [neg1a_c, neg1a_g], "z_mid": [neg1b_c, neg1b_g], "msg": [neg1c_c, neg1c_g]},
            "neg2_mlkem_implicit_reject_matches_stdlib_shake256_oracle": neg2_ok,
            "neg2_expected_shake256_prefix": indep_expected_ss[:16],
        },
        "verdict": "PASS" if overall_pass else "FAIL",
    }
    return (0 if overall_pass else 1), receipt


def main() -> int:
    ap = argparse.ArgumentParser(description="pq-verify D5 external reproduction verifier (v3)")
    ap.add_argument("--source-dir", type=pathlib.Path, default=DEFAULT_SOURCE)
    ap.add_argument("--mode", choices=("quick", "full"), default="quick")
    ap.add_argument("--out", type=pathlib.Path, default=None)
    args = ap.parse_args()
    try:
        rc, res = run_kit(args.source_dir, args.mode)
    except VerificationError as exc:
        rc = exc.exit_code
        res = {
            "schema_version": "riscon.parallax.irc-receipt.v2",
            "run_id": uuid.uuid4().hex,
            "release_id": RELEASE_ID,
            "verification_policy": POLICY_ID,
            "asset_id": "pq-verify",
            "irc_track": "IRC-D5",
            "mode": args.mode,
            "error_code": exc.code,
            "error_detail": redact_err(exc.detail),
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "verdict": "ERROR" if exc.exit_code == 2 else "FAIL",
        }
    txt = json.dumps(res, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(txt, encoding="utf-8")
    print(txt)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
