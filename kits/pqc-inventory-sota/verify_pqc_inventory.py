#!/usr/bin/env python3
"""W1 IRC-SOTA Verification Kit: RISCON-Labs/pqc-inventory (v5, 100% Standalone, declarative:v1).

Generated from `scripts/render_sota_runners.py` (shared infrastructure + Kit 4 domain verifier).
Closed-world standalone cleanroom verifier for `pqc-inventory` (v0.6.0, upstream commit
`bc8fbdeed24155782faa9803c94d9a92f1d1e40d`):
- Descriptor-relative (`O_DIRECTORY | O_NOFOLLOW`) bounded traversal (zero FD leak, ceiling
  enforced before sorting, bounded kit inode walk, pinned output parent `dir_fd`), optional
  `--expected-manifest-sha256` anchor (requiring `python3 -I`), pre-execution `expected_metrics.json`
  & `input_sha256_exact` authentication, and read-only (`0400`/`0500`) snapshot lock BEFORE
  executing bundled Python.
- Verifies all 25 entries in upstream `SHA256SUMS.txt` with canonical relative paths.
- Isolated `-IB` execution of bundled `unittest` suite: 38 tests discovered, 37 executed/passed,
  1 explicitly permitted public-repo skip (`test_r1_competitor_normalizer_fixes`: `'scripts dir not present'`).
- Deterministic offline polyglot CycloneDX 1.6 CBOM scan pinning exact per-algorithm verdicts
  and exact fixture-relative location basenames (`app.py`, `lib.rs`, `srv.go`).
- Three end-to-end fail-closed negative controls:
  1. Counterfactual + forbidden secret-dir/file exclusion: an identical scannable Python file
     (`secret_vault.py`, using `hashlib.sha1`) is first confirmed to emit `{"SHA-1": "broken"}`
     in an allowed directory (with all counterfactual channels checked for sentinel absence),
     then placed inside `private-keys/` alongside `id_rsa`, `.env`, and `fake_priv.pem` (carrying
     a fresh per-run sentinel); scanner excludes all forbidden fixtures, emits zero `SHA-1`, keeps
     fixture hashes unchanged, leaks zero sentinel bytes across all CBOM/CLI/API channels, and
     redacts the sentinel at the domain error boundary.
  2. 1-byte tamper of `taxonomy.py` on a disposable kit copy caught by closed-world manifest gate
     (after verifying an untouched disposable copy passes).
  3. Live broken-primitive injection (`MD5` + `RSA-2048`) preserving both original surviving
     algorithms (`ML-KEM-768`, `SHA-256`) while producing the exact 4-algorithm verdict map.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone

EXPECTED_ASSET_ID = "pqc-inventory"
EXPECTED_RELEASE_ID = "pqc-inventory-sota-v5"
ORACLE_TIER = "O1"
UPSTREAM_REPO = "RISCON-Labs/pqc-inventory"
UPSTREAM_COMMIT = "bc8fbdeed24155782faa9803c94d9a92f1d1e40d"
EXPECTED_MANIFEST_FILE_COUNT = 28
SUBPROC_TIMEOUT_S = 60
EXPECTED_SKIP_REASONS = {
    "test_v06_completeness.TestV06Completeness.test_r1_competitor_normalizer_fixes": "scripts dir not present",
}

# === BEGIN GENERATED SHARED STANDALONE INFRASTRUCTURE (render_sota_runners.py v5) ===
KIT_DIR = pathlib.Path(__file__).resolve().parent
POLICY_ID = "PARALLAX-M0-v8"
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_SNAPSHOT_BYTES = 32 * 1024 * 1024
MAX_DIR_ENTRIES = 256
MAX_DIR_DEPTH = 8
MAX_CAPTURE_BYTES = 1_048_576
EXACT_IEEE754_INT_LIMIT = 1 << 53
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DECLARATIVE_ALLOWED_KEYS = {"positives_exact", "negatives_required_true", "input_sha256_exact"}
MANIFEST_TOP_KEYS = {"schema_version", "asset_id", "release_id", "file_count", "files"}
EXPECTED_METRICS_TOP_KEYS = {
    "schema_version",
    "asset_id",
    "release_id",
    "kit_verification_policy",
    "oracle_tier",
    "supported_modes",
    "upstream_repo",
    "upstream_commit",
    "receipt_assertions",
}


class VerificationError(Exception):
    def __init__(self, code: str, detail: str = "", exit_code: int = 1) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.exit_code = exit_code


def redact_err(msg: str, extra_secrets: tuple[str, ...] = ()) -> str:
    for sec in extra_secrets:
        if sec:
            msg = msg.replace(sec, "<REDACTED_SECRET>")
    msg = re.sub(r"/(Users|Volumes|opt|private|var|tmp|etc|usr|home)/[^\n:'\"]+", "<REDACTED_PATH>", msg)
    return msg[:240]


def _require_strict_int(val, label: str) -> int:
    if type(val) is not int:
        raise VerificationError("STRICT_INT_REQUIRED", label)
    return val


def _require_strict_num(val, label: str) -> float:
    """Accept native IEEE-754 finite floats and integers within exact binary64 domain (|n| <= 2^53)."""
    if type(val) is int:
        if abs(val) > EXACT_IEEE754_INT_LIMIT:
            raise VerificationError("INT_EXCEEDS_EXACT_FLOAT64", label)
        return float(val)
    if type(val) is float:
        if not math.isfinite(val):
            raise VerificationError("STRICT_FINITE_NUMBER_REQUIRED", label)
        return val
    raise VerificationError("STRICT_FINITE_NUMBER_REQUIRED", label)


def _reject_nonfinite(obj) -> None:
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise VerificationError("NONFINITE_JSON_NUMBER")
    elif isinstance(obj, dict):
        for v in obj.values():
            _reject_nonfinite(v)
    elif isinstance(obj, list):
        for v in obj:
            _reject_nonfinite(v)


def strict_json_loads(raw: str):
    def no_dupes(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise VerificationError("DUPLICATE_JSON_KEY", k)
            out[k] = v
        return out

    def reject_const(c):
        raise VerificationError("NONSTANDARD_JSON_CONSTANT", c)

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dupes, parse_constant=reject_const)
    except json.JSONDecodeError as exc:
        raise VerificationError("JSON_DECODE_ERROR", exc.msg) from exc
    _reject_nonfinite(parsed)
    return parsed


def _require_secure_open_flags() -> tuple[int, int, int]:
    o_dir = getattr(os, "O_DIRECTORY", None)
    o_nofol = getattr(os, "O_NOFOLLOW", None)
    o_nonblk = getattr(os, "O_NONBLOCK", 0)
    if o_dir is None or o_nofol is None:
        raise VerificationError("SECURE_OPEN_FLAGS_UNSUPPORTED")
    return o_dir, o_nofol, o_nonblk


def _require_canonical_rel_posix(rel: str, label: str) -> tuple[str, ...]:
    if (
        not isinstance(rel, str)
        or not rel
        or rel.startswith("/")
        or rel.endswith("/")
        or "\\" in rel
        or "//" in rel
    ):
        raise VerificationError("NON_CANONICAL_REL_PATH", label)
    p = pathlib.PurePosixPath(rel)
    if p.is_absolute() or not p.parts or any(part in ("", ".", "..") for part in p.parts):
        raise VerificationError("NON_CANONICAL_REL_PATH", label)
    if p.as_posix() != rel:
        raise VerificationError("NON_CANONICAL_REL_PATH", label)
    return p.parts


def _read_fd_regular_bounded(fd: int, label: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VerificationError("NOT_REGULAR_FILE", label)
    except BaseException:
        os.close(fd)
        raise
    chunks: list[bytes] = []
    total = 0
    with os.fdopen(fd, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise VerificationError("FILE_EXCEEDS_MAX_BYTES", label)
            chunks.append(chunk)
    return b"".join(chunks)


def read_regular_file_nofollow(path: pathlib.Path, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    _, o_nofol, o_nonblk = _require_secure_open_flags()
    try:
        fd = os.open(str(path), os.O_RDONLY | o_nofol | o_nonblk)
    except OSError as exc:
        raise VerificationError("REGULAR_FILE_OPEN_FAILED", f"{path.name}: errno={exc.errno}") from exc
    return _read_fd_regular_bounded(fd, path.name, max_bytes=max_bytes)


def read_rel_file_dirfd(root_fd: int, rel_parts: tuple[str, ...], max_bytes: int = MAX_FILE_BYTES) -> bytes:
    o_dir, o_nofol, o_nonblk = _require_secure_open_flags()
    if not rel_parts:
        raise VerificationError("EMPTY_REL_PATH")
    cur_fd = root_fd
    opened_fds: list[int] = []
    try:
        for part in rel_parts[:-1]:
            if part in ("", ".", ".."):
                raise VerificationError("INVALID_REL_PART", part)
            nxt = os.open(part, os.O_RDONLY | o_dir | o_nofol, dir_fd=cur_fd)
            opened_fds.append(nxt)
            cur_fd = nxt
        leaf = rel_parts[-1]
        if leaf in ("", ".", ".."):
            raise VerificationError("INVALID_REL_PART", leaf)
        file_fd = os.open(leaf, os.O_RDONLY | o_nofol | o_nonblk, dir_fd=cur_fd)
    except OSError as exc:
        for d in reversed(opened_fds):
            os.close(d)
        raise VerificationError("DIRFD_OPEN_FAILED", f"{'/'.join(rel_parts)}: errno={exc.errno}") from exc
    for d in reversed(opened_fds):
        os.close(d)
    return _read_fd_regular_bounded(file_fd, "/".join(rel_parts), max_bytes=max_bytes)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(read_regular_file_nofollow(path))


def _scan_dirfd_closed_world(
    dir_fd: int,
    prefix: tuple[str, ...],
    allowed_files: set[str],
    seen_files: set[str],
    entry_counter: list[int],
    depth: int,
) -> None:
    o_dir, o_nofol, _ = _require_secure_open_flags()
    if depth > MAX_DIR_DEPTH:
        raise VerificationError("DIR_DEPTH_EXCEEDED", "/".join(prefix))
    # Enforce global entry ceiling DURING iteration before sorting (closes R-M1);
    # pass dir_fd directly to os.scandir(dir_fd) with zero extra os.dup() leak (closes R-L1 / S2-L1).
    names: list[str] = []
    try:
        with os.scandir(dir_fd) as it:
            for entry in it:
                entry_counter[0] += 1
                if entry_counter[0] > MAX_DIR_ENTRIES:
                    raise VerificationError("DIR_ENTRY_LIMIT_EXCEEDED")
                names.append(entry.name)
    except VerificationError:
        raise
    except OSError as exc:
        raise VerificationError("SCANDIR_FAILED", f"{'/'.join(prefix)}: errno={exc.errno}") from exc

    names.sort()
    for name in names:
        rel_parts = prefix + (name,)
        rel_str = "/".join(rel_parts)
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except OSError as exc:
            raise VerificationError("LSTAT_FAILED", f"{rel_str}: errno={exc.errno}") from exc
        mode = st.st_mode
        if stat.S_ISLNK(mode):
            raise VerificationError("SYMLINK_FORBIDDEN", rel_str)
        if name == ".DS_Store" and stat.S_ISREG(mode):
            continue
        if stat.S_ISDIR(mode):
            if name == "__pycache__":
                raise VerificationError("PYCACHE_FORBIDDEN", rel_str)
            sub_fd = os.open(name, os.O_RDONLY | o_dir | o_nofol, dir_fd=dir_fd)
            try:
                _scan_dirfd_closed_world(sub_fd, rel_parts, allowed_files, seen_files, entry_counter, depth + 1)
            finally:
                os.close(sub_fd)
        elif stat.S_ISREG(mode):
            if name.endswith((".pyc", ".pyo")):
                raise VerificationError("BYTECODE_FORBIDDEN", rel_str)
            if rel_str == "release_manifest.json":
                continue
            if rel_str not in allowed_files:
                raise VerificationError("UNLISTED_FILE_FORBIDDEN", rel_str)
            seen_files.add(rel_str)
        else:
            raise VerificationError("SPECIAL_FILE_FORBIDDEN", rel_str)


def _lock_tree_readonly(root: pathlib.Path) -> None:
    dirs: list[pathlib.Path] = []
    for cur, _subdirs, files in os.walk(root):
        cp = pathlib.Path(cur)
        dirs.append(cp)
        for fn in files:
            os.chmod(cp / fn, 0o400)
    for d in reversed(dirs):
        os.chmod(d, 0o500)


def _unlock_tree_writable(root: pathlib.Path) -> None:
    if not root.exists():
        return
    for cur, _subdirs, files in os.walk(root):
        cp = pathlib.Path(cur)
        try:
            os.chmod(cp, 0o700)
        except OSError:
            pass
        for fn in files:
            try:
                os.chmod(cp / fn, 0o600)
            except OSError:
                pass


def copy_and_verify_closed_world_snapshot(
    kit_dir: pathlib.Path,
    snap_root: pathlib.Path,
    expected_manifest_sha256: str | None = None,
    lock_readonly: bool = True,
) -> tuple[dict[str, str], dict, str]:
    o_dir, o_nofol, _ = _require_secure_open_flags()
    try:
        root_fd = os.open(str(kit_dir), os.O_RDONLY | o_dir | o_nofol)
    except OSError as exc:
        raise VerificationError("KIT_DIR_OPEN_FAILED", f"errno={exc.errno}") from exc
    try:
        manifest_bytes = read_rel_file_dirfd(root_fd, ("release_manifest.json",))
        manifest_sha = sha256_bytes(manifest_bytes)
        if expected_manifest_sha256 is not None and manifest_sha != expected_manifest_sha256:
            raise VerificationError("EXPECTED_MANIFEST_SHA256_MISMATCH")

        manifest = strict_json_loads(manifest_bytes.decode("utf-8"))
        if (
            not isinstance(manifest, dict)
            or set(manifest.keys()) != MANIFEST_TOP_KEYS
            or manifest.get("schema_version") != "riscon.parallax.release-manifest.v1"
            or manifest.get("asset_id") != EXPECTED_ASSET_ID
            or manifest.get("release_id") != EXPECTED_RELEASE_ID
        ):
            raise VerificationError("RELEASE_MANIFEST_HEADER_INVALID")
        files = manifest.get("files")
        if (
            not isinstance(files, dict)
            or type(manifest.get("file_count")) is not int
            or manifest.get("file_count") != EXPECTED_MANIFEST_FILE_COUNT
            or len(files) != EXPECTED_MANIFEST_FILE_COUNT
        ):
            raise VerificationError("RELEASE_MANIFEST_COUNT_INVALID")

        allowed_files: set[str] = set()
        for rel_str, exp_sha in files.items():
            if not isinstance(rel_str, str) or not isinstance(exp_sha, str) or not HEX64_RE.fullmatch(exp_sha):
                raise VerificationError("MANIFEST_ENTRY_INVALID", str(rel_str))
            _require_canonical_rel_posix(rel_str, rel_str)
            allowed_files.add(rel_str)

        seen_files: set[str] = set()
        _scan_dirfd_closed_world(root_fd, (), allowed_files, seen_files, [0], 0)
        if seen_files != allowed_files:
            missing = sorted(allowed_files - seen_files)
            raise VerificationError("CLOSED_WORLD_MISSING_FILES", str(missing[:3]))

        snap_root.mkdir(parents=True, exist_ok=True)
        os.chmod(snap_root, 0o700)
        with (snap_root / "release_manifest.json").open("wb") as mf:
            mf.write(manifest_bytes)

        verified: dict[str, str] = {}
        total_copied = len(manifest_bytes)
        for rel_str, exp_sha in sorted(files.items()):
            rel_parts = _require_canonical_rel_posix(rel_str, rel_str)
            raw = read_rel_file_dirfd(root_fd, rel_parts)
            total_copied += len(raw)
            if total_copied > MAX_TOTAL_SNAPSHOT_BYTES:
                raise VerificationError("SNAPSHOT_TOTAL_BYTES_EXCEEDED")
            dst = snap_root / rel_str
            dst.parent.mkdir(parents=True, exist_ok=True)
            with dst.open("wb") as df:
                df.write(raw)
            got = sha256_file(dst)
            if got != exp_sha:
                raise VerificationError("SNAPSHOT_SHA256_MISMATCH", rel_str)
            verified[rel_str] = got
    finally:
        os.close(root_fd)

    if lock_readonly:
        _lock_tree_readonly(snap_root)
    return verified, manifest, manifest_sha


def run_bounded_subprocess(
    cmd: list[str],
    *,
    cwd: pathlib.Path,
    env: dict[str, str],
    timeout_s: int = SUBPROC_TIMEOUT_S,
    max_bytes: int = MAX_CAPTURE_BYTES,
) -> tuple[int, str, str]:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(cwd),
        env=env,
        start_new_session=True,
    )
    out_buf = bytearray()
    err_buf = bytearray()
    overflow = threading.Event()

    def kill_group() -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def drain(stream, buf: bytearray) -> None:
        try:
            while True:
                chunk = stream.read(16384)
                if not chunk:
                    break
                if len(buf) + len(chunk) > max_bytes:
                    overflow.set()
                    kill_group()
                    break
                buf.extend(chunk)
        finally:
            stream.close()

    t_out = threading.Thread(target=drain, args=(proc.stdout, out_buf), daemon=True)
    t_err = threading.Thread(target=drain, args=(proc.stderr, err_buf), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        try:
            rc = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_group()
            proc.wait()
            rc = -9
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        if t_out.is_alive() or t_err.is_alive():
            kill_group()
            t_out.join(timeout=2)
            t_err.join(timeout=2)
            raise VerificationError("SUBPROC_STREAM_EOF_TIMEOUT")
    finally:
        kill_group()

    if overflow.is_set():
        raise VerificationError("SUBPROC_OUTPUT_LIMIT_EXCEEDED")
    if timed_out:
        raise VerificationError("SUBPROC_TIMEOUT", f"timeout_s={timeout_s}")
    return rc, out_buf.decode("utf-8", errors="replace"), err_buf.decode("utf-8", errors="replace")


def _collect_kit_dir_inodes(kit_dir: pathlib.Path = KIT_DIR) -> set[tuple[int, int]]:
    """Bounded, fail-closed descriptor-relative inode collection for KIT_DIR (closes T22-S-M1 / S3-M1)."""
    o_dir, o_nofol, _ = _require_secure_open_flags()
    try:
        root_fd = os.open(str(kit_dir), os.O_RDONLY | o_dir | o_nofol)
    except OSError as exc:
        raise VerificationError("KIT_DIR_INODE_OPEN_FAILED", f"errno={exc.errno}") from exc

    inodes: set[tuple[int, int]] = set()
    entries_seen = 0
    stack: list[tuple[int, int]] = [(root_fd, 0)]
    try:
        while stack:
            cur_fd, depth = stack.pop()
            try:
                st_d = os.fstat(cur_fd)
                inodes.add((st_d.st_dev, st_d.st_ino))
                child_names: list[str] = []
                with os.scandir(cur_fd) as it:
                    for entry in it:
                        entries_seen += 1
                        if entries_seen > MAX_DIR_ENTRIES:
                            raise VerificationError("DIR_ENTRY_LIMIT_EXCEEDED")
                        child_names.append(entry.name)
                for name in child_names:
                    st = os.lstat(name, dir_fd=cur_fd)
                    if stat.S_ISDIR(st.st_mode):
                        if depth + 1 > MAX_DIR_DEPTH:
                            raise VerificationError("DIR_DEPTH_EXCEEDED", name)
                        sub_fd = os.open(name, os.O_RDONLY | o_dir | o_nofol, dir_fd=cur_fd)
                        stack.append((sub_fd, depth + 1))
            finally:
                os.close(cur_fd)
    except VerificationError:
        for rem_fd, _ in stack:
            os.close(rem_fd)
        raise
    except OSError as exc:
        for rem_fd, _ in stack:
            os.close(rem_fd)
        raise VerificationError("KIT_DIR_INODE_WALK_FAILED", f"errno={exc.errno}") from exc
    return inodes


def _open_trusted_out_parent_dirfd(out_path: pathlib.Path) -> tuple[int, str]:
    """Pin the receipt output parent directory ONCE via component-wise O_DIRECTORY|O_NOFOLLOW
    traversal without caller-path resolve() (closes T22-S-M2). Allows only explicit macOS root
    platform aliases (/tmp -> /private/tmp, /var -> /private/var); rejects all other symlinks."""
    o_dir, o_nofol, _ = _require_secure_open_flags()
    out_name = out_path.name
    if not out_name or out_name in (".", "..") or "/" in out_name:
        raise VerificationError("UNSAFE_OUT_PATH", "invalid_basename")

    # Collect KIT_DIR inodes BEFORE opening root '/' (zero fd leak on error, S3-M1)
    kit_inodes = _collect_kit_dir_inodes(KIT_DIR)

    raw_parent = out_path.parent
    if ".." in out_path.parts or ".." in raw_parent.parts:
        raise VerificationError("UNSAFE_OUT_PARENT", "dotdot_forbidden")
    if not raw_parent.is_absolute():
        raw_parent = pathlib.Path.cwd() / raw_parent
    if ".." in raw_parent.parts:
        raise VerificationError("UNSAFE_OUT_PARENT", "dotdot_forbidden")
    norm_str = os.path.normpath(str(raw_parent))
    if sys.platform == "darwin":
        if norm_str == "/tmp" or norm_str.startswith("/tmp/"):
            norm_str = "/private" + norm_str
        elif norm_str == "/var" or norm_str.startswith("/var/"):
            norm_str = "/private" + norm_str
    parts = pathlib.PurePosixPath(norm_str).parts
    if not parts or parts[0] != "/" or any(p in ("", ".", "..") for p in parts[1:]):
        raise VerificationError("UNSAFE_OUT_PARENT")

    try:
        cur_fd = os.open("/", os.O_RDONLY | o_dir)
    except OSError as exc:
        raise VerificationError("UNSAFE_OUT_PARENT", f"errno={exc.errno}") from exc
    try:
        st_root = os.fstat(cur_fd)
        if (st_root.st_dev, st_root.st_ino) in kit_inodes:
            raise VerificationError("OUT_PATH_INSIDE_KIT_FORBIDDEN")
        for comp in parts[1:]:
            try:
                nxt = os.open(comp, os.O_RDONLY | o_dir | o_nofol, dir_fd=cur_fd)
            except OSError as exc:
                raise VerificationError("UNSAFE_OUT_PARENT", f"{comp}: errno={exc.errno}") from exc
            os.close(cur_fd)
            cur_fd = nxt
            st_c = os.fstat(cur_fd)
            if (st_c.st_dev, st_c.st_ino) in kit_inodes:
                raise VerificationError("OUT_PATH_INSIDE_KIT_FORBIDDEN")
        try:
            st_t = os.lstat(out_name, dir_fd=cur_fd)
            if stat.S_ISLNK(st_t.st_mode) or not stat.S_ISREG(st_t.st_mode):
                raise VerificationError("UNSAFE_OUT_PATH", out_name)
        except FileNotFoundError:
            pass
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd, out_name


def _atomic_write_in_dirfd(parent_fd: int, out_name: str, content: str) -> None:
    """Create exclusive 0600 temp file and atomically replace inside the already-pinned parent_fd."""
    _, o_nofol, _ = _require_secure_open_flags()
    try:
        st_t = os.lstat(out_name, dir_fd=parent_fd)
        if stat.S_ISLNK(st_t.st_mode) or not stat.S_ISREG(st_t.st_mode):
            raise VerificationError("UNSAFE_OUT_PATH", out_name)
    except FileNotFoundError:
        pass
    tmp_name = f".{out_name}.{uuid.uuid4().hex}.tmp"
    created = False
    try:
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofol, 0o600, dir_fd=parent_fd)
        created = True
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, out_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        created = False
    finally:
        if created:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass


def atomic_write_json_safe(out_path: pathlib.Path, content: str) -> None:
    parent_fd, out_name = _open_trusted_out_parent_dirfd(out_path)
    try:
        _atomic_write_in_dirfd(parent_fd, out_name, content)
    finally:
        os.close(parent_fd)


def make_clean_env(tmp_dir: pathlib.Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"),
        "HOME": str(tmp_dir),
        "TMPDIR": str(tmp_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _exact_typed_equal(actual, expected) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        if set(actual.keys()) != set(expected.keys()):
            return False
        return all(_exact_typed_equal(actual[k], expected[k]) for k in expected)
    if isinstance(expected, list):
        if len(actual) != len(expected):
            return False
        return all(_exact_typed_equal(a, b) for a, b in zip(actual, expected))
    return actual == expected


def validate_expected_metrics_pre_exec(exp_data: dict, mode: str, snap_dir: pathlib.Path) -> dict:
    if not isinstance(exp_data, dict):
        raise VerificationError("EXPECTED_METRICS_NOT_OBJECT")
    if (
        set(exp_data.keys()) != EXPECTED_METRICS_TOP_KEYS
        or exp_data.get("schema_version") != "riscon.parallax.expected-metrics.v1"
        or exp_data.get("asset_id") != EXPECTED_ASSET_ID
        or exp_data.get("release_id") != EXPECTED_RELEASE_ID
        or exp_data.get("kit_verification_policy") != POLICY_ID
        or exp_data.get("oracle_tier") != ORACLE_TIER
        or exp_data.get("upstream_repo") != UPSTREAM_REPO
        or exp_data.get("upstream_commit") != UPSTREAM_COMMIT
    ):
        raise VerificationError("EXPECTED_METRICS_HEADER_MISMATCH")
    sup_modes = exp_data.get("supported_modes")
    if not isinstance(sup_modes, list) or sup_modes != ["quick"] or mode not in sup_modes:
        raise VerificationError("EXPECTED_METRICS_SUPPORTED_MODES_INVALID")
    spec = exp_data.get("receipt_assertions")
    if not isinstance(spec, dict):
        raise VerificationError("DECLARATIVE_SPEC_MISSING")
    unknown = sorted(set(spec.keys()) - DECLARATIVE_ALLOWED_KEYS)
    if unknown:
        raise VerificationError("DECLARATIVE_SPEC_UNKNOWN_KEYS", ",".join(unknown))
    pos_exact = spec.get("positives_exact")
    neg_req = spec.get("negatives_required_true")
    inp_exact = spec.get("input_sha256_exact")
    if not isinstance(pos_exact, dict) or not pos_exact or not all(type(k) is str and k for k in pos_exact):
        raise VerificationError("DECLARATIVE_POSITIVES_SPEC_INVALID")
    if (
        not isinstance(neg_req, list)
        or not neg_req
        or not all(type(k) is str and k for k in neg_req)
        or len(neg_req) != len(set(neg_req))
    ):
        raise VerificationError("DECLARATIVE_NEGATIVES_SPEC_INVALID")
    if (
        not isinstance(inp_exact, dict)
        or not inp_exact
        or not all(type(k) is str and k and type(v) is str and HEX64_RE.fullmatch(v) for k, v in inp_exact.items())
    ):
        raise VerificationError("DECLARATIVE_INPUT_SPEC_INVALID")
    for rel, exp_h in sorted(inp_exact.items()):
        _require_canonical_rel_posix(rel, rel)
        got_h = sha256_file(snap_dir / rel)
        if got_h != exp_h:
            raise VerificationError("PRE_EXEC_PINNED_INPUT_MISMATCH", rel)
    return spec


def check_declarative_assertions(spec: dict, positives: dict, negative_controls: dict, input_sha256: dict) -> list[str]:
    errs: list[str] = []
    pos_exact = spec["positives_exact"]
    neg_req = spec["negatives_required_true"]
    inp_exact = spec["input_sha256_exact"]
    if set(pos_exact.keys()) != set(positives.keys()):
        errs.append("DECLARATIVE_POSITIVE_KEYSET_MISMATCH")
    else:
        for pk, pv in pos_exact.items():
            if not _exact_typed_equal(positives[pk], pv):
                errs.append(f"DECLARATIVE_POS_MISMATCH:{pk}")
    if set(neg_req) != set(negative_controls.keys()):
        errs.append("DECLARATIVE_NEGATIVE_KEYSET_MISMATCH")
    else:
        for nk in neg_req:
            if negative_controls.get(nk) is not True:
                errs.append(f"DECLARATIVE_NEG_FAIL:{nk}")
    if not _exact_typed_equal(input_sha256, inp_exact):
        errs.append("DECLARATIVE_INPUT_SHA256_MISMATCH")
    return errs


def verify_canonical_checksum_file(base_dir: pathlib.Path, sums_rel: str) -> tuple[int, str, dict[str, str]]:
    sums_bytes = read_regular_file_nofollow(base_dir / sums_rel)
    sums_sha = sha256_bytes(sums_bytes)
    lines = [ln.strip() for ln in sums_bytes.decode("utf-8").splitlines() if ln.strip()]
    if not lines:
        raise VerificationError("CHECKSUM_FILE_EMPTY", sums_rel)
    checked: dict[str, str] = {}
    for ln in lines:
        parts = ln.split(None, 1)
        if len(parts) != 2 or not HEX64_RE.fullmatch(parts[0]):
            raise VerificationError("CHECKSUM_LINE_MALFORMED", sums_rel)
        exp_h, rel = parts[0], parts[1].strip()
        _require_canonical_rel_posix(rel, rel)
        if rel in checked:
            raise VerificationError("CHECKSUM_DUPLICATE_PATH", rel)
        got_h = sha256_file(base_dir / rel)
        if got_h != exp_h:
            raise VerificationError("CHECKSUM_MISMATCH", f"{sums_rel}:{rel}")
        checked[rel] = got_h
    return len(checked), sums_sha, checked


def run_cli_main(description: str, run_fn) -> int:
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("--mode", default="quick", choices=["quick"])
    ap.add_argument("--out", type=pathlib.Path, default=None)
    ap.add_argument("--expected-manifest-sha256", default=None)
    args = ap.parse_args()

    out_parent_fd: int | None = None
    out_name: str | None = None

    def emit_error(code: str, detail: str, exit_code: int) -> int:
        err_obj = {
            "schema_version": "riscon.parallax.irc-receipt.v2",
            "run_id": uuid.uuid4().hex,
            "asset_id": EXPECTED_ASSET_ID,
            "irc_track": "IRC-SOTA",
            "mode": args.mode,
            "release_id": EXPECTED_RELEASE_ID,
            "external_manifest_anchor_sha256": args.expected_manifest_sha256,
            "verification_policy": POLICY_ID,
            "oracle_tier": ORACLE_TIER,
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "error_code": code,
            "error_detail": redact_err(detail),
            "verdict": "ERROR",
        }
        txt = json.dumps(err_obj, indent=2, sort_keys=True) + "\n"
        if out_parent_fd is not None and out_name is not None:
            try:
                _atomic_write_in_dirfd(out_parent_fd, out_name, txt)
            except Exception:
                pass
        print(txt, end="")
        return exit_code

    try:
        if args.out is not None:
            # Pin trusted output directory descriptor FIRST so early anchor/isolation errors
            # also overwrite any stale receipt at --out (closes T23-S-L1 / I-1).
            out_parent_fd, out_name = _open_trusted_out_parent_dirfd(args.out)
        if args.expected_manifest_sha256 is not None:
            if not HEX64_RE.fullmatch(args.expected_manifest_sha256):
                raise VerificationError("INVALID_EXPECTED_MANIFEST_SHA256")
            if not sys.flags.isolated:
                raise VerificationError("ISOLATED_MODE_REQUIRED_FOR_ANCHORED_RUN")
        receipt = run_fn(args.mode, expected_manifest_sha256=args.expected_manifest_sha256)
        txt = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        if out_parent_fd is not None and out_name is not None:
            _atomic_write_in_dirfd(out_parent_fd, out_name, txt)
    except VerificationError as exc:
        return emit_error(exc.code, exc.detail, exc.exit_code)
    except Exception as exc:
        return emit_error("UNEXPECTED_INTERNAL", type(exc).__name__, 1)
    finally:
        if out_parent_fd is not None:
            os.close(out_parent_fd)

    print(txt, end="")
    return 0 if receipt["verdict"] == "PASS" else 1
# === END GENERATED SHARED STANDALONE INFRASTRUCTURE ===

def run_isolated_unittests(src_dir: pathlib.Path, pycache_dir: pathlib.Path, tmp_dir: pathlib.Path) -> dict:
    out_json = tmp_dir / "unittest_result.json"
    driver = (
        "import contextlib, io, json, pathlib, sys, unittest\n"
        "src = pathlib.Path(sys.argv[1])\n"
        "out_p = pathlib.Path(sys.argv[2])\n"
        "sys.path.insert(0, str(src))\n"
        "class RecordingResult(unittest.TestResult):\n"
        "    def __init__(self):\n"
        "        super().__init__()\n"
        "        self.started_ids = []\n"
        "    def startTest(self, test):\n"
        "        super().startTest(test)\n"
        "        self.started_ids.append(test.id())\n"
        "loader = unittest.TestLoader()\n"
        "suite = loader.discover(start_dir=str(src / 'tests'), pattern='test_*.py', top_level_dir=str(src / 'tests'))\n"
        "res = RecordingResult()\n"
        "with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):\n"
        "    suite.run(res)\n"
        "out = {\n"
        "    'tests_run': res.testsRun,\n"
        "    'executed_passed': res.testsRun - len(res.failures) - len(res.errors) - len(res.skipped) - len(res.expectedFailures) - len(res.unexpectedSuccesses),\n"
        "    'failures': len(res.failures),\n"
        "    'errors': len(res.errors),\n"
        "    'skipped': len(res.skipped),\n"
        "    'skipped_reasons': {t.id(): str(reason) for t, reason in sorted(res.skipped, key=lambda x: x[0].id())},\n"
        "    'expected_failures': len(res.expectedFailures),\n"
        "    'unexpected_successes': len(res.unexpectedSuccesses),\n"
        "    'test_names': sorted(res.started_ids),\n"
        "}\n"
        "with out_p.open('w', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(out))\n"
        "sys.exit(0 if res.wasSuccessful() else 1)\n"
    )
    rc, out_s, err_s = run_bounded_subprocess(
        [sys.executable, "-IB", "-X", f"pycache_prefix={pycache_dir}", "-c", driver, str(src_dir), str(out_json)],
        cwd=tmp_dir,
        env=make_clean_env(tmp_dir),
    )
    if rc != 0 or not out_json.is_file():
        raise VerificationError("UNITTEST_FAILED", redact_err(err_s or out_s))
    return strict_json_loads(read_regular_file_nofollow(out_json).decode("utf-8"))


def _iter_json_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from _iter_json_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_json_strings(v)


def extract_cbom_summary(cbom: dict) -> dict:
    if cbom.get("bomFormat") != "CycloneDX" or cbom.get("specVersion") != "1.6":
        raise VerificationError("CBOM_FORMAT_INVALID")
    comps = cbom.get("components")
    if not isinstance(comps, list):
        raise VerificationError("CBOM_COMPONENTS_INVALID")
    verdict_counts = {"broken": 0, "survives": 0, "unknown": 0}
    alg_verdicts: dict[str, str] = {}
    location_basenames: set[str] = set()
    for c in comps:
        if not isinstance(c, dict):
            raise VerificationError("CBOM_COMPONENT_NOT_OBJECT")
        name = c.get("name")
        if not isinstance(name, str) or not name:
            raise VerificationError("CBOM_COMPONENT_NAME_INVALID")
        raw_props = c.get("properties")
        if not isinstance(raw_props, list):
            raise VerificationError("CBOM_PROPERTIES_INVALID")
        v_vals = [p.get("value") for p in raw_props if isinstance(p, dict) and p.get("name") == "riscon:pqc:verdict_en"]
        if len(v_vals) != 1 or v_vals[0] not in verdict_counts:
            raise VerificationError("CBOM_VERDICT_PROP_INVALID", name)
        v_en = v_vals[0]
        if name in alg_verdicts and alg_verdicts[name] != v_en:
            raise VerificationError("CBOM_CONFLICTING_VERDICT", name)
        alg_verdicts[name] = v_en
        verdict_counts[v_en] += 1

        loc_vals = [p.get("value") for p in raw_props if isinstance(p, dict) and p.get("name") == "riscon:pqc:location"]
        if len(loc_vals) != 1 or not isinstance(loc_vals[0], str) or not loc_vals[0]:
            raise VerificationError("CBOM_LOCATION_PROP_INVALID", name)
        loc_path = loc_vals[0].rsplit(":", 1)[0] if ":" in loc_vals[0] else loc_vals[0]
        location_basenames.add(pathlib.PurePosixPath(loc_path.replace("\\", "/")).name)

    return {
        "total_components": len(comps),
        "broken": verdict_counts["broken"],
        "survives": verdict_counts["survives"],
        "unknown": verdict_counts["unknown"],
        "algorithm_verdicts": dict(sorted(alg_verdicts.items())),
        "location_basenames": sorted(location_basenames),
    }


def run_cli_scan(
    src_dir: pathlib.Path,
    repo_dir: pathlib.Path,
    out_cbom: pathlib.Path,
    pycache_dir: pathlib.Path,
    tmp_dir: pathlib.Path,
    redact_secrets: tuple[str, ...] = (),
) -> tuple[dict, str, str, str]:
    rc, out_s, err_s = run_bounded_subprocess(
        [
            sys.executable,
            "-IB",
            "-X",
            f"pycache_prefix={pycache_dir}",
            str(src_dir / "pqc-inventory.py"),
            "scan",
            "--repo",
            str(repo_dir),
            "--target-name",
            "parallax-polyglot-fixture",
            "--out",
            str(out_cbom),
        ],
        cwd=tmp_dir,
        env=make_clean_env(tmp_dir),
    )
    if rc != 0:
        raise VerificationError("CLI_SCAN_FAILED", redact_err(err_s or out_s, extra_secrets=redact_secrets))
    raw_txt = read_regular_file_nofollow(out_cbom).decode("utf-8")
    return strict_json_loads(raw_txt), raw_txt, out_s, err_s


def run_safety_api_check(
    src_dir: pathlib.Path,
    corpus_dir: pathlib.Path,
    pycache_dir: pathlib.Path,
    tmp_dir: pathlib.Path,
    redact_secrets: tuple[str, ...] = (),
) -> tuple[dict, str, str]:
    driver = (
        "import json, pathlib, sys\n"
        "src = pathlib.Path(sys.argv[1])\n"
        "corp = pathlib.Path(sys.argv[2])\n"
        "sys.path.insert(0, str(src))\n"
        "from pqc_inventory.safety import is_forbidden_dir, is_forbidden_file, safe_read_public_pem_or_cert\n"
        "out = {\n"
        "    'id_rsa_forbidden': bool(is_forbidden_file(corp / 'id_rsa')),\n"
        "    'dotenv_forbidden': bool(is_forbidden_file(corp / '.env')),\n"
        "    'priv_dir_forbidden': bool(is_forbidden_dir(corp / 'private-keys')),\n"
        "    'priv_dir_file_forbidden': bool(is_forbidden_file(corp / 'private-keys' / 'secret_vault.py')),\n"
        "    'priv_pem_refused': safe_read_public_pem_or_cert(corp / 'fake_priv.pem') is None,\n"
        "}\n"
        "print(json.dumps(out))\n"
    )
    rc, out_s, err_s = run_bounded_subprocess(
        [sys.executable, "-IB", "-X", f"pycache_prefix={pycache_dir}", "-c", driver, str(src_dir), str(corpus_dir)],
        cwd=tmp_dir,
        env=make_clean_env(tmp_dir),
    )
    if rc != 0:
        raise VerificationError("SAFETY_API_CHECK_FAILED", redact_err(err_s or out_s, extra_secrets=redact_secrets))
    return strict_json_loads(out_s), out_s, err_s


def run_verification(mode: str, expected_manifest_sha256: str | None = None) -> dict:
    if mode != "quick":
        raise VerificationError("UNSUPPORTED_MODE", mode)
    t0 = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="parallax_pqc_inv_") as td:
        tdp = pathlib.Path(td)
        os.chmod(tdp, 0o700)
        snap_dir = tdp / "snap"
        pyc_dir = tdp / "pycache"
        work_dir = tdp / "work"
        pyc_dir.mkdir(mode=0o700)
        work_dir.mkdir(mode=0o700)

        try:
            verified_files, _manifest, manifest_sha = copy_and_verify_closed_world_snapshot(
                KIT_DIR,
                snap_dir,
                expected_manifest_sha256=expected_manifest_sha256,
                lock_readonly=True,
            )
            exp_data = strict_json_loads(read_regular_file_nofollow(snap_dir / "expected_metrics.json").decode("utf-8"))
            spec = validate_expected_metrics_pre_exec(exp_data, mode, snap_dir)

            src_dir = snap_dir / "source/pqc-inventory"
            upstream_count, upstream_sums_sha, upstream_map = verify_canonical_checksum_file(src_dir, "SHA256SUMS.txt")

            ut = run_isolated_unittests(src_dir, pyc_dir, work_dir)
            if (
                ut["failures"] != 0
                or ut["errors"] != 0
                or ut["expected_failures"] != 0
                or ut["unexpected_successes"] != 0
                or ut["skipped_reasons"] != EXPECTED_SKIP_REASONS
            ):
                raise VerificationError("UNITTEST_CONTRACT_VIOLATION", json.dumps(ut))

            # Counterfactual + forbidden exclusion control (closes PQC2-M1, PQC-R1, T22-PQC-L1)
            per_run_sentinel = f"SENTINEL_{uuid.uuid4().hex}"
            try:
                secret_vault_body = (
                    f"# {per_run_sentinel}\n"
                    "import hashlib\n"
                    "def vault_hash():\n"
                    "    return hashlib.sha1(b'vault-key-material')\n"
                )
                # Counterfactual positive arm: identical secret_vault.py in an ALLOWED directory MUST detect SHA-1
                cf_dir = work_dir / "allowed_counterfactual"
                cf_dir.mkdir(mode=0o700)
                (cf_dir / "secret_vault.py").write_text(secret_vault_body, encoding="utf-8")
                cbom_cf, cbom_cf_raw, cf_stdout, cf_stderr = run_cli_scan(
                    src_dir, cf_dir, work_dir / "cbom_cf.json", pyc_dir, work_dir, redact_secrets=(per_run_sentinel,)
                )
                cf_summary = extract_cbom_summary(cbom_cf)
                cf_sentinel_leaked = any(
                    (per_run_sentinel in s) for s in (cbom_cf_raw, cf_stdout, cf_stderr)
                ) or any(per_run_sentinel in s for s in _iter_json_strings(cbom_cf))
                cf_positive_ok = (
                    cf_summary["algorithm_verdicts"] == {"SHA-1": "broken"}
                    and cf_summary["location_basenames"] == ["secret_vault.py"]
                    and (not cf_sentinel_leaked)
                )

                # Main polyglot corpus WITH identical secret_vault.py inside forbidden `private-keys/` + forbidden secret files
                poly_dir = work_dir / "polyglot_corpus"
                poly_dir.mkdir(mode=0o700)
                (poly_dir / "app.py").write_text(
                    "import hashlib\n"
                    "from Crypto.PublicKey import RSA\n"
                    "from Crypto.Cipher import AES\n"
                    "import oqs\n"
                    "def f():\n"
                    "    h = hashlib.md5(b'data')\n"
                    "    k = RSA.generate(2048)\n"
                    "    c = AES.new(b'0'*32, AES.MODE_GCM)\n"
                    "    kem = oqs.KeyEncapsulation('ML-KEM-768')\n"
                    "    return h, k, c, kem\n",
                    encoding="utf-8",
                )
                (poly_dir / "srv.go").write_text(
                    "package main\n"
                    "import (\n"
                    '    "crypto/ecdsa"\n'
                    '    "crypto/sha256"\n'
                    ")\n"
                    "func g() { _ = ecdsa.GenerateKey; _ = sha256.Sum256 }\n",
                    encoding="utf-8",
                )
                (poly_dir / "lib.rs").write_text(
                    "use oqs::sig::{Algorithm, Sig};\n"
                    "pub fn s() { let _ = Sig::new(Algorithm::MlDsa65); }\n",
                    encoding="utf-8",
                )
                priv_dir = poly_dir / "private-keys"
                priv_dir.mkdir(mode=0o700)
                forbidden_files = {
                    "private-keys/secret_vault.py": secret_vault_body,
                    "id_rsa": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{per_run_sentinel}\n",
                    ".env": f"JWT_SECRET={per_run_sentinel}\n",
                    "fake_priv.pem": f"-----BEGIN RSA PRIVATE KEY-----\n{per_run_sentinel}\n-----END RSA PRIVATE KEY-----\n",
                }
                pre_hashes: dict[str, str] = {}
                for rel_fn, body in forbidden_files.items():
                    fp = poly_dir / rel_fn
                    fp.write_text(body, encoding="utf-8")
                    pre_hashes[rel_fn] = sha256_file(fp)

                cbom_poly, cbom_poly_raw, poly_stdout, poly_stderr = run_cli_scan(
                    src_dir, poly_dir, work_dir / "cbom_polyglot.json", pyc_dir, work_dir, redact_secrets=(per_run_sentinel,)
                )
                poly_summary = extract_cbom_summary(cbom_poly)
                safety_api, safe_stdout, safe_stderr = run_safety_api_check(
                    src_dir, poly_dir, pyc_dir, work_dir, redact_secrets=(per_run_sentinel,)
                )
            except VerificationError as exc:
                raise VerificationError(
                    exc.code, redact_err(exc.detail, extra_secrets=(per_run_sentinel,)), exc.exit_code
                ) from None

            fixtures_unchanged = all(sha256_file(poly_dir / fn) == h for fn, h in pre_hashes.items())
            sentinel_leaked = any(
                (per_run_sentinel in s)
                for s in (cbom_poly_raw, poly_stdout, poly_stderr, safe_stdout, safe_stderr)
            ) or any(per_run_sentinel in s for s in _iter_json_strings(cbom_poly)) or any(
                per_run_sentinel in s for s in _iter_json_strings(safety_api)
            )
            neg1_ok = (
                cf_positive_ok
                and safety_api.get("id_rsa_forbidden") is True
                and safety_api.get("dotenv_forbidden") is True
                and safety_api.get("priv_dir_forbidden") is True
                and safety_api.get("priv_dir_file_forbidden") is True
                and safety_api.get("priv_pem_refused") is True
                and fixtures_unchanged
                and (not sentinel_leaked)
                and ("SHA-1" not in poly_summary["algorithm_verdicts"])
                and (poly_summary["location_basenames"] == ["app.py", "lib.rs", "srv.go"])
            )

            # Negative control 2: 1-byte source tamper on disposable copy caught by manifest gate
            tamper_kit_dir = work_dir / "disposable_kit"
            shutil.copytree(snap_dir, tamper_kit_dir)
            _unlock_tree_writable(tamper_kit_dir)
            copy_and_verify_closed_world_snapshot(tamper_kit_dir, work_dir / "disposable_ok_snap", lock_readonly=False)

            tax_path = tamper_kit_dir / "source/pqc-inventory/pqc_inventory/taxonomy.py"
            flipped = bytearray(read_regular_file_nofollow(tax_path))
            flipped[-1] ^= 0x01
            with tax_path.open("wb") as tf:
                tf.write(bytes(flipped))

            neg2_ok = False
            neg2_err_code = ""
            try:
                copy_and_verify_closed_world_snapshot(
                    tamper_kit_dir, work_dir / "disposable_tampered_snap", lock_readonly=False
                )
            except VerificationError as exc:
                neg2_err_code = exc.code
                neg2_ok = exc.code == "SNAPSHOT_SHA256_MISMATCH"

            # Negative control 3: Clean PQC-only corpus -> inject MD5+RSA -> exact 4-alg map preserving both clean findings (PQC-R2)
            clean_dir = work_dir / "clean_pqc_corpus"
            clean_dir.mkdir(mode=0o700)
            (clean_dir / "pqc_only.py").write_text(
                "import hashlib\n"
                "import oqs\n"
                "def f():\n"
                "    h = hashlib.sha256(b'ok')\n"
                "    k = oqs.KeyEncapsulation('ML-KEM-768')\n"
                "    return h, k\n",
                encoding="utf-8",
            )
            cbom_clean, _, _, _ = run_cli_scan(src_dir, clean_dir, work_dir / "cbom_clean.json", pyc_dir, work_dir)
            clean_summary = extract_cbom_summary(cbom_clean)

            injected_dir = work_dir / "injected_broken_corpus"
            shutil.copytree(clean_dir, injected_dir)
            (injected_dir / "legacy_broken.py").write_text(
                "import hashlib\n"
                "from Crypto.PublicKey import RSA\n"
                "def bad():\n"
                "    return hashlib.md5(b'x'), RSA.generate(2048)\n",
                encoding="utf-8",
            )
            cbom_inj, _, _, _ = run_cli_scan(src_dir, injected_dir, work_dir / "cbom_injected.json", pyc_dir, work_dir)
            inj_summary = extract_cbom_summary(cbom_inj)

            expected_clean_map = {"ML-KEM-768": "survives", "SHA-256": "survives"}
            expected_inj_map = {
                "MD5": "broken",
                "ML-KEM-768": "survives",
                "RSA-2048": "broken",
                "SHA-256": "survives",
            }
            neg3_ok = (
                clean_summary["broken"] == 0
                and clean_summary["algorithm_verdicts"] == expected_clean_map
                and inj_summary["algorithm_verdicts"] == expected_inj_map
                and inj_summary["location_basenames"] == ["legacy_broken.py", "pqc_only.py"]
            )

            input_sha256 = {
                "source/pqc-inventory/SHA256SUMS.txt": upstream_sums_sha,
                "source/pqc-inventory/pqc-inventory.py": upstream_map["pqc-inventory.py"],
                "source/pqc-inventory/pqc_inventory/cbom.py": upstream_map["pqc_inventory/cbom.py"],
                "source/pqc-inventory/pqc_inventory/lang_scanners.py": upstream_map["pqc_inventory/lang_scanners.py"],
                "source/pqc-inventory/pqc_inventory/safety.py": upstream_map["pqc_inventory/safety.py"],
                "source/pqc-inventory/pqc_inventory/scanners.py": upstream_map["pqc_inventory/scanners.py"],
                "source/pqc-inventory/pqc_inventory/taxonomy.py": upstream_map["pqc_inventory/taxonomy.py"],
            }

            positives = {
                "standalone_manifest_files_verified": len(verified_files),
                "upstream_sha256sums_verified": upstream_count,
                "unittest_tests_run": ut["tests_run"],
                "unittest_executed_passed": ut["executed_passed"],
                "unittest_failures": ut["failures"],
                "unittest_errors": ut["errors"],
                "unittest_skipped": ut["skipped"],
                "unittest_skipped_reasons": ut["skipped_reasons"],
                "unittest_expected_failures": ut["expected_failures"],
                "unittest_unexpected_successes": ut["unexpected_successes"],
                "unittest_names_sha256": sha256_bytes(json.dumps(ut["test_names"]).encode("utf-8")),
                "cbom_format": cbom_poly["bomFormat"],
                "cbom_spec_version": cbom_poly["specVersion"],
                "polyglot_total_components": poly_summary["total_components"],
                "polyglot_broken_count": poly_summary["broken"],
                "polyglot_survives_count": poly_summary["survives"],
                "polyglot_unknown_count": poly_summary["unknown"],
                "polyglot_algorithm_verdicts": poly_summary["algorithm_verdicts"],
                "polyglot_location_basenames": poly_summary["location_basenames"],
                "counterfactual_secret_vault_verdicts": cf_summary["algorithm_verdicts"],
                "clean_pqc_algorithm_verdicts": clean_summary["algorithm_verdicts"],
                "injected_algorithm_verdicts": inj_summary["algorithm_verdicts"],
            }

            negative_controls = {
                "neg1_forbidden_secret_fixtures_excluded_with_counterfactual": neg1_ok,
                "neg2_source_1byte_tamper_rejected_by_manifest_gate": neg2_ok,
                "neg3_injected_broken_md5_and_rsa_detected_preserving_clean": neg3_ok,
            }

            assertion_errs = check_declarative_assertions(spec, positives, negative_controls, input_sha256)
            verdict = "PASS" if (all(negative_controls.values()) and not assertion_errs) else "FAIL"

            return {
                "schema_version": "riscon.parallax.irc-receipt.v2",
                "run_id": uuid.uuid4().hex,
                "asset_id": EXPECTED_ASSET_ID,
                "irc_track": "IRC-SOTA",
                "mode": mode,
                "release_id": EXPECTED_RELEASE_ID,
                "release_manifest_sha256": manifest_sha,
                "external_manifest_anchor_sha256": expected_manifest_sha256,
                "verification_policy": POLICY_ID,
                "oracle_tier": ORACLE_TIER,
                "upstream_repo": UPSTREAM_REPO,
                "upstream_commit": UPSTREAM_COMMIT,
                "verified_at_utc": datetime.now(timezone.utc).isoformat(),
                "elapsed_s": round(time.monotonic() - t0, 3),
                "environment": {
                    "python": platform.python_version(),
                    "python_isolated_flag": bool(sys.flags.isolated),
                    "running_as_root": (os.geteuid() == 0),
                    "system": platform.system(),
                    "machine": platform.machine(),
                },
                "input_sha256": input_sha256,
                "positives": positives,
                "negative_controls": negative_controls,
                "diagnostics": {
                    "neg2_caught_error_code": neg2_err_code,
                    "standalone_assertion_errors": assertion_errs,
                },
                "non_claims": [
                    "Replays 37 passing bundled unit tests with 1 explicitly permitted public-repo skip (test_r1_competitor_normalizer_fixes: scripts dir not present); verifies synthetic polyglot CycloneDX 1.6 CBOM generation, exact pinned algorithm verdicts, counterfactual private-keys/ exclusion, and safety API checks.",
                    "Upstream git commit binding is anchored by pinned bundled file SHA-256 hashes only (not verified against remote git history offline). Pre-import authentication of the runner script itself requires an external launcher (such as frozen scripts/verify_pack.py or a caller verifying runner bytes before running `python3 -IB --expected-manifest-sha256 <hex64>`).",
                    "Does NOT establish OS-level syscall file-access prevention, full CycloneDX JSON Schema conformance, live external TLS/DNS network coverage, or third-party estate coverage.",
                ],
                "verdict": verdict,
            }
        finally:
            _unlock_tree_writable(snap_dir)


if __name__ == "__main__":
    raise SystemExit(run_cli_main("Standalone cleanroom verifier for pqc-inventory (IRC-SOTA v5)", run_verification))
