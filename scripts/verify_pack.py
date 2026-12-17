#!/usr/bin/env python3
"""PROJECT PARALLAX Unified Domain Verification Pack Runner (`verify-pack`, v8 — Final Frozen Core).

Closes all Turn 17 findings (Astra V17-M1, V17-L1; Fable F17-I4, F17-I5):
- Shared `read_regular_file_nofollow()` using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat`
  regular-file check + single bounded descriptor read across registry, admissions, bindings,
  and kit manifests (closing check-to-open symlink/FIFO substitution, preserving admissions
  SHA-256 on JSON parse errors, and rejecting unknown runner-binding keys).
- Propagates single admissions snapshot from `main()` into `cmd_list()` (`V17-L1`).
"""
from __future__ import annotations

import argparse
import collections
import errno
import hashlib
import json
import os
import pathlib
import random
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG_PATH = ROOT / "registry/assets-rev160.jsonl"
ADMISSIONS_PATH = ROOT / "config/admissions.json"
BINDINGS_PATH = ROOT / "config/runner_bindings.json"
VERIFY_PACK_POLICY = "PARALLAX-M0-v8"
_NO_OVERRIDE = object()
DECLARATIVE_ALLOWED_KEYS = {"positives_exact", "negatives_required_true", "mode_overrides", "input_sha256_exact"}
RUNNER_BINDING_ALLOWED_KEYS = {
    "kit_dir",
    "script",
    "expected",
    "manifest",
    "predicate_profile",
    "excluded_top_dirs",
    "extra_source_arg",
}
RECEIPT_SCHEMA = "riscon.parallax.irc-receipt.v2"
PACK_SCHEMA = "riscon.parallax.pack-sample-receipt.v2"
ALLOWED_TRACKS = {"IRC-SOTA", "IRC-D5", "IRC-D4", "IRC-CANDIDATE", "NON-IRC"}
ELIGIBLE_TRACKS = {"IRC-SOTA", "IRC-D5", "IRC-D4"}
KNOWN_FAMILIES = {"anthropic", "openai", "google", "deepseek", "xai", "meta", "mistral"}
KNOWN_MODES = {"quick", "full"}
VALID_PREDICATE_PROFILES = {"builtin:sillok", "builtin:pq-verify", "builtin:compound-reinsurance", "declarative:v1"}
VALID_SINGLE_VERDICTS = {"PASS", "FAIL", "ERROR", "PENDING"}
VALID_PACK_VERDICTS = {"SAMPLED_ASSETS_PASS", "FAIL", "NO_ACTIVE_RUNNERS", "INSUFFICIENT_ACTIVE_RUNNERS"}
SILLOK_ID_RE = re.compile(r"^S-\d{8}-\d{4,}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MODE_TIMEOUT_S = {"quick": 240, "full": 1500}
MAX_CAPTURE_BYTES = 1_048_576
VOLATILE_KEYS = {
    "run_id",
    "verified_at_utc",
    "evaluated_at_utc",
    "elapsed_s",
    "environment",
    "diagnostics",
    "admission_status",
    "admissions_sha256",
    "receipt_sha256",
    "deterministic_result_sha256",
}
INTEGRITY_NOTE = (
    "Unkeyed SHA-256 detects accidental corruption and checks deterministic result equivalence only; "
    "external non-repudiation requires Sillok RFC 3161 commitment or independent third-party replay."
)


def _exact_typed_equal(actual, expected) -> bool:
    """Recursive exact type-and-value equality (bool and int are strictly distinct)."""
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


def read_regular_file_nofollow(path: pathlib.Path, max_bytes: int = 32 * 1024 * 1024) -> bytes:
    """Atomically open a regular file with O_NOFOLLOW | O_NONBLOCK, enforce S_ISREG via fstat,
    and read bounded bytes from that single descriptor (V17-M1 / F17-I4)."""
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "NOT_REGULAR_FILE", str(path))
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
                raise ValueError(f"FILE_EXCEEDS_MAX_BYTES:{path.name}")
            chunks.append(chunk)
    return b"".join(chunks)


def load_runner_bindings(bindings_path: pathlib.Path = BINDINGS_PATH) -> dict[str, dict]:
    """Load and strictly validate externalized runner bindings (freezing verify_pack.py across all 159 assets)."""
    try:
        raw_bytes = read_regular_file_nofollow(bindings_path)
        raw = strict_json_loads(raw_bytes.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"RUNNER_BINDINGS_LOAD_ERROR:{exc}") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != "riscon.parallax.runner-bindings.v1":
        raise ValueError("RUNNER_BINDINGS_SCHEMA_INVALID")
    entries = raw.get("bindings")
    if not isinstance(entries, dict):
        raise ValueError("RUNNER_BINDINGS_NOT_OBJECT")
    validated: dict[str, dict] = {}
    for aid, b in entries.items():
        if not isinstance(aid, str) or not aid or not isinstance(b, dict):
            raise ValueError("RUNNER_BINDING_ENTRY_INVALID")
        unknown_b = sorted(set(b.keys()) - RUNNER_BINDING_ALLOWED_KEYS)
        if unknown_b:
            raise ValueError(f"RUNNER_BINDING_UNKNOWN_KEYS:{aid}:{','.join(unknown_b)}")
        for req in ("kit_dir", "script", "expected", "manifest", "predicate_profile"):
            v = b.get(req)
            if not isinstance(v, str) or not v:
                raise ValueError(f"RUNNER_BINDING_MISSING:{aid}:{req}")
        if b["predicate_profile"] not in VALID_PREDICATE_PROFILES:
            raise ValueError(f"RUNNER_BINDING_UNKNOWN_PROFILE:{aid}:{b['predicate_profile']}")
        kd = pathlib.PurePosixPath(b["kit_dir"])
        if kd.is_absolute() or ".." in kd.parts:
            raise ValueError(f"RUNNER_BINDING_KIT_DIR_INVALID:{aid}")
        for pk in ("script", "expected", "manifest"):
            pp = pathlib.PurePosixPath(b[pk])
            if pp.is_absolute() or ".." in pp.parts or not pp.is_relative_to(kd):
                raise ValueError(f"RUNNER_BINDING_PATH_INVALID:{aid}:{pk}")
        excl = b.get("excluded_top_dirs", [])
        if not isinstance(excl, list) or not all(isinstance(x, str) and x and "/" not in x and x not in (".", "..") for x in excl):
            raise ValueError(f"RUNNER_BINDING_EXCLUDED_DIRS_INVALID:{aid}")
        extra_src = b.get("extra_source_arg", None)
        if extra_src is not None:
            if not isinstance(extra_src, str) or not extra_src:
                raise ValueError(f"RUNNER_BINDING_EXTRA_SRC_INVALID:{aid}")
            ep = pathlib.PurePosixPath(extra_src)
            if ep.is_absolute() or ".." in ep.parts:
                raise ValueError(f"RUNNER_BINDING_EXTRA_SRC_ESCAPE:{aid}")
        validated[aid] = {
            "kit_dir": b["kit_dir"],
            "script": b["script"],
            "expected": b["expected"],
            "manifest": b["manifest"],
            "predicate_profile": b["predicate_profile"],
            "excluded_top_dirs": list(excl),
            "extra_source_arg": extra_src,
        }
    return validated


def _resolve_bindings(root_dir: pathlib.Path = ROOT, bindings: dict[str, dict] | None = None) -> dict[str, dict]:
    if bindings is not None:
        return bindings
    candidate = root_dir / "config/runner_bindings.json"
    if candidate.is_file() and not candidate.is_symlink():
        return load_runner_bindings(candidate)
    return load_runner_bindings(BINDINGS_PATH)


def compute_runner_binding_sha256(asset_id: str, binding: dict) -> str:
    """Canonical SHA-256 of ONE asset's normalized runner binding entry (V16-H1 / I1)."""
    payload = {
        "schema_version": "riscon.parallax.runner-bindings.v1",
        "asset_id": asset_id,
        "binding": {
            "kit_dir": binding["kit_dir"],
            "script": binding["script"],
            "expected": binding["expected"],
            "manifest": binding["manifest"],
            "predicate_profile": binding["predicate_profile"],
            "excluded_top_dirs": list(binding.get("excluded_top_dirs", [])),
            "extra_source_arg": binding.get("extra_source_arg", None),
        },
    }
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def load_admissions_snapshot(admissions_path: pathlib.Path = ADMISSIONS_PATH) -> tuple[dict | None, str, str | None]:
    """Read admissions bytes ONCE via O_NOFOLLOW|O_NONBLOCK; derive digest and parsed object from those bytes (V16-M2 / V17-M1 / F17-I4)."""
    try:
        raw = read_regular_file_nofollow(admissions_path)
    except FileNotFoundError:
        return None, "", None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "", "SYMLINK"
        return None, "", f"IO_ERROR:{exc}"
    except ValueError as exc:
        return None, "", f"SIZE_ERROR:{exc}"
    sha = hashlib.sha256(raw).hexdigest()
    try:
        obj = strict_json_loads(raw.decode("utf-8"))
    except ValueError as exc:
        return None, sha, f"PARSE_ERROR:{exc}"
    if not isinstance(obj, dict):
        return None, sha, "NOT_OBJECT"
    return obj, sha, None


def get_expected_kit_policy(
    asset_id: str,
    admissions_path: pathlib.Path = ADMISSIONS_PATH,
    adm_snapshot: tuple[dict | None, str, str | None] | None = None,
) -> str | None:
    if not isinstance(asset_id, str):
        return None
    adm, _, err = adm_snapshot if adm_snapshot is not None else load_admissions_snapshot(admissions_path)
    if err is not None or not isinstance(adm, dict) or adm.get("schema_version") != "riscon.parallax.admissions.v2":
        return None
    assets = adm.get("assets")
    if not isinstance(assets, dict):
        return None
    entry = assets.get(asset_id)
    if not isinstance(entry, dict):
        return None
    pol = entry.get("kit_verification_policy")
    return pol if isinstance(pol, str) and pol else None


def _is_int(val) -> bool:
    return type(val) is int


def _is_exact_int_list(val) -> bool:
    return isinstance(val, list) and all(type(x) is int for x in val)


def _is_exact_int_dict(val) -> bool:
    return isinstance(val, dict) and all(isinstance(k, str) and type(v) is int for k, v in val.items())


def _is_hex64(val) -> bool:
    return isinstance(val, str) and bool(HEX64_RE.fullmatch(val))


def _is_mode_list(val) -> bool:
    return isinstance(val, list) and all(isinstance(m, str) and m in KNOWN_MODES for m in val) and len(val) == len(set(val))


def strict_json_loads(raw: str):
    def no_dupes(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"DUPLICATE_JSON_KEY:{k}")
            out[k] = v
        return out

    def reject_const(c):
        raise ValueError(f"NONSTANDARD_JSON_CONSTANT:{c}")

    return json.loads(raw, object_pairs_hook=no_dupes, parse_constant=reject_const)


def strict_json_load_file(path: pathlib.Path):
    return strict_json_loads(path.read_text(encoding="utf-8"))


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def compute_deterministic_digest(obj: dict) -> str:
    def strip_volatile(x):
        if isinstance(x, dict):
            return {k: strip_volatile(v) for k, v in x.items() if k not in VOLATILE_KEYS}
        if isinstance(x, list):
            return [strip_volatile(v) for v in x]
        return x

    return hashlib.sha256(canonical_bytes(strip_volatile(obj))).hexdigest()


def seal_envelope(obj: dict) -> dict:
    out = dict(obj)
    out.pop("receipt_sha256", None)
    out.pop("deterministic_result_sha256", None)
    out["receipt_integrity_note"] = INTEGRITY_NOTE
    out["deterministic_result_sha256"] = compute_deterministic_digest(out)
    out["receipt_sha256"] = hashlib.sha256(canonical_bytes(out)).hexdigest()
    return out


def atomic_write_json(out_path: pathlib.Path, obj: dict) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".receipt_", suffix=".tmp", dir=str(out_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, out_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def redact_text(msg: str) -> str:
    msg = re.sub(r"/(Users|Volumes|opt|private|var|tmp|etc|usr)/[^\n:'\"]+", "<REDACTED_PATH>", msg)
    return msg[-300:]


def resolve_python_interpreter() -> str:
    if sys.version_info >= (3, 10):
        return sys.executable
    for cand in ("python3", "python3.13", "python3.12", "python3.11", "python3.10", "/opt/homebrew/bin/python3"):
        exe = shutil.which(cand) if not cand.startswith("/") else (cand if pathlib.Path(cand).exists() else None)
        if exe:
            p = subprocess.run([exe, "-c", "import sys; print(sys.version_info[:2] >= (3, 10))"], capture_output=True, text=True, timeout=5)
            if p.returncode == 0 and p.stdout.strip() == "True":
                return exe
    raise RuntimeError("PYTHON_3_10_OR_NEWER_REQUIRED")


def load_and_validate_registry(
    reg_path: pathlib.Path = REG_PATH,
    bindings: dict[str, dict] | None = None,
) -> tuple[list[dict], dict[str, dict], str]:
    """Read registry bytes ONCE via O_NOFOLLOW|O_NONBLOCK; hash and parse those exact bytes (V16-M1 / V17-M1)."""
    try:
        reg_raw = read_regular_file_nofollow(reg_path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"REGISTRY_LOAD_ERROR:{exc}") from exc
    reg_sha = hashlib.sha256(reg_raw).hexdigest()
    rows = [strict_json_loads(ln) for ln in reg_raw.decode("utf-8").splitlines() if ln.strip()]
    by_id: dict[str, dict] = {}
    for r in rows:
        if not isinstance(r, dict):
            raise ValueError("REGISTRY_ROW_NOT_OBJECT")
        for req in ("asset_id", "irc_track", "domain_pack", "oracle_tier"):
            if not isinstance(r.get(req), str) or not r[req]:
                raise ValueError(f"REGISTRY_MISSING_FIELD:{req}")
        if r["irc_track"] not in ALLOWED_TRACKS:
            raise ValueError(f"REGISTRY_UNKNOWN_TRACK:{r['irc_track']}")
        aid = r["asset_id"]
        if aid in by_id:
            raise ValueError(f"DUPLICATE_ASSET_ID:{aid}")
        by_id[aid] = r
    active_bindings = _resolve_bindings(ROOT, bindings)
    for aid in active_bindings:
        if aid not in by_id or by_id[aid]["irc_track"] not in ELIGIBLE_TRACKS:
            raise ValueError(f"BINDING_NOT_ELIGIBLE_IN_REGISTRY:{aid}")
    return rows, by_id, reg_sha


def _check_no_symlinks_under(base: pathlib.Path, rel: pathlib.PurePosixPath) -> bool:
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return False
    return True


def verify_kit_release_manifest(
    asset_id: str,
    root_dir: pathlib.Path = ROOT,
    snapshot_dest: pathlib.Path | None = None,
    bindings: dict[str, dict] | None = None,
) -> tuple[bool, dict]:
    """Verify kit release_manifest.json closed-world with full component symlink checks from root_dir.
    When snapshot_dest is provided, copies all manifest-listed files (and release_manifest.json) to
    snapshot_dest FIRST and verifies destination SHA-256s on disk (eliminating TOCTOU)."""
    active_bindings = _resolve_bindings(root_dir, bindings)
    if not isinstance(asset_id, str) or asset_id not in active_bindings:
        return False, {"error": f"UNBOUND_ASSET:{asset_id}"}
    b = active_bindings[asset_id]
    kit_rel = pathlib.PurePosixPath(b["kit_dir"])
    if not _check_no_symlinks_under(root_dir, kit_rel):
        return False, {"error": "KIT_PATH_COMPONENT_SYMLINK_FORBIDDEN"}
    kit_dir = root_dir / b["kit_dir"]
    if not kit_dir.is_dir():
        return False, {"error": "KIT_DIR_INVALID"}
    kit_resolved = kit_dir.resolve()
    mpath = root_dir / b["manifest"]
    # Read manifest bytes ONCE via O_NOFOLLOW|O_NONBLOCK; parse, hash, and write those identical bytes to snapshot (V14-H1 / V17-M1)
    try:
        manifest_raw = read_regular_file_nofollow(mpath)
        manifest = strict_json_loads(manifest_raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        return False, {"error": f"RELEASE_MANIFEST_PARSE_ERROR:{exc}"}
    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
    if not isinstance(manifest, dict):
        return False, {"error": "RELEASE_MANIFEST_NOT_OBJECT"}
    if manifest.get("schema_version") != "riscon.parallax.release-manifest.v1":
        return False, {"error": "RELEASE_MANIFEST_SCHEMA_MISMATCH"}
    if manifest.get("asset_id") != asset_id or not isinstance(manifest.get("release_id"), str) or not manifest["release_id"]:
        return False, {"error": "RELEASE_MANIFEST_IDENTITY_MISMATCH"}
    files = manifest.get("files")
    if not isinstance(files, dict) or not files or not _is_int(manifest.get("file_count")) or manifest["file_count"] != len(files):
        return False, {"error": "RELEASE_MANIFEST_COUNT_MISMATCH"}

    script_rel = pathlib.Path(b["script"]).relative_to(b["kit_dir"]).as_posix()
    exp_rel = pathlib.Path(b["expected"]).relative_to(b["kit_dir"]).as_posix()
    if script_rel not in files or exp_rel not in files:
        return False, {"error": "RELEASE_MANIFEST_MISSING_MANDATORY_FILES"}

    # Check excluded top-level dirs & extra_source_arg symlinks BEFORE exclusion (P13-M1)
    excl_top = set(b.get("excluded_top_dirs", []))
    for top_name in sorted(excl_top):
        if (kit_dir / top_name).is_symlink():
            return False, {"error": f"KIT_SOURCE_SYMLINK_FORBIDDEN:{top_name}"}
    extra_src_rel = b.get("extra_source_arg")
    if extra_src_rel and not _check_no_symlinks_under(kit_dir, pathlib.PurePosixPath(extra_src_rel)):
        return False, {"error": "KIT_SOURCE_SYMLINK_FORBIDDEN"}

    actual_rel_files: set[str] = set()
    for fp in sorted(kit_dir.rglob("*")):
        rel = fp.relative_to(kit_dir)
        if excl_top and rel.parts and rel.parts[0] in excl_top:
            continue
        if fp.is_symlink():
            return False, {"error": f"KIT_SYMLINK_FORBIDDEN:{rel.as_posix()}"}
        if fp.name == ".DS_Store":
            continue
        if fp.is_dir():
            if fp.name == "__pycache__":
                return False, {"error": f"KIT_PYCACHE_FORBIDDEN:{rel.as_posix()}"}
            continue
        rel_str = rel.as_posix()
        if rel_str == "release_manifest.json":
            continue
        actual_rel_files.add(rel_str)

    if actual_rel_files != set(files.keys()):
        extra = sorted(actual_rel_files - set(files.keys()))
        missing = sorted(set(files.keys()) - actual_rel_files)
        return False, {"error": f"CLOSED_WORLD_MANIFEST_MISMATCH:extra={extra[:3]} missing={missing[:3]}"}

    if snapshot_dest is not None:
        snapshot_dest.mkdir(parents=True, exist_ok=True)
        (snapshot_dest / "release_manifest.json").write_bytes(manifest_raw)

    for rel_str, exp_sha in sorted(files.items()):
        if not _is_hex64(exp_sha):
            return False, {"error": f"MANIFEST_BAD_HEX64:{rel_str}"}
        rel = pathlib.PurePosixPath(rel_str)
        if rel.is_absolute() or ".." in rel.parts or not _check_no_symlinks_under(kit_dir, rel):
            return False, {"error": f"MANIFEST_PATH_INVALID:{rel_str}"}
        src = (kit_dir / rel_str).resolve()
        if not src.is_relative_to(kit_resolved) or not src.is_file():
            return False, {"error": f"MANIFEST_FILE_INVALID:{rel_str}"}
        if snapshot_dest is not None:
            dst = snapshot_dest / rel_str
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            if sha256_file(dst) != exp_sha:
                return False, {"error": f"SNAPSHOT_SHA256_MISMATCH:{rel_str}"}
        else:
            if sha256_file(src) != exp_sha:
                return False, {"error": f"MANIFEST_SHA256_MISMATCH:{rel_str}"}

    target_base = snapshot_dest if snapshot_dest is not None else kit_dir
    return True, {
        "release_id": manifest["release_id"],
        "release_manifest_sha256": manifest_sha,
        "runner_sha256": sha256_file(target_base / script_rel),
        "expected_metrics_sha256": sha256_file(target_base / exp_rel),
        "runner_binding_sha256": compute_runner_binding_sha256(asset_id, b),
        "verify_pack_sha256": sha256_file(pathlib.Path(__file__).resolve()),
    }


def resolve_admission_status(
    asset_id: str,
    mode: str,
    closure: dict,
    admissions_path: pathlib.Path = ADMISSIONS_PATH,
    adm_snapshot: tuple[dict | None, str, str | None] | None = None,
) -> str:
    """Constitutional M0 admission gate enforcing:
    - Exact schema, status=='ADMITTED_M0', exact release_id, valid maker_family
    - Typed mode lists: approved_modes <= supported_modes, mode in approved_modes
    - Exact live release_manifest_sha256, runner_sha256, runner_binding_sha256, verify_pack_sha256 binding
    - >=2 structured judge objects with distinct non-maker families, distinct valid Sillok
      seal IDs, PASS_0H_0M_0L, exact int 0H/0M/0L, typed audited_modes list containing mode,
      and matching live closure hashes.
    """
    if mode not in KNOWN_MODES:
        return "CANDIDATE_UNKNOWN_MODE"
    adm, _, err = adm_snapshot if adm_snapshot is not None else load_admissions_snapshot(admissions_path)
    if err is not None:
        return "CANDIDATE_ADMISSIONS_PARSE_ERROR"
    if not isinstance(adm, dict) or adm.get("schema_version") != "riscon.parallax.admissions.v2":
        return "CANDIDATE"
    assets = adm.get("assets")
    if not isinstance(assets, dict):
        return "CANDIDATE"
    entry = assets.get(asset_id)
    if not isinstance(entry, dict) or entry.get("status") != "ADMITTED_M0":
        return "CANDIDATE"

    maker_family = entry.get("maker_family")
    if not isinstance(maker_family, str) or maker_family not in KNOWN_FAMILIES:
        return "CANDIDATE_INVALID_MAKER_FAMILY"

    if entry.get("release_id") != closure.get("release_id"):
        return "CANDIDATE_RELEASE_ID_MISMATCH"

    if (
        entry.get("release_manifest_sha256") != closure.get("release_manifest_sha256")
        or entry.get("runner_sha256") != closure.get("runner_sha256")
        or entry.get("runner_binding_sha256") != closure.get("runner_binding_sha256")
        or entry.get("verify_pack_sha256") != closure.get("verify_pack_sha256")
    ):
        return "CANDIDATE_DRIFTED"

    supported_modes = entry.get("supported_modes")
    approved_modes = entry.get("approved_modes")
    if not _is_mode_list(supported_modes) or not supported_modes or not _is_mode_list(approved_modes):
        return "CANDIDATE_INVALID_MODE_CONFIG"
    if not set(approved_modes).issubset(set(supported_modes)):
        return "CANDIDATE_APPROVED_EXCEEDS_SUPPORTED"
    if mode not in approved_modes:
        return "CANDIDATE_MODE_NOT_ADMITTED"

    judges = entry.get("non_maker_judge_receipts")
    if not isinstance(judges, list) or len(judges) < 2:
        return "CANDIDATE_INSUFFICIENT_JUDGES"

    valid_families: set[str] = set()
    valid_seals: set[str] = set()
    for j in judges:
        if not isinstance(j, dict):
            return "CANDIDATE_INVALID_JUDGE_RECORD"
        jf = j.get("judge_family")
        if not isinstance(jf, str) or jf not in KNOWN_FAMILIES or jf == maker_family:
            return "CANDIDATE_JUDGE_FAMILY_VIOLATION"
        if j.get("verdict") != "PASS_0H_0M_0L":
            return "CANDIDATE_JUDGE_NOT_ZERO_FINDING"
        if not (
            _is_int(j.get("findings_h")) and j["findings_h"] == 0
            and _is_int(j.get("findings_m")) and j["findings_m"] == 0
            and _is_int(j.get("findings_l")) and j["findings_l"] == 0
        ):
            return "CANDIDATE_JUDGE_NONZERO_FINDINGS"
        seal_id = j.get("sillok_seal_id")
        if not isinstance(seal_id, str) or not SILLOK_ID_RE.fullmatch(seal_id):
            return "CANDIDATE_JUDGE_INVALID_SEAL_ID"
        if (
            j.get("release_manifest_sha256") != closure.get("release_manifest_sha256")
            or j.get("runner_sha256") != closure.get("runner_sha256")
            or j.get("runner_binding_sha256") != closure.get("runner_binding_sha256")
            or j.get("verify_pack_sha256") != closure.get("verify_pack_sha256")
        ):
            return "CANDIDATE_JUDGE_HASH_DRIFT"
        aud_modes = j.get("audited_modes")
        if not _is_mode_list(aud_modes) or mode not in aud_modes:
            return "CANDIDATE_JUDGE_MODE_MISMATCH"
        valid_families.add(jf)
        valid_seals.add(seal_id)

    if len(valid_families) < 2:
        return "CANDIDATE_DUPLICATE_JUDGE_FAMILY"
    if len(valid_seals) != len(judges):
        return "CANDIDATE_DUPLICATE_SEAL_ID"
    return "ADMITTED_M0"


def validate_asset_receipt(
    asset_id: str,
    mode: str,
    parsed: dict,
    exp_override: object = _NO_OVERRIDE,
    bindings: dict[str, dict] | None = None,
    admissions_path: pathlib.Path = ADMISSIONS_PATH,
    root_dir: pathlib.Path = ROOT,
    adm_snapshot: tuple[dict | None, str, str | None] | None = None,
) -> tuple[bool, list[str]]:
    """Strict typed validation of every material receipt field against kit expected_metrics.json."""
    errs: list[str] = []
    active_bindings = _resolve_bindings(root_dir, bindings)
    if not isinstance(asset_id, str) or asset_id not in active_bindings:
        return False, ["UNREGISTERED_ASSET_VALIDATOR"]
    b = active_bindings[asset_id]
    if exp_override is not _NO_OVERRIDE:
        exp = exp_override
    else:
        try:
            exp = strict_json_load_file(root_dir / b["expected"])
        except (OSError, ValueError) as exc:
            return False, [f"EXPECTED_METRICS_LOAD_ERROR:{exc}"]
    if not isinstance(exp, dict):
        return False, ["EXPECTED_METRICS_NOT_OBJECT"]

    # Bind kit verification_policy (Fable V15-L2 / Astra V16-M2): require strict agreement if both are declared
    exp_pol_raw = exp.get("kit_verification_policy")
    if exp_pol_raw is not None and (not isinstance(exp_pol_raw, str) or not exp_pol_raw):
        errs.append("KIT_VERIFICATION_POLICY_SPEC_INVALID")
    adm_pol = get_expected_kit_policy(asset_id, admissions_path, adm_snapshot=adm_snapshot)
    if isinstance(exp_pol_raw, str) and exp_pol_raw and adm_pol is not None and exp_pol_raw != adm_pol:
        errs.append("KIT_VERIFICATION_POLICY_CONFLICT")
    exp_kit_policy = adm_pol if adm_pol is not None else (exp_pol_raw if isinstance(exp_pol_raw, str) and exp_pol_raw else None)
    if not isinstance(exp_kit_policy, str) or parsed.get("verification_policy") != exp_kit_policy:
        errs.append("KIT_VERIFICATION_POLICY_MISMATCH")

    if parsed.get("oracle_tier") != exp.get("oracle_tier"):
        errs.append("ORACLE_TIER_MISMATCH")
    exp_supported_modes = exp.get("supported_modes")
    if not _is_mode_list(exp_supported_modes) or mode not in exp_supported_modes:
        errs.append("UNSUPPORTED_MODE")

    pos = parsed.get("positives")
    neg = parsed.get("negative_controls")
    inp = parsed.get("input_sha256")
    if not isinstance(pos, dict) or not isinstance(neg, dict) or not isinstance(inp, dict):
        return False, ["MISSING_POSITIVES_NEGATIVES_OR_INPUTS"]
    if not all(isinstance(k, str) and _is_hex64(v) for k, v in inp.items()):
        errs.append("INVALID_INPUT_SHA256_FORMAT")

    profile = b["predicate_profile"]
    if profile == "builtin:sillok":
        if inp != exp["pinned_fixture_sha256"]:
            errs.append("SILLOK_INPUT_HASH_MAP_MISMATCH")
        if not _is_int(pos.get("chain_records_verified")) or pos["chain_records_verified"] != 3:
            errs.append("SILLOK_CHAIN_COUNT")
        if (
            not _is_exact_int_list(pos.get("chain_sequences_verified"))
            or pos["chain_sequences_verified"] != exp["expected_sequences"]
            or pos.get("chain_ids_verified") != exp["expected_record_ids"]
        ):
            errs.append("SILLOK_CHAIN_SEQS_OR_IDS")
        if pos.get("chain_errors") != [] or pos.get("target_id") != exp["expected_target_id"]:
            errs.append("SILLOK_CHAIN_ERRORS_OR_TARGET_ID")
        if pos.get("line_hash_recomputed_ok") is not True or pos.get("target_line_sha256_match") is not True:
            errs.append("SILLOK_LINE_HASH_OR_TARGET")
        if pos.get("tsq_hash_algorithm_oid_sha256_ok") is not True or pos.get("tsq_digest_matches_commitment") is not True:
            errs.append("SILLOK_TSQ_OID_OR_DIGEST")
        root_fp = pos.get("root_ca_der_sha256")
        if (
            pos.get("pinned_root_ca_ok") is not True
            or not isinstance(root_fp, dict)
            or root_fp.get("digicert") != exp["pinned_root_ca_der_sha256"]["digicert_trusted_root_g4"]
            or root_fp.get("certum") != exp["pinned_root_ca_der_sha256"]["certum_trusted_network_ca"]
        ):
            errs.append("SILLOK_ROOT_CA_PINS_MISMATCH")
        if not (_is_int(pos.get("digicert_openssl_verify_rc")) and pos["digicert_openssl_verify_rc"] == 0):
            errs.append("SILLOK_DIGICERT_RC")
        if not (_is_int(pos.get("certum_openssl_verify_rc")) and pos["certum_openssl_verify_rc"] == 0):
            errs.append("SILLOK_CERTUM_RC")
        dc_m = pos.get("digicert_tsa_metadata")
        ct_m = pos.get("certum_tsa_metadata")
        if (
            pos.get("distinct_tsa_signers_ok") is not True
            or not isinstance(dc_m, dict)
            or not isinstance(ct_m, dict)
            or dc_m.get("sid_matched_signer_cert_der_sha256") != exp["pinned_signer_cert_der_sha256"]["digicert"]
            or ct_m.get("sid_matched_signer_cert_der_sha256") != exp["pinned_signer_cert_der_sha256"]["certum"]
        ):
            errs.append("SILLOK_SID_SIGNER_PIN_MISMATCH")
        for k in (
            "neg1_der_imprint_1byte_tamper_rejected",
            "neg2_prev_hash_1byte_tamper_rejected",
            "neg3_cms_signer_sig_1byte_tamper_rejected",
            "neg4_record_5459_content_tamper_rejected",
            "neg5_rehashed_chain_rejected_by_target_and_tsq",
            "neg6_certum_der_imprint_1byte_tamper_rejected",
        ):
            if neg.get(k) is not True:
                errs.append(f"SILLOK_NEG_FAIL:{k}")
    elif profile == "builtin:pq-verify":
        exp_c = exp["expected_counts"]
        exp_n = exp_c["quick_vectors_per_engine"] if mode == "quick" else exp_c["full_vectors_per_engine"]
        exp_stds = ["FIPS203", "FIPS204"] if mode == "quick" else ["FIPS203", "FIPS204", "FIPS205"]
        exp_inp = {"archive_tree_sha256": exp["expected_archive_tree_sha256"]}
        for fn, meta in exp["pinned_vectors"].items():
            exp_inp[f"vectors/{fn}"] = meta["sha256"]
        if inp != exp_inp:
            errs.append("PQ_INPUT_HASH_MAP_MISMATCH")
        if parsed.get("repo_commit") != exp["expected_repo_commit"] or parsed.get("covered_standards") != exp_stds:
            errs.append("PQ_COMMIT_OR_STANDARDS_MISMATCH")
        indep_c = pos.get("independent_json_counts")
        if (
            pos.get("git_commit_pinned_ok") is not True
            or pos.get("git_tree_clean") is not True
            or not (_is_int(pos.get("archive_file_count")) and pos["archive_file_count"] == exp["expected_archive_file_count"])
            or pos.get("archive_tree_sha256") != exp["expected_archive_tree_sha256"]
            or pos.get("manifest_pinned_ok") is not True
            or not (_is_int(pos.get("vector_manifest_files")) and pos["vector_manifest_files"] == 8)
            or not _is_exact_int_dict(indep_c)
            or indep_c != {"FIPS203": exp_c["ml_kem_vectors"], "FIPS204": exp_c["ml_dsa_vectors"], "FIPS205": exp_c["slh_dsa_vectors"]}
        ):
            errs.append("PQ_SOURCE_OR_MANIFEST_INVALID")
        c_sha, g_sha = pos.get("c11_results_sha256"), pos.get("go_results_sha256")
        exp_stream_sha = exp_c.get("expected_quick_results_sha256") if mode == "quick" else None
        if (
            not (_is_int(pos.get("vectors_evaluated_per_engine")) and pos["vectors_evaluated_per_engine"] == exp_n)
            or not (_is_int(pos.get("c11_passed")) and pos["c11_passed"] == exp_n)
            or not (_is_int(pos.get("go_passed")) and pos["go_passed"] == exp_n)
            or not (_is_int(pos.get("c11_go_exact_parity")) and pos["c11_go_exact_parity"] == exp_n)
            or not _is_hex64(c_sha)
            or not _is_hex64(g_sha)
            or c_sha != g_sha
            or (exp_stream_sha is not None and c_sha != exp_stream_sha)
            or not (_is_int(pos.get("dsa_verify_official_pass_verified")) and pos["dsa_verify_official_pass_verified"] == exp_c["dsa_verify_official_pass"])
            or not (_is_int(pos.get("dsa_verify_official_fail_rejected")) and pos["dsa_verify_official_fail_rejected"] == exp_c["dsa_verify_official_fail"])
        ):
            errs.append("PQ_VECTOR_PASS_OR_PARITY_MISMATCH")
        exp_prefix = exp["pinned_negative_control_cases"]["kem_decap_expected_implicit_reject_shake256_hex"][:16]
        if neg.get("neg2_expected_shake256_prefix") != exp_prefix:
            errs.append("PQ_NEG2_ORACLE_PREFIX_MISMATCH")
        for k in (
            "neg1a_mldsa_ctilde_first_byte_tamper_rejected",
            "neg1b_mldsa_z_mid_byte_tamper_rejected",
            "neg1c_mldsa_message_byte_tamper_rejected",
            "neg2_mlkem_implicit_reject_matches_stdlib_shake256_oracle",
        ):
            if neg.get(k) is not True:
                errs.append(f"PQ_NEG_FAIL:{k}")
    elif profile == "builtin:compound-reinsurance":
        if inp != exp["pinned_fixture_sha256"]:
            errs.append("CX2_INPUT_HASH_MAP_MISMATCH")
        bnd = pos.get("boundary_1pct_rule")
        if not (_is_int(pos.get("standalone_manifest_files_verified")) and pos["standalone_manifest_files_verified"] == 22):
            errs.append("CX2_MANIFEST_FILE_COUNT")
        if not isinstance(bnd, dict) or not (_is_int(bnd.get("boundary_cases_passed")) and bnd["boundary_cases_passed"] == 6):
            errs.append("CX2_BOUNDARY_CASES")
        if (
            not (_is_int(pos.get("unittest_tests_run")) and pos["unittest_tests_run"] == len(exp["expected_pure_unittest_names"]))
            or not (_is_int(pos.get("unittest_failures")) and pos["unittest_failures"] == 0)
            or not (_is_int(pos.get("unittest_errors")) and pos["unittest_errors"] == 0)
            or not (_is_int(pos.get("unittest_skipped")) and pos["unittest_skipped"] == 0)
            or not (_is_int(pos.get("unittest_expected_failures")) and pos["unittest_expected_failures"] == 0)
            or not (_is_int(pos.get("unittest_unexpected_successes")) and pos["unittest_unexpected_successes"] == 0)
            or pos.get("unittest_names") != exp["expected_pure_unittest_names"]
        ):
            errs.append("CX2_UNITTEST_COVERAGE")
        exp_bridge_msgs = {
            "forecast.json": "forecast.json",
            "scores.json": "scores.json",
            "reconciliation.json": "reconciliation.json",
            "years.csv": "years.csv",
            "hashes.json": "unexpected release",
        }
        if (
            not (_is_int(pos.get("bridge_forecast_year")) and pos["bridge_forecast_year"] == exp["expected_bridge_year"])
            or not (_is_int(pos.get("bridge_mutations_rejected")) and pos["bridge_mutations_rejected"] == exp["expected_bridge_mutations_rejected"])
            or pos.get("bridge_rejected_error_messages") != exp_bridge_msgs
        ):
            errs.append("CX2_BRIDGE_MUTATIONS")
        ec = exp["expected_cx2"]
        if (
            not (_is_int(pos.get("cx2_conus_label_rows")) and pos["cx2_conus_label_rows"] == ec["conus_label_rows"])
            or not (_is_int(pos.get("cx2_label_derivation_mismatches")) and pos["cx2_label_derivation_mismatches"] == 0)
        ):
            errs.append("CX2_LABELS_MISMATCH")
        for vkey, exp_v in (("cx2_view_A", ec["view_A"]), ("cx2_view_B", ec["view_B"])):
            vv = pos.get(vkey)
            if not isinstance(vv, dict):
                errs.append(f"CX2_VIEW_INVALID:{vkey}")
                continue
            if (
                not (_is_int(vv.get("total_test_cells")) and vv["total_test_cells"] == ec["total_test_cells"])
                or not (_is_int(vv.get("defined_cells")) and vv["defined_cells"] == ec["defined_cells"])
                or not (_is_int(vv.get("excluded_missing_liability")) and vv["excluded_missing_liability"] == ec["excluded_missing_liability"])
                or not (_is_int(vv.get("excluded_nonpositive_liability")) and vv["excluded_nonpositive_liability"] == ec["excluded_nonpositive_liability"])
                or not (_is_int(vv.get("excluded_unknown_key")) and vv["excluded_unknown_key"] == 0)
                or not (_is_int(vv.get("events")) and vv["events"] == ec["events"])
                or vv.get("candidate_brier_6dp") != exp_v["candidate_brier_6dp"]
                or vv.get("anchor_T_brier_6dp") != exp_v["anchor_T_brier_6dp"]
                or vv.get("bias_pp_4dp") != exp_v["bias_pp_4dp"]
                or vv.get("rel_degradation_pct_4dp") != exp_v["rel_degradation_pct_4dp"]
                or vv.get("worse_than_anchor_T") is not True
            ):
                errs.append(f"CX2_METRICS_MISMATCH:{vkey}")
        if pos.get("cx2_reproduces_failed_prediction_exam_honestly") is not True:
            errs.append("CX2_FAILED_EXAM_NOT_REPRODUCED")
        for k in (
            "neg1_stored_label_tamper_rejected",
            "neg2_liability_zero_both_views_rejected",
            "neg3_high_slope_pred_tamper_rejected",
        ):
            if neg.get(k) is not True:
                errs.append(f"CX2_NEG_FAIL:{k}")
    elif profile == "declarative:v1":
        spec = exp.get("receipt_assertions")
        if not isinstance(spec, dict):
            errs.append("DECLARATIVE_SPEC_MISSING")
        else:
            unknown_keys = sorted(set(spec.keys()) - DECLARATIVE_ALLOWED_KEYS)
            if unknown_keys:
                errs.append(f"DECLARATIVE_SPEC_UNKNOWN_KEYS:{','.join(unknown_keys)}")

            pos_exact = spec.get("positives_exact")
            neg_req = spec.get("negatives_required_true")
            valid_modes = set(exp_supported_modes) if _is_mode_list(exp_supported_modes) else set()

            if not isinstance(pos_exact, dict) or not pos_exact or not all(isinstance(k, str) and k for k in pos_exact):
                errs.append("DECLARATIVE_POSITIVES_SPEC_INVALID")
            else:
                merged_pos = dict(pos_exact)
                if "mode_overrides" in spec:
                    mode_ov = spec["mode_overrides"]
                    if (
                        not isinstance(mode_ov, dict)
                        or not mode_ov
                        or not all(
                            isinstance(mk, str)
                            and mk in KNOWN_MODES
                            and mk in valid_modes
                            and isinstance(mv, dict)
                            and bool(mv)
                            and all(isinstance(pk, str) and pk for pk in mv)
                            for mk, mv in mode_ov.items()
                        )
                    ):
                        errs.append("DECLARATIVE_MODE_OVERRIDES_INVALID")
                    elif mode in mode_ov:
                        merged_pos.update(mode_ov[mode])
                for pk, pv in merged_pos.items():
                    if pk not in pos or not _exact_typed_equal(pos[pk], pv):
                        errs.append(f"DECLARATIVE_POS_MISMATCH:{pk}")

            if not isinstance(neg_req, list) or not neg_req or not all(isinstance(k, str) and k for k in neg_req):
                errs.append("DECLARATIVE_NEGATIVES_SPEC_INVALID")
            else:
                for nk in neg_req:
                    if neg.get(nk) is not True:
                        errs.append(f"DECLARATIVE_NEG_FAIL:{nk}")

            if "input_sha256_exact" in spec:
                inp_exact = spec["input_sha256_exact"]
                if (
                    not isinstance(inp_exact, dict)
                    or not inp_exact
                    or not all(isinstance(k, str) and k and _is_hex64(v) for k, v in inp_exact.items())
                ):
                    errs.append("DECLARATIVE_INPUT_SPEC_INVALID")
                elif not _exact_typed_equal(inp, inp_exact):
                    errs.append("DECLARATIVE_INPUT_SHA256_MISMATCH")
    else:
        errs.append(f"UNKNOWN_PREDICATE_PROFILE:{profile}")
    return len(errs) == 0, errs


def run_bounded_subprocess(cmd: list[str], timeout_s: int, max_bytes: int = MAX_CAPTURE_BYTES) -> tuple[int | None, str, str, str | None]:
    """Run child in isolated session with EOF-verified bounded streaming capture and unconditional killpg cleanup."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    out_buf = bytearray()
    err_buf = bytearray()
    overflow = threading.Event()

    def kill_group():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def drain(stream, buf: bytearray):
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

    err_reason: str | None = None
    try:
        try:
            rc = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            err_reason = "RUNNER_TIMEOUT"
            kill_group()
            proc.wait()
            rc = None
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        if t_out.is_alive() or t_err.is_alive():
            kill_group()
            t_out.join(timeout=2)
            t_err.join(timeout=2)
            err_reason = err_reason or "RUNNER_STREAM_EOF_TIMEOUT"
            rc = None
        if overflow.is_set():
            err_reason = "RUNNER_OUTPUT_LIMIT_EXCEEDED"
            rc = None
    finally:
        kill_group()
    return rc, out_buf.decode("utf-8", errors="replace"), err_buf.decode("utf-8", errors="replace"), err_reason


def error_receipt(asset_id: str, mode: str, code: str, detail: str = "", reg_sha: str = "") -> dict:
    return seal_envelope({
        "schema_version": RECEIPT_SCHEMA,
        "run_id": uuid.uuid4().hex,
        "verification_policy": VERIFY_PACK_POLICY,
        "asset_id": asset_id,
        "mode": mode,
        "error_code": code,
        "diagnostics": {"error_detail": redact_text(detail)},
        "registry_sha256": reg_sha,
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "runner_exit_code": 1,
        "verdict": "ERROR",
    })


def run_single(
    asset_id: str,
    mode: str,
    by_id: dict[str, dict],
    reg_sha: str,
    allow_candidates: bool,
    out_path: pathlib.Path | None,
    bindings: dict[str, dict] | None = None,
    admissions_path: pathlib.Path = ADMISSIONS_PATH,
    root_dir: pathlib.Path = ROOT,
    adm_snapshot: tuple[dict | None, str, str | None] | None = None,
) -> tuple[int, dict]:
    if asset_id not in by_id or by_id[asset_id]["irc_track"] not in ELIGIBLE_TRACKS:
        rec = error_receipt(asset_id, mode, "ASSET_NOT_IRC_ELIGIBLE", reg_sha=reg_sha)
        if out_path is not None:
            atomic_write_json(out_path, rec)
        return 2, rec

    active_bindings = _resolve_bindings(root_dir, bindings)
    if asset_id not in active_bindings:
        rec = seal_envelope({
            "schema_version": RECEIPT_SCHEMA,
            "run_id": uuid.uuid4().hex,
            "verification_policy": VERIFY_PACK_POLICY,
            "asset_id": asset_id,
            "mode": mode,
            "status": "PENDING_KIT_NOT_YET_BUILT",
            "admission_status": "PENDING",
            "registry_sha256": reg_sha,
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "runner_exit_code": 2,
            "verdict": "PENDING",
        })
        if out_path is not None:
            atomic_write_json(out_path, rec)
        return 2, rec

    py_exe = resolve_python_interpreter()
    # Acquire admissions bytes ONCE and reuse across digest, status, and kit policy validation (V16-M2)
    cur_adm_snap = adm_snapshot if adm_snapshot is not None else load_admissions_snapshot(admissions_path)
    adm_sha = cur_adm_snap[1]
    b = active_bindings[asset_id]
    script_rel = pathlib.Path(b["script"]).relative_to(b["kit_dir"]).as_posix()
    exp_rel = pathlib.Path(b["expected"]).relative_to(b["kit_dir"]).as_posix()

    # Copy verified manifest files into disposable execution snapshot (zero TOCTOU between verify & execute)
    with tempfile.TemporaryDirectory() as run_td:
        run_tdp = pathlib.Path(run_td)
        snap_kit = run_tdp / "kit"
        pyc_tmp = run_tdp / "pycache"
        pyc_tmp.mkdir()

        m_ok, closure = verify_kit_release_manifest(asset_id, root_dir, snapshot_dest=snap_kit, bindings=active_bindings)
        if not m_ok:
            rec = error_receipt(asset_id, mode, "RELEASE_MANIFEST_VERIFICATION_FAILED", str(closure), reg_sha=reg_sha)
            if out_path is not None:
                atomic_write_json(out_path, rec)
            return 1, rec

        # Load verified expected_metrics directly from execution snapshot and reject non-objects immediately (V14-M1 / V16-M3)
        try:
            snap_expected_metrics = strict_json_load_file(snap_kit / exp_rel)
        except (OSError, ValueError) as exc:
            rec = error_receipt(asset_id, mode, "EXPECTED_METRICS_PARSE_ERROR", str(exc), reg_sha=reg_sha)
            if out_path is not None:
                atomic_write_json(out_path, rec)
            return 1, rec
        if not isinstance(snap_expected_metrics, dict):
            rec = error_receipt(asset_id, mode, "EXPECTED_METRICS_NOT_OBJECT", "expected_metrics snapshot is not a JSON object", reg_sha=reg_sha)
            if out_path is not None:
                atomic_write_json(out_path, rec)
            return 1, rec

        adm_status = resolve_admission_status(asset_id, mode, closure, admissions_path, adm_snapshot=cur_adm_snap)
        if adm_status != "ADMITTED_M0" and not allow_candidates:
            rec = error_receipt(
                asset_id,
                mode,
                "ASSET_NOT_ADMITTED_M0",
                f"status={adm_status}; pass --allow-candidates to execute un-admitted candidates",
                reg_sha=reg_sha,
            )
            rec["admission_status"] = adm_status
            rec["admissions_sha256"] = adm_sha
            rec = seal_envelope(rec)
            if out_path is not None:
                atomic_write_json(out_path, rec)
            return 2, rec

        cmd = [py_exe, "-IB", "-X", f"pycache_prefix={pyc_tmp}", str(snap_kit / script_rel), "--mode", mode]
        if b.get("extra_source_arg"):
            cmd.extend(["--source-dir", str(root_dir / b["kit_dir"] / b["extra_source_arg"])])

        try:
            rc, stdout_txt, stderr_txt, bound_err = run_bounded_subprocess(cmd, timeout_s=MODE_TIMEOUT_S[mode])
        except OSError as exc:
            rec = error_receipt(asset_id, mode, "RUNNER_OS_ERROR", str(exc), reg_sha=reg_sha)
            if out_path is not None:
                atomic_write_json(out_path, rec)
            return 1, rec

    if bound_err is not None or rc is None:
        rec = error_receipt(asset_id, mode, bound_err or "RUNNER_ABORTED", stderr_txt, reg_sha=reg_sha)
        if out_path is not None:
            atomic_write_json(out_path, rec)
        return 1, rec

    try:
        parsed = strict_json_loads(stdout_txt)
    except ValueError as exc:
        rec = error_receipt(asset_id, mode, "RUNNER_INVALID_JSON", f"{exc}; stderr={stderr_txt}", reg_sha=reg_sha)
        if out_path is not None:
            atomic_write_json(out_path, rec)
        return 1, rec

    if not isinstance(parsed, dict):
        rec = error_receipt(asset_id, mode, "RUNNER_NON_OBJECT_JSON", reg_sha=reg_sha)
        if out_path is not None:
            atomic_write_json(out_path, rec)
        return 1, rec

    reg_row = by_id[asset_id]
    envelope_ok = (
        parsed.get("schema_version") == RECEIPT_SCHEMA
        and parsed.get("asset_id") == asset_id
        and parsed.get("mode") == mode
        and parsed.get("release_id") == closure["release_id"]
        and parsed.get("irc_track") == reg_row["irc_track"]
        and parsed.get("verdict") == "PASS"
    )
    pred_ok, pred_errs = (
        validate_asset_receipt(
            asset_id,
            mode,
            parsed,
            exp_override=snap_expected_metrics,
            bindings=active_bindings,
            admissions_path=admissions_path,
            root_dir=root_dir,
            adm_snapshot=cur_adm_snap,
        )
        if envelope_ok
        else (False, ["ENVELOPE_OR_VERDICT_NOT_PASS"])
    )
    final_ok = (rc == 0) and envelope_ok and pred_ok

    parsed["admission_status"] = adm_status
    parsed["admissions_sha256"] = adm_sha
    parsed["registry_sha256"] = reg_sha
    parsed["closure_sha256"] = closure
    parsed["runner_exit_code"] = rc
    parsed["predicate_validation_errors"] = pred_errs
    if not final_ok and parsed.get("verdict") == "PASS":
        parsed["verdict"] = "FAIL"

    sealed = seal_envelope(parsed)
    if out_path is not None:
        atomic_write_json(out_path, sealed)
    return (0 if final_ok else (rc if rc != 0 else 1)), sealed


def cmd_list(
    rows: list[dict],
    reg_sha: str,
    mode: str,
    bindings: dict[str, dict] | None = None,
    adm_snapshot: tuple[dict | None, str, str | None] | None = None,
) -> int:
    active_bindings = _resolve_bindings(ROOT, bindings)
    adm_snap = adm_snapshot if adm_snapshot is not None else load_admissions_snapshot(ADMISSIONS_PATH)
    admitted: list[str] = []
    candidates: list[str] = []
    manifest_errors: dict[str, str] = {}
    for aid in sorted(active_bindings):
        m_ok, closure = verify_kit_release_manifest(aid, ROOT, bindings=active_bindings)
        if not m_ok:
            manifest_errors[aid] = str(closure.get("error", "MANIFEST_ERROR"))
            continue
        st = resolve_admission_status(aid, mode, closure, ADMISSIONS_PATH, adm_snapshot=adm_snap)
        if st == "ADMITTED_M0":
            admitted.append(aid)
        else:
            candidates.append(aid)

    packs = collections.defaultdict(list)
    for r in rows:
        if r.get("irc_track") in ELIGIBLE_TRACKS:
            packs[r["domain_pack"]].append(r)

    summary = {
        "schema_version": "riscon.parallax.verify-pack-list.v2",
        "mode": mode,
        "registry_sha256": reg_sha,
        "irc_eligible_total": sum(len(v) for v in packs.values()),
        "admitted_m0_runners": admitted,
        "candidate_runners": candidates,
        "manifest_errors": manifest_errors,
        "packs": {
            p: {
                "eligible_count": len(lst),
                "flagship_e3_count": sum(1 for x in lst if x.get("flagship_e3")),
                "admitted_m0": [x["asset_id"] for x in lst if x["asset_id"] in admitted],
                "candidates": [x["asset_id"] for x in lst if x["asset_id"] in candidates],
                "pending_count": sum(1 for x in lst if x["asset_id"] not in active_bindings),
            }
            for p, lst in sorted(packs.items())
        },
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _verify_single_receipt_obj(
    data: dict,
    by_id: dict[str, dict],
    live_reg_sha: str,
    against_live: bool,
    admissions_path: pathlib.Path = ADMISSIONS_PATH,
    root_dir: pathlib.Path = ROOT,
    bindings: dict[str, dict] | None = None,
    adm_snapshot: tuple[dict | None, str, str | None] | None = None,
) -> tuple[bool, list[str], str]:
    errs: list[str] = []
    verdict = data.get("verdict")
    if not isinstance(verdict, str) or verdict not in VALID_SINGLE_VERDICTS:
        return False, ["INVALID_OR_UNKNOWN_VERDICT"], str(verdict)

    claimed_sha = data.get("receipt_sha256")
    claimed_det = data.get("deterministic_result_sha256")
    check_copy = dict(data)
    check_copy.pop("receipt_sha256", None)
    if claimed_sha != hashlib.sha256(canonical_bytes(check_copy)).hexdigest():
        errs.append("RECEIPT_SHA256_MISMATCH")
    if claimed_det != compute_deterministic_digest(check_copy):
        errs.append("DETERMINISTIC_RESULT_SHA256_MISMATCH")

    aid = data.get("asset_id")
    mode = data.get("mode")
    if not isinstance(aid, str) or aid not in by_id:
        errs.append("ASSET_NOT_IN_REGISTRY")
        return False, errs, verdict
    if not isinstance(mode, str) or mode not in KNOWN_MODES:
        errs.append("INVALID_MODE")
        return False, errs, verdict

    active_bindings = _resolve_bindings(root_dir, bindings)
    cur_adm_snap = adm_snapshot if adm_snapshot is not None else load_admissions_snapshot(admissions_path)

    # Under --against-live, construct ONE verified disposable snapshot and reuse both its
    # expected_metrics and closure across predicate and live-consistency checks (V15-M1 / V15-M2 / V16-M3).
    snap_exp_override: object = _NO_OVERRIDE
    snap_exp_err: str | None = None
    live_m_ok: bool | None = None
    live_closure: dict = {}

    if against_live:
        if data.get("registry_sha256") != live_reg_sha:
            errs.append("LIVE_REGISTRY_SHA256_DRIFT")
        if aid in active_bindings:
            b = active_bindings[aid]
            exp_rel = pathlib.Path(b["expected"]).relative_to(b["kit_dir"]).as_posix()
            with tempfile.TemporaryDirectory() as vtd:
                snap_kit = pathlib.Path(vtd) / "kit"
                live_m_ok, live_closure = verify_kit_release_manifest(
                    aid, root_dir=root_dir, snapshot_dest=snap_kit, bindings=active_bindings
                )
                if live_m_ok:
                    try:
                        parsed_exp = strict_json_load_file(snap_kit / exp_rel)
                    except (OSError, ValueError) as exc:
                        snap_exp_err = f"LIVE_EXPECTED_METRICS_PARSE_ERROR:{exc}"
                    else:
                        if not isinstance(parsed_exp, dict):
                            snap_exp_err = "EXPECTED_METRICS_NOT_OBJECT"
                        else:
                            snap_exp_override = parsed_exp
        elif data.get("admission_status") not in (None, "PENDING"):
            errs.append("LIVE_UNBOUND_ASSET_INVALID_ADMISSION_STATUS")

    if verdict == "PASS":
        if not (_is_int(data.get("runner_exit_code")) and data["runner_exit_code"] == 0):
            errs.append("NONZERO_RUNNER_EXIT_ON_PASS")
        if data.get("predicate_validation_errors") != []:
            errs.append("NONEMPTY_PREDICATE_ERRORS_ON_PASS")
        if data.get("irc_track") != by_id[aid]["irc_track"]:
            errs.append("IRC_TRACK_MISMATCH")
        if against_live and aid in active_bindings:
            if not live_m_ok:
                errs.append("LIVE_MANIFEST_INVALID")
            elif snap_exp_err is not None:
                errs.append(snap_exp_err)
            else:
                p_ok, p_errs = validate_asset_receipt(
                    aid,
                    mode,
                    data,
                    exp_override=snap_exp_override,
                    bindings=active_bindings,
                    admissions_path=admissions_path,
                    root_dir=root_dir,
                    adm_snapshot=cur_adm_snap,
                )
                if not p_ok:
                    errs.extend(p_errs)
        else:
            p_ok, p_errs = validate_asset_receipt(
                aid,
                mode,
                data,
                bindings=active_bindings,
                admissions_path=admissions_path,
                root_dir=root_dir,
                adm_snapshot=cur_adm_snap,
            )
            if not p_ok:
                errs.extend(p_errs)

    if against_live and aid in active_bindings:
        makes_closure_or_admission_claim = (
            verdict == "PASS"
            or "closure_sha256" in data
            or "release_id" in data
            or data.get("admission_status") == "ADMITTED_M0"
        )
        if not live_m_ok:
            if makes_closure_or_admission_claim and "LIVE_MANIFEST_INVALID" not in errs:
                errs.append("LIVE_MANIFEST_INVALID")
        else:
            if verdict == "PASS" or "closure_sha256" in data:
                if data.get("closure_sha256") != live_closure:
                    errs.append("LIVE_CLOSURE_DRIFT")
            if verdict == "PASS" or "release_id" in data:
                if data.get("release_id") != live_closure.get("release_id"):
                    errs.append("LIVE_RELEASE_ID_DRIFT")
            if verdict == "PASS" or "admission_status" in data:
                live_adm = resolve_admission_status(aid, mode, live_closure, admissions_path, adm_snapshot=cur_adm_snap)
                if data.get("admission_status") != live_adm:
                    errs.append(f"LIVE_ADMISSION_STATUS_MISMATCH:claimed={data.get('admission_status')}!=live={live_adm}")
    return len(errs) == 0, errs, verdict


def verify_receipt_file(
    receipt_path: pathlib.Path,
    by_id: dict[str, dict],
    live_reg_sha: str,
    against_live: bool = False,
    admissions_path: pathlib.Path = ADMISSIONS_PATH,
    root_dir: pathlib.Path = ROOT,
    bindings: dict[str, dict] | None = None,
    adm_snapshot: tuple[dict | None, str, str | None] | None = None,
) -> tuple[int, dict]:
    try:
        data = strict_json_load_file(receipt_path)
    except (OSError, ValueError) as exc:
        return 1, {"ok": False, "error": f"RECEIPT_PARSE_ERROR:{redact_text(str(exc))}"}
    if not isinstance(data, dict):
        return 1, {"ok": False, "error": "RECEIPT_NOT_OBJECT"}

    active_bindings = _resolve_bindings(root_dir, bindings)
    cur_adm_snap = adm_snapshot if adm_snapshot is not None else load_admissions_snapshot(admissions_path)
    schema = data.get("schema_version")
    if schema == RECEIPT_SCHEMA:
        ok, errs, verdict = _verify_single_receipt_obj(
            data,
            by_id,
            live_reg_sha,
            against_live,
            admissions_path,
            root_dir=root_dir,
            bindings=active_bindings,
            adm_snapshot=cur_adm_snap,
        )
        # Exit 0 ONLY on valid PASS; exit 3 on structurally valid non-PASS receipt; exit 1 on invalid/tampered
        rc = 0 if (ok and verdict == "PASS") else (3 if ok else 1)
        return rc, {
            "ok": ok,
            "schema_version": schema,
            "verdict": verdict,
            "against_live": against_live,
            "errors": errs,
            "integrity_note": INTEGRITY_NOTE,
        }

    if schema == PACK_SCHEMA:
        errs: list[str] = []
        verdict = data.get("verdict")
        if not isinstance(verdict, str) or verdict not in VALID_PACK_VERDICTS:
            errs.append("INVALID_PACK_VERDICT")

        claimed_sha = data.get("receipt_sha256")
        claimed_det = data.get("deterministic_result_sha256")
        check_copy = dict(data)
        check_copy.pop("receipt_sha256", None)
        if claimed_sha != hashlib.sha256(canonical_bytes(check_copy)).hexdigest():
            errs.append("PACK_RECEIPT_SHA256_MISMATCH")
        if claimed_det != compute_deterministic_digest(check_copy):
            errs.append("PACK_DETERMINISTIC_SHA256_MISMATCH")

        pack_name = data.get("pack")
        pack_mode = data.get("mode")
        frame = data.get("sampling_frame")
        pack_reg_sha = data.get("registry_sha256")
        sample_req = data.get("sample_requested")
        seed = data.get("seed")
        pool_cnt = data.get("pack_pool_count")
        sel_cnt = data.get("selected_count")
        pool_sf = data.get("pool_shortfall")
        exec_sf = data.get("execution_shortfall")

        eligible_in_pack = sorted(
            (r for r in by_id.values() if r["domain_pack"] == pack_name and r["irc_track"] in ELIGIBLE_TRACKS),
            key=lambda x: x["asset_id"],
        ) if isinstance(pack_name, str) else []
        if not isinstance(pack_name, str) or not eligible_in_pack:
            errs.append("PACK_NAME_INVALID_OR_EMPTY")
        if not (_is_int(data.get("pack_eligible_total")) and data["pack_eligible_total"] == len(eligible_in_pack)):
            errs.append("PACK_ELIGIBLE_TOTAL_MISMATCH")
        if not isinstance(pack_mode, str) or pack_mode not in KNOWN_MODES:
            errs.append("PACK_MODE_INVALID")
        if not isinstance(frame, str) or frame not in ("ADMITTED_M0_ONLY", "ADMITTED_M0_PLUS_CANDIDATES"):
            errs.append("PACK_SAMPLING_FRAME_INVALID")
        if data.get("sampling_algorithm") != "python-random-MT19937-sorted-asset-id-v1":
            errs.append("PACK_SAMPLING_ALGORITHM_INVALID")
        if not _is_int(seed):
            errs.append("PACK_SEED_INVALID")
        if not (_is_int(sample_req) and sample_req >= 1):
            errs.append("PACK_SAMPLE_REQUESTED_INVALID")
        if not (_is_int(pool_cnt) and 0 <= pool_cnt <= len(eligible_in_pack)):
            errs.append("PACK_POOL_COUNT_INVALID")

        if against_live:
            if pack_reg_sha != live_reg_sha:
                errs.append("PACK_LIVE_REGISTRY_SHA256_DRIFT")
            live_vp_sha = sha256_file(pathlib.Path(__file__).resolve())
            if data.get("verify_pack_sha256") != live_vp_sha:
                errs.append("PACK_LIVE_VERIFY_PACK_SHA256_DRIFT")

        results = data.get("results")
        sel_ids = data.get("selected_asset_ids")
        if not isinstance(results, list) or not isinstance(sel_ids, list) or not all(isinstance(x, str) for x in sel_ids):
            errs.append("PACK_RESULTS_OR_SELECTED_INVALID")
            results = []
        else:
            if len(sel_ids) != len(set(sel_ids)):
                errs.append("PACK_DUPLICATE_SELECTED_ASSET_IDS")
            if not (_is_int(sel_cnt) and sel_cnt == len(sel_ids)):
                errs.append("PACK_SELECTED_COUNT_MISMATCH")
            child_ids = [r.get("asset_id") if isinstance(r, dict) else None for r in results]
            if child_ids != sel_ids:
                errs.append("PACK_SELECTED_RESULTS_MISMATCH")
            if not (_is_int(data.get("sample_actual")) and data["sample_actual"] == len(results)):
                errs.append("PACK_SAMPLE_ACTUAL_MISMATCH")
            if not (_is_int(data.get("attempted_count")) and data["attempted_count"] == len(results)):
                errs.append("PACK_ATTEMPTED_COUNT_MISMATCH")
            if _is_int(sample_req) and sample_req >= 1 and _is_int(pool_cnt):
                if not (_is_int(pool_sf) and pool_sf == max(0, sample_req - pool_cnt)):
                    errs.append("PACK_POOL_SHORTFALL_MISMATCH")
                if not (_is_int(exec_sf) and exec_sf == max(0, sample_req - len(results))):
                    errs.append("PACK_EXECUTION_SHORTFALL_MISMATCH")
                if len(results) > pool_cnt:
                    errs.append("PACK_RESULTS_EXCEED_POOL")
                if verdict == "INSUFFICIENT_ACTIVE_RUNNERS":
                    if pool_cnt >= sample_req or len(results) != 0:
                        errs.append("PACK_INSUFFICIENT_WITH_SUFFICIENT_POOL_OR_RESULTS")
                elif verdict == "NO_ACTIVE_RUNNERS":
                    if pool_cnt != 0 or len(results) != 0:
                        errs.append("PACK_NO_ACTIVE_WITH_NONZERO_POOL_OR_RESULTS")
                elif verdict in ("SAMPLED_ASSETS_PASS", "FAIL"):
                    exp_n = min(sample_req, pool_cnt)
                    if exp_n == 0 or len(results) != exp_n:
                        errs.append("PACK_RESULTS_COUNT_NOT_MIN_SAMPLE_POOL")

            # Under --against-live, reconstruct live eligible pool and verify deterministic seeded selection (V14-H2 / V15-L1)
            if (
                against_live
                and isinstance(pack_mode, str)
                and pack_mode in KNOWN_MODES
                and isinstance(frame, str)
                and frame in ("ADMITTED_M0_ONLY", "ADMITTED_M0_PLUS_CANDIDATES")
                and _is_int(seed)
                and _is_int(sample_req)
                and sample_req >= 1
            ):
                live_pool: list[str] = []
                for r in eligible_in_pack:
                    aid = r["asset_id"]
                    if aid not in active_bindings:
                        continue
                    m_ok, cl = verify_kit_release_manifest(aid, root_dir=root_dir, bindings=active_bindings)
                    if not m_ok:
                        continue
                    st = resolve_admission_status(aid, pack_mode, cl, admissions_path, adm_snapshot=cur_adm_snap)
                    if st == "ADMITTED_M0" or frame == "ADMITTED_M0_PLUS_CANDIDATES":
                        live_pool.append(aid)
                if pool_cnt != len(live_pool):
                    errs.append("PACK_LIVE_POOL_COUNT_MISMATCH")
                if verdict == "INSUFFICIENT_ACTIVE_RUNNERS":
                    if len(live_pool) >= sample_req or len(results) != 0:
                        errs.append("PACK_LIVE_INSUFFICIENT_MISMATCH")
                elif verdict == "NO_ACTIVE_RUNNERS":
                    if len(live_pool) != 0 or len(results) != 0:
                        errs.append("PACK_LIVE_NO_ACTIVE_MISMATCH")
                else:
                    exp_chosen = random.Random(seed).sample(live_pool, min(sample_req, len(live_pool))) if live_pool else []
                    if sel_ids != exp_chosen:
                        errs.append("PACK_LIVE_SEEDED_SELECTION_MISMATCH")

            recomp_passed = 0
            nested_all_valid_pass = len(results) > 0
            for idx, child in enumerate(results):
                if not isinstance(child, dict) or child.get("schema_version") != RECEIPT_SCHEMA:
                    errs.append(f"PACK_CHILD_INVALID_SCHEMA:{idx}")
                    nested_all_valid_pass = False
                    continue
                c_aid = child.get("asset_id")
                if not isinstance(c_aid, str) or c_aid not in by_id or by_id[c_aid]["domain_pack"] != pack_name:
                    errs.append(f"PACK_CHILD_WRONG_PACK:{idx}")
                    nested_all_valid_pass = False
                if child.get("mode") != pack_mode:
                    errs.append(f"PACK_CHILD_MODE_MISMATCH:{idx}")
                    nested_all_valid_pass = False
                if child.get("registry_sha256") != pack_reg_sha:
                    errs.append(f"PACK_CHILD_REGISTRY_MISMATCH:{idx}")
                    nested_all_valid_pass = False
                if frame == "ADMITTED_M0_ONLY" and child.get("admission_status") != "ADMITTED_M0":
                    errs.append(f"PACK_CHILD_CANDIDATE_IN_ADMITTED_FRAME:{idx}")
                    nested_all_valid_pass = False
                c_ok, c_errs, c_verdict = _verify_single_receipt_obj(
                    child,
                    by_id,
                    live_reg_sha,
                    against_live,
                    admissions_path,
                    root_dir=root_dir,
                    bindings=active_bindings,
                    adm_snapshot=cur_adm_snap,
                )
                if not c_ok:
                    errs.extend([f"PACK_CHILD_{idx}:{e}" for e in c_errs])
                    nested_all_valid_pass = False
                elif c_verdict == "PASS":
                    recomp_passed += 1
                else:
                    nested_all_valid_pass = False

            if not (_is_int(data.get("passed_count")) and data["passed_count"] == recomp_passed):
                errs.append("PACK_PASSED_COUNT_MISMATCH")
            if data.get("coverage_executed_over_eligible") != f"{len(results)}/{len(eligible_in_pack)}":
                errs.append("PACK_COVERAGE_MISMATCH")
            if verdict == "SAMPLED_ASSETS_PASS" and not nested_all_valid_pass:
                errs.append("PACK_PASS_WITHOUT_VALID_PASSED_CHILDREN")

        ok = len(errs) == 0
        rc = 0 if (ok and verdict == "SAMPLED_ASSETS_PASS") else (3 if ok else 1)
        return rc, {
            "ok": ok,
            "schema_version": schema,
            "verdict": verdict,
            "against_live": against_live,
            "nested_results_checked": len(results) if isinstance(results, list) else 0,
            "errors": errs,
            "integrity_note": INTEGRITY_NOTE,
        }

    return 1, {"ok": False, "schema_version": schema, "error": "UNKNOWN_SCHEMA_VERSION"}


def main() -> int:
    ap = argparse.ArgumentParser(description="PROJECT PARALLAX unified external verification pack runner (v8 frozen core)")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--list", action="store_true")
    grp.add_argument("--asset", type=str)
    grp.add_argument("--pack", type=str)
    grp.add_argument("--verify-receipt", type=pathlib.Path)

    ap.add_argument("--sample", type=int, default=None)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--allow-partial", action="store_true")
    ap.add_argument("--allow-candidates", action="store_true")
    ap.add_argument("--against-live", action="store_true")
    ap.add_argument("--mode", choices=("quick", "full"), default="quick")
    ap.add_argument("--out", type=pathlib.Path, default=None)
    args = ap.parse_args()

    active_bindings = load_runner_bindings()
    rows, by_id, reg_sha = load_and_validate_registry(bindings=active_bindings)
    adm_snap = load_admissions_snapshot(ADMISSIONS_PATH)

    if args.list:
        return cmd_list(rows, reg_sha, args.mode, bindings=active_bindings, adm_snapshot=adm_snap)

    if args.verify_receipt is not None:
        rc, out = verify_receipt_file(
            args.verify_receipt,
            by_id,
            reg_sha,
            against_live=args.against_live,
            bindings=active_bindings,
            adm_snapshot=adm_snap,
        )
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return rc

    if args.asset:
        if args.sample is not None or args.seed is not None or args.allow_partial:
            print(json.dumps({"ok": False, "error": "PACK_ONLY_OPTIONS_FORBIDDEN_WITH_ASSET"}))
            return 2
        rc, parsed = run_single(
            args.asset,
            args.mode,
            by_id,
            reg_sha,
            args.allow_candidates,
            args.out,
            bindings=active_bindings,
            adm_snapshot=adm_snap,
        )
        print(json.dumps(parsed, ensure_ascii=False, indent=2))
        return rc

    if args.pack:
        sample_req = 3 if args.sample is None else args.sample
        seed = 20261217 if args.seed is None else args.seed
        if sample_req < 1:
            print(json.dumps({"ok": False, "error": "INVALID_SAMPLE_COUNT"}))
            return 2
        eligible = sorted(
            (r for r in rows if r.get("domain_pack") == args.pack and r.get("irc_track") in ELIGIBLE_TRACKS),
            key=lambda x: x["asset_id"],
        )
        if not eligible:
            print(json.dumps({"ok": False, "error": f"PACK_NOT_FOUND_OR_EMPTY:{args.pack}"}))
            return 2

        pool: list[dict] = []
        excluded_invalid: list[str] = []
        for r in eligible:
            aid = r["asset_id"]
            if aid not in active_bindings:
                continue
            m_ok, closure = verify_kit_release_manifest(aid, ROOT, bindings=active_bindings)
            if not m_ok:
                excluded_invalid.append(aid)
                continue
            st = resolve_admission_status(aid, args.mode, closure, ADMISSIONS_PATH, adm_snapshot=adm_snap)
            if st == "ADMITTED_M0" or args.allow_candidates:
                pool.append(r)

        frame = "ADMITTED_M0_PLUS_CANDIDATES" if args.allow_candidates else "ADMITTED_M0_ONLY"
        pool_shortfall = max(0, sample_req - len(pool))
        if pool_shortfall > 0 and not args.allow_partial:
            rep = seal_envelope({
                "schema_version": PACK_SCHEMA,
                "run_id": uuid.uuid4().hex,
                "pack": args.pack,
                "seed": seed,
                "mode": args.mode,
                "registry_sha256": reg_sha,
                "verify_pack_sha256": sha256_file(pathlib.Path(__file__).resolve()),
                "sampling_algorithm": "python-random-MT19937-sorted-asset-id-v1",
                "sampling_frame": frame,
                "pack_eligible_total": len(eligible),
                "pack_pool_count": len(pool),
                "excluded_invalid_manifest_assets": excluded_invalid,
                "sample_requested": sample_req,
                "selected_count": 0,
                "attempted_count": 0,
                "passed_count": 0,
                "sample_actual": 0,
                "pool_shortfall": pool_shortfall,
                "execution_shortfall": sample_req,
                "selected_asset_ids": [],
                "coverage_executed_over_eligible": f"0/{len(eligible)}",
                "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
                "results": [],
                "verdict": "INSUFFICIENT_ACTIVE_RUNNERS",
            })
            if args.out is not None:
                atomic_write_json(args.out, rep)
            print(json.dumps(rep, ensure_ascii=False, indent=2))
            return 1

        rng = random.Random(seed)
        chosen = rng.sample(pool, min(sample_req, len(pool))) if pool else []
        results = []
        passed_cnt = 0
        for r in chosen:
            rc, parsed = run_single(
                r["asset_id"],
                args.mode,
                by_id,
                reg_sha,
                args.allow_candidates,
                None,
                bindings=active_bindings,
                adm_snapshot=adm_snap,
            )
            if rc == 0 and parsed.get("verdict") == "PASS":
                passed_cnt += 1
            results.append(parsed)

        attempted_cnt = len(results)
        verdict = "SAMPLED_ASSETS_PASS" if (results and passed_cnt == attempted_cnt) else ("NO_ACTIVE_RUNNERS" if not results else "FAIL")
        rep = seal_envelope({
            "schema_version": PACK_SCHEMA,
            "run_id": uuid.uuid4().hex,
            "pack": args.pack,
            "seed": seed,
            "mode": args.mode,
            "registry_sha256": reg_sha,
            "verify_pack_sha256": sha256_file(pathlib.Path(__file__).resolve()),
            "sampling_algorithm": "python-random-MT19937-sorted-asset-id-v1",
            "sampling_frame": frame,
            "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
            "pack_eligible_total": len(eligible),
            "pack_pool_count": len(pool),
            "excluded_invalid_manifest_assets": excluded_invalid,
            "sample_requested": sample_req,
            "selected_count": len(chosen),
            "attempted_count": attempted_cnt,
            "passed_count": passed_cnt,
            "sample_actual": attempted_cnt,
            "pool_shortfall": pool_shortfall,
            "execution_shortfall": max(0, sample_req - attempted_cnt),
            "selected_asset_ids": [r["asset_id"] for r in chosen],
            "coverage_executed_over_eligible": f"{attempted_cnt}/{len(eligible)}",
            "anti_inflation_notice": "Pack sample verification counts ONLY the individually executed assets; it does NOT certify unexecuted assets in the pack.",
            "results": results,
            "verdict": verdict,
        })
        if args.out is not None:
            atomic_write_json(args.out, rep)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if verdict == "SAMPLED_ASSETS_PASS" else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
