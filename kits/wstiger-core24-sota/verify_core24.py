#!/usr/bin/env python3
"""W1 IRC-SOTA Verification Kit: Core 24 Sparse QP v6.12 (`wstiger-cpp-kernels`, v5, declarative:v1).

Generated from `scripts/render_sota_runners.py` (shared infrastructure + Kit 6 domain verifier).
Closed-world standalone cleanroom verifier for `repo-cpp-kernels-core24-qp`
(upstream `RISCON-Labs/wstiger-cpp-kernels-public@ec8f79c2f2f9dad315fde716ce665315246e7224`,
`docs/core24_v612_sota/`):
- Descriptor-relative (`O_DIRECTORY | O_NOFOLLOW`) bounded traversal (zero FD leak, ceiling
  enforced before sorting, bounded kit inode walk, pinned output parent `dir_fd`), optional
  `--expected-manifest-sha256` anchor (requiring `python3 -I`), pre-execution `expected_metrics.json`
  & `input_sha256_exact` authentication, and read-only (`0400`/`0500`) snapshot lock BEFORE
  compiling C11 code or executing bundled Python.
- Full canonical parsing of `grade/EVIDENCE.sha256` (duplicate-path rejection, all 21 entries
  accounted for: 2 bundled lock metadata files verified on disk, 19 external raw-trace entries).
- Fresh host-toolchain C11 compilation (`cc -std=c11 -O2 -Wall -Wextra -Werror -ffp-contract=off`)
  of a standalone C11 harness linked directly against `#include "qp_kkt_verify.h"` and
  `qp_kkt_verify.c`, executed in a bounded isolated child process.
- Analytical KKT positive controls (A & B) plus five C11 KKT rejection controls (exercising all
  five rejection codes: nonfinite, primal, dual-sign, stationarity, and one explicitly isolated
  complementary-slackness duality-gap control).
- Execution of bundled `grade/verify_dual_agreement.py --require-complete` PLUS strict native-type
  independent cross-check of `score_a_final.json`, `score_b_final.json`, and `SEED-v612.json`
  (key presence, strict int counters & exact binary64 numeric domain `|n| <= 2^53`, `complete is True`,
  valid hex64 `problems_sha256`, exact `SEED.seeds == [S..S+4]` with `5 * 21 == 105 == count` and
  exact-typed seed-list validation across `score_a` and `score_b`, exact 30-cell official grid,
  bidirectional `fmt6` keyset equality, 240 derived `f"{v:.6f}"` checks, and `archived_*` labeling).
- Seven end-to-end fail-closed negative controls:
  1. NaN primal entry -> `QP_VFY_NONFINITE (5)`.
  2. Primal feasibility violation -> `QP_VFY_PRIMAL_VIOL (6)` (verifies primal rejection code/precedence).
  3. Dual sign violation on lower-only row -> `QP_VFY_DUAL_SIGN_VIOL (7)` (verifies dual-sign rejection code/precedence).
  4. Stationarity violation -> `QP_VFY_DUAL_STAT_VIOL (8)`.
  5. Isolated complementary-slackness duality-gap violation (`x=(0.25,1.25), y=(0,0,1.5), gap=0.75`,
     zero primal/sign/stationarity residuals) -> `QP_VFY_GAP_VIOL (9)`.
  6. Dual-agreement 1-cell perturbation (`+0.000100` on cell 0 `d_point`) rejected (`rc == 1`) with
     exact cell/field attribution AFTER verifying an unmodified re-serialized copy passes (`rc == 0`).
  7. 1-byte tamper of `qp_kkt_verify.c` on a disposable kit copy caught by closed-world manifest
     gate (after verifying an untouched disposable copy passes).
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

EXPECTED_ASSET_ID = "repo-cpp-kernels-core24-qp"
EXPECTED_RELEASE_ID = "core24-qp-v612-sota-v5"
ORACLE_TIER = "O2"
UPSTREAM_REPO = "RISCON-Labs/wstiger-cpp-kernels-public"
UPSTREAM_COMMIT = "ec8f79c2f2f9dad315fde716ce665315246e7224"
EXPECTED_MANIFEST_FILE_COUNT = 16
SUBPROC_TIMEOUT_S = 60

DUAL_FIELDS = ("shgeom10_core24", "shgeom10_comp", "d_point", "p2_5")
OFFICIAL_MACHINES = ("aws_arm64", "azure_x86_64")
OFFICIAL_SETTINGS = ("low_accuracy", "mid_accuracy", "high_accuracy")
OFFICIAL_COMPARATORS = ("clarabel", "highs", "osqp", "piqp", "proxqp")
OFFICIAL_CELL_GRID = {
    (m, s, c) for m in OFFICIAL_MACHINES for s in OFFICIAL_SETTINGS for c in OFFICIAL_COMPARATORS
}

C11_KKT_HARNESS_SRC = r"""
#include "qp_kkt_verify.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>

static int run_case(
    const QpCscProblem *prob,
    const double *x,
    const double *y,
    double tol,
    QpKktReport *rep
) {
    double s_Px[4] = {0.0, 0.0, 0.0, 0.0};
    double s_Aty[4] = {0.0, 0.0, 0.0, 0.0};
    double s_Ax[4] = {0.0, 0.0, 0.0, 0.0};
    return (int)qp_kkt_verify(prob, x, y, tol, tol, tol, s_Px, s_Aty, s_Ax, rep);
}

int main(void) {
    const double tol = 1e-9;

    const int32_t Pa_p[3] = {0, 1, 2};
    const int32_t Pa_i[2] = {0, 1};
    const double  Pa_x[2] = {2.0, 2.0};
    const double  qa[2]   = {-2.0, -4.0};
    const int32_t Aa_p[3] = {0, 2, 4};
    const int32_t Aa_i[4] = {0, 2, 1, 2};
    const double  Aa_x[4] = {1.0, 1.0, 1.0, 1.0};
    const double  la[3]   = {0.0, 0.0, -1e30};
    const double  ua[3]   = {10.0, 10.0, 2.0};
    const QpCscProblem prob_a = {2, 3, Pa_p, Pa_i, Pa_x, qa, Aa_p, Aa_i, Aa_x, la, ua, 1e20};

    const int32_t Pb_p[3] = {0, 1, 2};
    const int32_t Pb_i[2] = {0, 1};
    const double  Pb_x[2] = {4.0, 2.0};
    const double  qb[2]   = {0.0, 6.0};
    const int32_t Ab_p[3] = {0, 1, 3};
    const int32_t Ab_i[3] = {0, 0, 1};
    const double  Ab_x[3] = {1.0, 1.0, 1.0};
    const double  lb[2]   = {1.0, 0.0};
    const double  ub[2]   = {1.0, 1e30};
    const QpCscProblem prob_b = {2, 2, Pb_p, Pb_i, Pb_x, qb, Ab_p, Ab_i, Ab_x, lb, ub, 1e20};

    QpKktReport rep_a = {0}, rep_b = {0}, rep_n = {0}, rep_g = {0};

    const double xa[2] = {0.5, 1.5};
    const double ya[3] = {0.0, 0.0, 1.0};
    int rc_a = run_case(&prob_a, xa, ya, tol, &rep_a);
    int pos_a_ok = (rc_a == QP_VFY_OK && rep_a.primal_res == 0.0 && rep_a.dual_res == 0.0
                    && rep_a.dual_sign_viol == 0.0 && rep_a.duality_gap == 0.0 && rep_a.obj == -4.5);

    const double xb[2] = {1.0, 0.0};
    const double yb[2] = {-4.0, -2.0};
    int rc_b = run_case(&prob_b, xb, yb, tol, &rep_b);
    int pos_b_ok = (rc_b == QP_VFY_OK && rep_b.primal_res == 0.0 && rep_b.dual_res == 0.0
                    && rep_b.dual_sign_viol == 0.0 && rep_b.duality_gap == 0.0 && rep_b.obj == 2.0);

    const double x_nan[2] = {NAN, 1.5};
    int rc_neg1 = run_case(&prob_a, x_nan, ya, tol, &rep_n);

    const double x_pviol[2] = {0.8, 1.5};
    int rc_neg2 = run_case(&prob_a, x_pviol, ya, tol, &rep_n);

    const double y_sviol[2] = {-4.0, 2.0};
    int rc_neg3 = run_case(&prob_b, xb, y_sviol, tol, &rep_n);

    const double y_dviol[3] = {0.0, 0.0, 1.25};
    int rc_neg4 = run_case(&prob_a, xa, y_dviol, tol, &rep_n);

    const double x_gviol[2] = {0.25, 1.25};
    const double y_gviol[3] = {0.0, 0.0, 1.5};
    int rc_neg5 = run_case(&prob_a, x_gviol, y_gviol, tol, &rep_g);
    int neg5_isolated = (rc_neg5 == QP_VFY_GAP_VIOL && rep_g.primal_res == 0.0
                         && rep_g.dual_sign_viol == 0.0 && rep_g.dual_res == 0.0
                         && rep_g.duality_gap == 0.75);

    printf("{\"pos_a_ok\":%s,\"pos_b_ok\":%s,\"rc_neg1\":%d,\"rc_neg2\":%d,"
           "\"rc_neg3\":%d,\"rc_neg4\":%d,\"rc_neg5\":%d,\"neg5_isolated\":%s}\n",
           pos_a_ok ? "true" : "false",
           pos_b_ok ? "true" : "false",
           rc_neg1, rc_neg2, rc_neg3, rc_neg4, rc_neg5,
           neg5_isolated ? "true" : "false");
    return 0;
}
"""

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

def resolve_cc(work_dir: pathlib.Path) -> tuple[str, str]:
    for cand in ("cc", "gcc", "clang"):
        found = shutil.which(cand)
        if found:
            rc, out_s, err_s = run_bounded_subprocess(
                [found, "--version"], cwd=work_dir, env=make_clean_env(work_dir), timeout_s=15
            )
            ver = ((out_s or err_s).splitlines() or ["unknown"])[0].strip() if rc == 0 else "unknown"
            return found, ver
    raise VerificationError("C_COMPILER_NOT_FOUND")


def parse_and_verify_cells(score_doc: dict, label: str) -> tuple[dict[tuple[str, str, str], dict], int]:
    """Validate unique 30-cell official grid, strict native JSON numbers (C24-R1), bidirectional
    fmt6 keyset equality (C24v2-L1), derived f'{v:.6f}' formatting, and status == ('PASS' if p2_5 > 0)."""
    cells = score_doc.get("cells")
    if not isinstance(cells, list) or len(cells) != len(OFFICIAL_CELL_GRID):
        raise VerificationError("SCORE_CELL_COUNT_INVALID", label)
    by_key: dict[tuple[str, str, str], dict] = {}
    passed = 0
    for c in cells:
        if not isinstance(c, dict):
            raise VerificationError("SCORE_CELL_NOT_OBJECT", label)
        m, s, comp = c.get("machine"), c.get("setting"), c.get("comparator")
        if not (isinstance(m, str) and isinstance(s, str) and isinstance(comp, str)):
            raise VerificationError("SCORE_CELL_KEY_TYPE_INVALID", label)
        key = (m, s, comp)
        if key in by_key:
            raise VerificationError("SCORE_DUPLICATE_CELL", f"{label}:{key}")
        fmt6 = c.get("fmt6")
        if not isinstance(fmt6, dict) or set(fmt6.keys()) != set(DUAL_FIELDS):
            raise VerificationError("SCORE_FMT6_KEYSET_INVALID", f"{label}:{key}")
        for field in DUAL_FIELDS:
            val = _require_strict_num(c.get(field), f"{label}:{key}:{field}")
            derived = f"{val:.6f}"
            if type(fmt6[field]) is not str or fmt6[field] != derived:
                raise VerificationError("SCORE_FMT6_DERIVATION_MISMATCH", f"{label}:{key}:{field}")
        p25 = _require_strict_num(c.get("p2_5"), f"{label}:{key}:p2_5")
        expected_status = "PASS" if p25 > 0.0 else "FAIL"
        if c.get("status") != expected_status:
            raise VerificationError("SCORE_STATUS_DERIVATION_MISMATCH", f"{label}:{key}")
        if expected_status == "PASS":
            passed += 1
        by_key[key] = c
    if set(by_key.keys()) != OFFICIAL_CELL_GRID:
        raise VerificationError("SCORE_OFFICIAL_GRID_MISMATCH", label)
    return by_key, passed


def verify_shared_score_metadata(sa: dict, sb: dict, seed_doc: dict) -> tuple[bool, int]:
    """Require key presence, strict native JSON types, complete is True, valid hex64 problems_sha256,
    and cross-document agreement across score_a, score_b, and SEED-v612.json (closes C24-R1, C24-R2, C24v2-L1)."""
    int_keys = (
        "seed_S",
        "cells_graded",
        "cells_passed",
        "core24_total_solves",
        "core24_false_solved",
        "core24_demoted_by_adapter",
        "core24_raw_false_solved",
        "core24_fsum_gap_exceeded",
    )
    for k in int_keys:
        va = _require_strict_int(sa.get(k), f"score_a.{k}")
        vb = _require_strict_int(sb.get(k), f"score_b.{k}")
        if va != vb:
            return False, 0

    if sa.get("complete") is not True or sb.get("complete") is not True:
        return False, 0

    pa, pb = sa.get("problems_sha256"), sb.get("problems_sha256")
    if not (isinstance(pa, str) and HEX64_RE.fullmatch(pa) and pa == pb):
        return False, 0

    va_v, vb_v = sa.get("official_verdict"), sb.get("official_verdict")
    if not (isinstance(va_v, str) and va_v and va_v == vb_v):
        return False, 0

    seed_s = _require_strict_int(seed_doc.get("S"), "SEED.S")
    seed_count = _require_strict_int(seed_doc.get("count"), "SEED.count")
    seed_list = seed_doc.get("seeds")
    expected_seed_list = [seed_s + i for i in range(5)]
    if (
        not _exact_typed_equal(seed_list, expected_seed_list)
        or seed_s != sa["seed_S"]
        or seed_count != len(seed_list) * 21
    ):
        return False, 0
    # Validate script-specific schemas explicitly (judge_codex.py emits `seeds` + `locked_protocol.grid_per_seed=[7,3]`;
    # judge_crosscheck.py derives seeds from `seed_S` alone; if `seeds` appears in score_b it must match identically).
    if sa.get("script") != "judge_codex.py" or sb.get("script") != "judge_crosscheck.py":
        return False, 0
    lp = sa.get("locked_protocol")
    if not isinstance(lp, dict) or not _exact_typed_equal(lp.get("grid_per_seed"), [7, 3]):
        return False, 0
    if "seeds" not in sa or not _exact_typed_equal(sa["seeds"], seed_list):
        return False, 0
    if "seeds" in sb and not _exact_typed_equal(sb["seeds"], seed_list):
        return False, 0
    return True, seed_s


def run_verification(mode: str, expected_manifest_sha256: str | None = None) -> dict:
    if mode != "quick":
        raise VerificationError("UNSUPPORTED_MODE", mode)
    t0 = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="parallax_core24_") as td:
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

            src_dir = snap_dir / "source/core24_v612_sota"
            grade_dir = src_dir / "grade"

            # Canonical parse of grade/EVIDENCE.sha256 (reject duplicates & non-canonical paths)
            ev_bytes = read_regular_file_nofollow(grade_dir / "EVIDENCE.sha256")
            ev_map: dict[str, str] = {}
            for ln in ev_bytes.decode("utf-8").splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                parts = ln.split(None, 1)
                if len(parts) != 2 or not HEX64_RE.fullmatch(parts[0]):
                    raise VerificationError("EVIDENCE_SHA256_MALFORMED")
                rel_entry = parts[1].strip()
                _require_canonical_rel_posix(rel_entry, rel_entry)
                if rel_entry in ev_map:
                    raise VerificationError("EVIDENCE_DUPLICATE_PATH", rel_entry)
                ev_map[rel_entry] = parts[0]

            bundled_ev_checked = 0
            external_ev_unbundled = 0
            for rel_entry, exp_h in sorted(ev_map.items()):
                candidate = grade_dir / rel_entry
                if candidate.is_file():
                    if sha256_file(candidate) != exp_h:
                        raise VerificationError("EVIDENCE_SHA256_MISMATCH", rel_entry)
                    bundled_ev_checked += 1
                else:
                    external_ev_unbundled += 1

            # Compile & run standalone C11 KKT harness in isolated child process
            cc_path, cc_ver = resolve_cc(work_dir)
            harness_c = work_dir / "kkt_harness.c"
            harness_bin = work_dir / "kkt_harness"
            harness_c.write_text(C11_KKT_HARNESS_SRC, encoding="utf-8")

            c_rc, c_out, c_err = run_bounded_subprocess(
                [
                    cc_path,
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-ffp-contract=off",
                    f"-I{src_dir / 'verifier/src'}",
                    str(harness_c),
                    str(src_dir / "verifier/src/qp_kkt_verify.c"),
                    "-o",
                    str(harness_bin),
                ],
                cwd=work_dir,
                env=make_clean_env(work_dir),
            )
            if c_rc != 0:
                raise VerificationError("C11_KKT_COMPILE_FAILED", redact_err(c_err or c_out))

            k_rc, k_out, k_err = run_bounded_subprocess(
                [str(harness_bin)], cwd=work_dir, env=make_clean_env(work_dir)
            )
            if k_rc != 0:
                raise VerificationError("C11_KKT_HARNESS_FAILED", redact_err(k_err or k_out))
            kkt_res = strict_json_loads(k_out)

            pos_a_ok = kkt_res["pos_a_ok"] is True
            pos_b_ok = kkt_res["pos_b_ok"] is True
            neg1_ok = kkt_res["rc_neg1"] == 5
            neg2_ok = kkt_res["rc_neg2"] == 6
            neg3_ok = kkt_res["rc_neg3"] == 7
            neg4_ok = kkt_res["rc_neg4"] == 8
            neg5_ok = (kkt_res["rc_neg5"] == 9) and (kkt_res["neg5_isolated"] is True)

            score_a_path = grade_dir / "score_a_final.json"
            score_b_path = grade_dir / "score_b_final.json"
            seed_doc = strict_json_loads(read_regular_file_nofollow(grade_dir / "SEED-v612.json").decode("utf-8"))

            da_rc, da_out, _da_err = run_bounded_subprocess(
                [
                    sys.executable,
                    "-IB",
                    "-X",
                    f"pycache_prefix={pyc_dir}",
                    str(grade_dir / "verify_dual_agreement.py"),
                    "--require-complete",
                    str(score_a_path),
                    str(score_b_path),
                ],
                cwd=work_dir,
                env=make_clean_env(work_dir),
            )
            dual_script_ok = (da_rc == 0) and ("DUAL_AGREEMENT: PASS" in da_out)

            sa = strict_json_loads(read_regular_file_nofollow(score_a_path).decode("utf-8"))
            sb = strict_json_loads(read_regular_file_nofollow(score_b_path).decode("utf-8"))

            meta_ok, verified_seed_s = verify_shared_score_metadata(sa, sb, seed_doc)
            ca, passed_a = parse_and_verify_cells(sa, "score_a")
            cb, passed_b = parse_and_verify_cells(sb, "score_b")
            recomputed_cells_match = (
                len(ca) == len(cb) == sa["cells_graded"] == sb["cells_graded"] == 30
                and passed_a == passed_b == sa["cells_passed"] == sb["cells_passed"] == 30
            )
            fmt6_matched = 0
            fmt6_mismatches = 0
            for key in sorted(OFFICIAL_CELL_GRID):
                for field in DUAL_FIELDS:
                    if ca[key]["fmt6"][field] == cb[key]["fmt6"][field]:
                        fmt6_matched += 1
                    else:
                        fmt6_mismatches += 1

            # Negative Control 6: unmodified re-serialized score_b PASSES -> mutated cell 0 FAILS with attribution
            raw_sb_obj = strict_json_loads(read_regular_file_nofollow(score_b_path).decode("utf-8"))
            clean_sb_path = work_dir / "score_b_reserialized.json"
            clean_sb_path.write_text(json.dumps(raw_sb_obj), encoding="utf-8")
            da_clean_rc, da_clean_out, _ = run_bounded_subprocess(
                [
                    sys.executable,
                    "-IB",
                    "-X",
                    f"pycache_prefix={pyc_dir}",
                    str(grade_dir / "verify_dual_agreement.py"),
                    "--require-complete",
                    str(score_a_path),
                    str(clean_sb_path),
                ],
                cwd=work_dir,
                env=make_clean_env(work_dir),
            )
            clean_reserialized_ok = (da_clean_rc == 0) and ("DUAL_AGREEMENT: PASS" in da_clean_out)

            target_cell = raw_sb_obj["cells"][0]
            target_cid = f"{target_cell['machine']}/{target_cell['setting']}/{target_cell['comparator']}"
            orig_d = _require_strict_num(target_cell["d_point"], "target_cell.d_point")
            target_cell["d_point"] = orig_d + 0.0001
            target_cell["fmt6"]["d_point"] = f"{orig_d + 0.0001:.6f}"
            mut_sb_path = work_dir / "score_b_tampered.json"
            mut_sb_path.write_text(json.dumps(raw_sb_obj), encoding="utf-8")

            da_neg_rc, da_neg_out, _ = run_bounded_subprocess(
                [
                    sys.executable,
                    "-IB",
                    "-X",
                    f"pycache_prefix={pyc_dir}",
                    str(grade_dir / "verify_dual_agreement.py"),
                    "--require-complete",
                    str(score_a_path),
                    str(mut_sb_path),
                ],
                cwd=work_dir,
                env=make_clean_env(work_dir),
            )
            neg6_ok = (
                clean_reserialized_ok
                and (da_neg_rc == 1)
                and ("DUAL_AGREEMENT: FAIL" in da_neg_out)
                and (f"{target_cid}.d_point: fmt6 mismatch" in da_neg_out)
            )

            # Negative Control 7: 1-byte tamper of qp_kkt_verify.c on disposable copy
            tamper_kit_dir = work_dir / "disposable_kit"
            shutil.copytree(snap_dir, tamper_kit_dir)
            _unlock_tree_writable(tamper_kit_dir)
            copy_and_verify_closed_world_snapshot(tamper_kit_dir, work_dir / "disposable_ok_snap", lock_readonly=False)
            c_src_path = tamper_kit_dir / "source/core24_v612_sota/verifier/src/qp_kkt_verify.c"
            flipped = bytearray(read_regular_file_nofollow(c_src_path))
            flipped[-1] ^= 0x01
            with c_src_path.open("wb") as cf:
                cf.write(bytes(flipped))

            neg7_ok = False
            neg7_err_code = ""
            try:
                copy_and_verify_closed_world_snapshot(
                    tamper_kit_dir, work_dir / "disposable_tampered_snap", lock_readonly=False
                )
            except VerificationError as exc:
                neg7_err_code = exc.code
                neg7_ok = exc.code == "SNAPSHOT_SHA256_MISMATCH"

            input_sha256 = {
                "source/core24_v612_sota/grade/EVIDENCE.sha256": sha256_bytes(ev_bytes),
                "source/core24_v612_sota/grade/LOCK-v612.md": ev_map["LOCK-v612.md"],
                "source/core24_v612_sota/grade/SEED-v612.json": ev_map["SEED-v612.json"],
                "source/core24_v612_sota/grade/score_a_final.json": sha256_file(score_a_path),
                "source/core24_v612_sota/grade/score_b_final.json": sha256_file(score_b_path),
                "source/core24_v612_sota/grade/verify_dual_agreement.py": sha256_file(grade_dir / "verify_dual_agreement.py"),
                "source/core24_v612_sota/verifier/src/qp_kkt_verify.c": sha256_file(src_dir / "verifier/src/qp_kkt_verify.c"),
                "source/core24_v612_sota/verifier/src/qp_kkt_verify.h": sha256_file(src_dir / "verifier/src/qp_kkt_verify.h"),
            }

            positives = {
                "standalone_manifest_files_verified": len(verified_files),
                "evidence_entries_total": len(ev_map),
                "evidence_entries_bundled_verified": bundled_ev_checked,
                "evidence_entries_external_unbundled": external_ev_unbundled,
                "c11_kkt_positive_control_a_ok": pos_a_ok,
                "c11_kkt_positive_control_b_ok": pos_b_ok,
                "dual_agreement_script_pass": dual_script_ok,
                "scores_and_seed_cross_match": meta_ok,
                "recomputed_cells_graded": len(ca),
                "recomputed_cells_passed": passed_a,
                "fmt6_derived_and_matched_fields": fmt6_matched,
                "fmt6_mismatches": fmt6_mismatches,
                "archived_seed_S": verified_seed_s,
                "archived_core24_total_solves": sa["core24_total_solves"],
                "archived_core24_false_solved": sa["core24_false_solved"],
                "archived_core24_demoted_by_adapter": sa["core24_demoted_by_adapter"],
                "archived_core24_raw_false_solved": sa["core24_raw_false_solved"],
                "archived_core24_fsum_gap_exceeded": sa["core24_fsum_gap_exceeded"],
                "archived_official_verdict": sa["official_verdict"],
                "raw_solver_traces_regraded": False,
            }

            negative_controls = {
                "neg1_c11_kkt_nonfinite_nan_rejected": neg1_ok,
                "neg2_c11_kkt_primal_violation_rejected": neg2_ok,
                "neg3_c11_kkt_dual_sign_violation_rejected": neg3_ok,
                "neg4_c11_kkt_stationarity_violation_rejected": neg4_ok,
                "neg5_c11_kkt_duality_gap_violation_rejected": neg5_ok,
                "neg6_dual_agreement_1cell_perturbation_rejected": neg6_ok,
                "neg7_kkt_c_source_1byte_tamper_rejected_by_manifest_gate": neg7_ok,
            }

            assertion_errs = check_declarative_assertions(spec, positives, negative_controls, input_sha256)
            all_pos_ok = (
                pos_a_ok
                and pos_b_ok
                and dual_script_ok
                and meta_ok
                and recomputed_cells_match
                and fmt6_mismatches == 0
            )
            verdict = "PASS" if (all_pos_ok and all(negative_controls.values()) and not assertion_errs) else "FAIL"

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
                    "c_compiler_path": cc_path,
                    "c_compiler_version": cc_ver,
                },
                "input_sha256": input_sha256,
                "positives": positives,
                "negative_controls": negative_controls,
                "diagnostics": {
                    "c11_neg_return_codes": [
                        kkt_res["rc_neg1"],
                        kkt_res["rc_neg2"],
                        kkt_res["rc_neg3"],
                        kkt_res["rc_neg4"],
                        kkt_res["rc_neg5"],
                    ],
                    "neg7_caught_error_code": neg7_err_code,
                    "standalone_assertion_errors": assertion_errs,
                },
                "non_claims": [
                    "Compiles the freestanding C11 KKT verifier directly against qp_kkt_verify.h (-Werror -ffp-contract=off) into an isolated child binary, exercises analytical positive and 5 C11 KKT rejection controls (including one explicitly isolated complementary-slackness duality-gap control), and independently checks 30-cell official grid completeness, derived fmt6 agreement, and SEED-v612.json cross-consistency across score_a_final.json and score_b_final.json.",
                    "Does NOT re-run the 105-problem Maros-Meszaros solver sweep or re-execute judge_codex.py/judge_crosscheck.py on the 19 external raw solver JSONL logs (archived_* counters reflect pinned dual-script outputs only), and does NOT execute optional CBMC bounded model-checking proofs in quick mode.",
                    "Upstream git commit binding is anchored by pinned bundled file SHA-256 hashes only (not verified against remote git history offline). Pre-import authentication of the runner script itself requires an external launcher (such as frozen scripts/verify_pack.py or a caller verifying runner bytes before running `python3 -IB --expected-manifest-sha256 <hex64>`).",
                ],
                "verdict": verdict,
            }
        finally:
            _unlock_tree_writable(snap_dir)


if __name__ == "__main__":
    raise SystemExit(run_cli_main("Standalone cleanroom verifier for Core 24 Sparse QP v6.12 (IRC-SOTA v5)", run_verification))
