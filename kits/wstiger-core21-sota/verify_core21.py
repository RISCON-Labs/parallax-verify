#!/usr/bin/env python3
"""W1 IRC-SOTA Verification Kit: Core 21 BitPack Rev 3 (`wstiger-cpp-kernels`, v6, declarative:v1).

Generated from `scripts/render_sota_runners.py` (shared infrastructure + Kit 5 domain verifier).
Closed-world standalone cleanroom verifier for `repo-cpp-kernels-core21-bitpack-rev3`
(upstream `RISCON-Labs/wstiger-cpp-kernels-public@ec8f79c2f2f9dad315fde716ce665315246e7224`,
`docs/core21_rev3_sota/`):
- Descriptor-relative (`O_DIRECTORY | O_NOFOLLOW`) bounded traversal (zero FD leak, ceiling
  enforced before sorting, bounded kit inode walk, pinned output parent `dir_fd`), optional
  `--expected-manifest-sha256` anchor (requiring `python3 -I`), pre-execution `expected_metrics.json`
  & `input_sha256_exact` authentication, and read-only (`0400`/`0500`) snapshot lock BEFORE
  compiling C++20 headers or executing bundled Python.
- Verifies all 26 entries in upstream `SHA256SUMS.txt` and both frozen Rev 3 C++20 headers in
  `frozen_core21_rev3_sha256.txt` with canonical relative paths.
- Fresh host-toolchain C++20 compilation (`c++ -std=c++20 -O2`, default host ISA recorded in
  `environment`) and lossless round-trip execution: `unpack_1024` (`bw=0..32`), `unffor_1024`
  (`bw=0..32`), and `delta_prepare_u32_1024` + `delta_unpack_seq_1024` asserting exact realized
  `actual_bw == bw` across all 20 bitwidths `[1..20]`.
- Isolated `-IB` replay of `prepare_unseen_inputs.py --seed 2420368647 --dry-run` verified
  against sealed `grade/unseen_input_manifest.json` using ordered partition lists and
  multiplicity-preserving canonical `(dataset, table, col)` tuples (41 columns).
- Independent pure-Python stdlib re-aggregation of all 9 archived fresh-process runs across 3
  architectures (`m2max_native`, `zen4_avx2`, `zen4_avx512`) validating top-level grade metadata
  (`arch`, `seed`, `n_processes`), native item ID types (`int` for `bw`, `str` for `col`), strict
  finite IEEE-754 numeric typing, cross-binding of `real_for` (`== 41` unseen columns) and
  `real_delta_seq` (`<= 41` unseen columns) to the verified unseen manifest, exact sealed-grade
  suite/comparator keyset equality, 54/54 exact 6dp verification, and independent point-estimate
  verification that all SOTA claim geometric means exceed `1.0`.
- Four end-to-end fail-closed negative controls:
  1. Same-vector baseline round-trip PASS followed by 1-bit flip in packed buffer causing
     detected `unpack_1024` round-trip mismatch.
  2. Perturbed selection seed (`2420368648`) passes full schema & catalog-membership validation
     before proving divergence in both ClickBench partitions and canonical column tuples.
  3. `+10%` perturbation applied by canonical item ID (`bw == 1`, `3` matching rows across all 3
     `m2max_native` runs) fails independent re-grade equality.
  4. 1-byte tamper in `frozen_headers/qc/bitpack_vnext.hpp` on a disposable kit copy caught by
     closed-world manifest gate (after verifying an untouched disposable copy passes).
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
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone

EXPECTED_ASSET_ID = "repo-cpp-kernels-core21-bitpack-rev3"
EXPECTED_RELEASE_ID = "core21-bitpack-rev3-sota-v6"
ORACLE_TIER = "O2"
UPSTREAM_REPO = "RISCON-Labs/wstiger-cpp-kernels-public"
UPSTREAM_COMMIT = "ec8f79c2f2f9dad315fde716ce665315246e7224"
EXPECTED_MANIFEST_FILE_COUNT = 29
EXPECTED_SEED = 2420368647
SUBPROC_TIMEOUT_S = 120

ARCHES = ("m2max_native", "zen4_avx2", "zen4_avx512")
SUITE_SPECS = (
    ("a2_unpack", "bw", ("fls", "tp4", "sc", "fp4")),
    ("a2_for", "bw", ("fls", "tp4", "sc")),
    ("a2_delta_seq", "bw", ("fls", "tp4", "sc", "fp4")),
    ("real_for", "col", ("fls", "tp4", "sc")),
    ("real_delta_seq", "col", ("fls", "tp4", "sc", "fp4")),
)
EXPECTED_GRADE_SUITE_KEYS = {s[0] for s in SUITE_SPECS}

CPP_HARNESS_SRC = r"""
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>
#include "qc/bitpack.hpp"

static const char* compiled_isa_label() {
#if defined(__AVX512F__) && defined(__AVX512BW__) && defined(__AVX512VL__)
  return "x86_avx512";
#elif defined(__AVX2__)
  return "x86_avx2";
#elif defined(__ARM_NEON) || defined(__aarch64__)
  return "arm_neon";
#else
  return "scalar_baseline";
#endif
}

int main(int argc, char** argv) {
  bool tamper_bitflip = false;
  for (int i = 1; i < argc; ++i) {
    if (std::string(argv[i]) == "--tamper-bitflip") {
      tamper_bitflip = true;
    }
  }

  std::mt19937_64 rng(2420368647ULL);
  constexpr size_t N = 1024;
  std::vector<uint32_t> src(N), out(N), del(N);
  std::vector<uint8_t> packed(N * 4 + 64);

  if (tamper_bitflip) {
    unsigned bw = 13;
    uint64_t mask = (1ULL << bw) - 1ULL;
    for (size_t i = 0; i < N; ++i) {
      src[i] = static_cast<uint32_t>(rng() & mask);
    }
    qc::vnext::pack_1024(src.data(), packed.data(), bw);
    std::fill(out.begin(), out.end(), 0xDEADBEEFu);
    qc::vnext::unpack_1024(packed.data(), out.data(), bw);
    if (std::memcmp(src.data(), out.data(), N * sizeof(uint32_t)) != 0) {
      std::puts("ERROR_UNMODIFIED_BASELINE_FAILED");
      return 3;
    }
    packed[17] ^= static_cast<uint8_t>(0x04u);
    std::fill(out.begin(), out.end(), 0xDEADBEEFu);
    qc::vnext::unpack_1024(packed.data(), out.data(), bw);
    if (std::memcmp(src.data(), out.data(), N * sizeof(uint32_t)) != 0) {
      std::puts("TAMPER_BITFLIP_DETECTED_OK");
      return 2;
    }
    std::puts("ERROR_TAMPER_UNDETECTED");
    return 0;
  }

  unsigned unpack_checked = 0;
  unsigned for_checked = 0;
  for (unsigned bw = 0; bw <= 32; ++bw) {
    uint64_t mask = (bw == 32) ? 0xFFFFFFFFULL : ((1ULL << bw) - 1ULL);
    uint32_t base = static_cast<uint32_t>(rng());
    for (size_t i = 0; i < N; ++i) {
      src[i] = static_cast<uint32_t>(rng() & mask);
    }
    qc::vnext::pack_1024(src.data(), packed.data(), bw);
    std::fill(out.begin(), out.end(), 0xDEADBEEFu);
    qc::vnext::unpack_1024(packed.data(), out.data(), bw);
    if (std::memcmp(src.data(), out.data(), N * sizeof(uint32_t)) != 0) {
      std::fprintf(stderr, "FAIL unpack_1024 u32 bw=%u\n", bw);
      return 1;
    }
    ++unpack_checked;

    std::vector<uint32_t> for_ref(N);
    for (size_t i = 0; i < N; ++i) {
      for_ref[i] = static_cast<uint32_t>(base + src[i]);
    }
    std::fill(out.begin(), out.end(), 0xDEADBEEFu);
    qc::vnext::unffor_1024(packed.data(), out.data(), bw, base);
    if (std::memcmp(for_ref.data(), out.data(), N * sizeof(uint32_t)) != 0) {
      std::fprintf(stderr, "FAIL unffor_1024 u32 bw=%u\n", bw);
      return 1;
    }
    ++for_checked;
  }

  std::vector<unsigned> actual_bws;
  uint32_t bases[32];
  for (unsigned bw = 1; bw <= 20; ++bw) {
    uint32_t step_mask = (1u << bw) - 1u;
    uint32_t msb_step = 1u << (bw - 1u);
    uint32_t acc = 1000u;
    for (size_t i = 0; i < N; ++i) {
      uint32_t step = (i == 33) ? msb_step : static_cast<uint32_t>(rng() & step_mask);
      acc += step;
      src[i] = acc;
    }
    unsigned actual_bw = qc::vnext::detail::delta_prepare_u32_1024(src.data(), del.data(), bases);
    if (actual_bw != bw) {
      std::fprintf(stderr, "FAIL delta width expected=%u actual=%u\n", bw, actual_bw);
      return 1;
    }
    qc::vnext::pack_1024(del.data(), packed.data(), actual_bw);
    std::fill(out.begin(), out.end(), 0xDEADBEEFu);
    qc::vnext::delta_unpack_seq_1024(packed.data(), out.data(), bases, actual_bw);
    if (std::memcmp(src.data(), out.data(), N * sizeof(uint32_t)) != 0) {
      std::fprintf(stderr, "FAIL delta_unpack_seq_1024 u32 bw=%u\n", actual_bw);
      return 1;
    }
    actual_bws.push_back(actual_bw);
  }

  std::printf("{\"compiled_isa\":\"%s\",\"unpack_bw_checked\":%u,\"for_bw_checked\":%u,\"delta_actual_bws\":[",
              compiled_isa_label(), unpack_checked, for_checked);
  for (size_t i = 0; i < actual_bws.size(); ++i) {
    std::printf("%s%u", (i ? "," : ""), actual_bws[i]);
  }
  std::puts("]}");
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

def resolve_cxx(work_dir: pathlib.Path) -> tuple[str, str]:
    for cand in ("c++", "g++", "clang++"):
        found = shutil.which(cand)
        if found:
            rc, out_s, err_s = run_bounded_subprocess(
                [found, "--version"], cwd=work_dir, env=make_clean_env(work_dir), timeout_s=15
            )
            ver = ((out_s or err_s).splitlines() or ["unknown"])[0].strip() if rc == 0 else "unknown"
            return found, ver
    raise VerificationError("CXX_COMPILER_NOT_FOUND")


def run_unseen_plan(src_dir: pathlib.Path, seed: int, pyc_dir: pathlib.Path, work_dir: pathlib.Path) -> dict:
    rc, out_s, err_s = run_bounded_subprocess(
        [
            sys.executable,
            "-IB",
            "-X",
            f"pycache_prefix={pyc_dir}",
            str(src_dir / "prepare_unseen_inputs.py"),
            "--seed",
            str(seed),
            "--catalog-dir",
            str(src_dir / "inputs"),
            "--dry-run",
        ],
        cwd=work_dir,
        env=make_clean_env(work_dir),
    )
    if rc != 0:
        raise VerificationError("PREPARE_UNSEEN_FAILED", redact_err(err_s or out_s))
    return strict_json_loads(out_s)


def load_catalog_universes(src_dir: pathlib.Path) -> tuple[set[str], set[tuple[str, str]]]:
    cb_cat = strict_json_loads(
        read_regular_file_nofollow(src_dir / "inputs/clickbench_integer_catalog.json").decode("utf-8")
    )
    pbi_cat = strict_json_loads(
        read_regular_file_nofollow(src_dir / "inputs/public_bi_integer_catalog.json").decode("utf-8")
    )
    cb_cols = {
        f"cb_{c['column']}"
        for c in cb_cat.get("all_integer_columns_ordered_by_name_sha256", [])
        if isinstance(c, dict) and isinstance(c.get("column"), str)
    }
    pbi_pairs = {
        (
            str(c["table"]),
            f"pbi_{c['table']}_{c['column']}".replace(" ", "_").replace("/", "_"),
        )
        for c in pbi_cat.get("columns_ordered_by_name_sha256", [])
        if isinstance(c, dict) and isinstance(c.get("table"), str) and isinstance(c.get("column"), str)
    }
    if not cb_cols or not pbi_pairs:
        raise VerificationError("CATALOG_UNIVERSE_EMPTY")
    return cb_cols, pbi_pairs


def canonical_plan_records(plan: dict) -> list[tuple[str, str, str]]:
    cb = [("ClickBench", "", str(c)) for c in plan.get("clickbench_columns", [])]
    pbi = [("PublicBI", str(c["table"]), str(c["col"])) for c in plan.get("public_bi_columns", [])]
    return sorted(cb + pbi)


def canonical_manifest_records(manifest: dict) -> list[tuple[str, str, str]]:
    recs = [(str(c["dataset"]), str(c.get("table") or ""), str(c["col"])) for c in manifest.get("columns", [])]
    return sorted(recs)


def validate_plan_schema(
    plan: dict,
    expected_seed: int,
    cb_universe: set[str],
    pbi_universe: set[tuple[str, str]],
) -> bool:
    """Independently validate selection plan schema, seed, counts, uniqueness, and catalog membership (closes C21-R1)."""
    if not isinstance(plan, dict) or type(plan.get("seed_S")) is not int or plan["seed_S"] != expected_seed:
        return False
    parts = plan.get("clickbench_partitions")
    if (
        not isinstance(parts, list)
        or len(parts) != 16
        or not all(type(x) is int and 0 <= x < 100 for x in parts)
        or len(set(parts)) != 16
    ):
        return False
    cb_cols = plan.get("clickbench_columns")
    pbi_cols = plan.get("public_bi_columns")
    if not isinstance(cb_cols, list) or not isinstance(pbi_cols, list):
        return False
    if not all(isinstance(c, str) and c for c in cb_cols):
        return False
    if not all(isinstance(c, dict) and isinstance(c.get("table"), str) and isinstance(c.get("col"), str) for c in pbi_cols):
        return False
    recs = canonical_plan_records(plan)
    if len(recs) != 41 or len(set(recs)) != 41:
        return False
    if cb_universe and not all(c in cb_universe for c in cb_cols):
        return False
    if pbi_universe and not all((c["table"], c["col"]) in pbi_universe for c in pbi_cols):
        return False
    return True


def validate_unseen_manifest_columns(unseen_manifest: dict) -> set[str]:
    if not isinstance(unseen_manifest, dict):
        raise VerificationError("UNSEEN_MANIFEST_COLUMNS_INVALID")
    raw_entries = unseen_manifest.get("columns")
    if (
        not isinstance(raw_entries, list)
        or len(raw_entries) != 41
        or not all(isinstance(c, dict) for c in raw_entries)
    ):
        raise VerificationError("UNSEEN_MANIFEST_COLUMNS_INVALID")
    raw_cols = [c.get("col") for c in raw_entries]
    if not all(type(x) is str and x for x in raw_cols) or len(set(raw_cols)) != 41:
        raise VerificationError("UNSEEN_MANIFEST_COLUMNS_INVALID")
    return set(raw_cols)


def check_plan_against_manifest(plan: dict, manifest: dict) -> tuple[bool, int, int]:
    plan_recs = canonical_plan_records(plan)
    man_recs = canonical_manifest_records(manifest)
    ok = (
        type(plan.get("seed_S")) is int
        and type(manifest.get("seed_S")) is int
        and plan["seed_S"] == manifest["seed_S"] == EXPECTED_SEED
        and plan.get("clickbench_partitions") == manifest.get("clickbench_partitions")
        and len(plan_recs) == len(man_recs) == 41
        and len(set(plan_recs)) == len(plan_recs)
        and plan_recs == man_recs
    )
    return ok, len(plan.get("clickbench_partitions", [])), len(plan_recs)


def pure_python_regrade_arch(
    runs: list[dict],
    sealed_grade: dict,
    *,
    expected_arch: str,
    expected_seed: int,
    unseen_col_universe: set[str],
) -> tuple[int, int, dict[str, dict[str, float]]]:
    """Validate sealed grade metadata values (T22-C21-L1 / C21v3-L1), suite/comparator keysets,
    native item ID types (int bw / str col), real-suite column binding to unseen_input_manifest,
    and strict finite IEEE-754 numeric types before recomputing medians, 6dp geomeans, and wins."""
    expected_top = {"arch", "seed", "n_processes", "verdict_this_arch"} | EXPECTED_GRADE_SUITE_KEYS
    if set(sealed_grade.keys()) != expected_top:
        raise VerificationError("SEALED_GRADE_KEYSET_MISMATCH")
    if (
        sealed_grade.get("arch") != expected_arch
        or _require_strict_int(sealed_grade.get("seed"), "grade.seed") != expected_seed
        or _require_strict_int(sealed_grade.get("n_processes"), "grade.n_processes") != len(runs)
    ):
        raise VerificationError("SEALED_GRADE_METADATA_MISMATCH", expected_arch)

    checked = 0
    mismatches = 0
    recomputed_gms: dict[str, dict[str, float]] = {}

    for suite_key, id_key, competitors in SUITE_SPECS:
        per_run_maps: list[dict[object, dict]] = []
        for run in runs:
            rows = run.get(suite_key)
            if not isinstance(rows, list) or not rows:
                raise VerificationError("RAW_RUN_SUITE_INVALID", suite_key)
            rmap: dict[object, dict] = {}
            for row in rows:
                if not isinstance(row, dict) or id_key not in row:
                    raise VerificationError("RAW_RUN_ROW_INVALID", suite_key)
                raw_id = row[id_key]
                if id_key == "bw":
                    if type(raw_id) is not int or raw_id < 0 or raw_id > 32:
                        raise VerificationError("RAW_RUN_BAD_BW_TYPE", suite_key)
                else:
                    if type(raw_id) is not str or not raw_id:
                        raise VerificationError("RAW_RUN_BAD_COL_TYPE", suite_key)
                if raw_id in rmap:
                    raise VerificationError("RAW_RUN_DUPLICATE_ITEM", f"{suite_key}:{raw_id}")
                c21_val = _require_strict_num(row.get("c21"), f"{suite_key}:{raw_id}:c21")
                if c21_val <= 0.0:
                    raise VerificationError("RAW_RUN_NONPOSITIVE_VALUE", f"{suite_key}:{raw_id}:c21")
                rec = {"c21": c21_val}
                for comp in competitors:
                    if comp not in row:
                        raise VerificationError("RAW_RUN_MISSING_COMPETITOR", f"{suite_key}:{raw_id}:{comp}")
                    cv = _require_strict_num(row[comp], f"{suite_key}:{raw_id}:{comp}")
                    if cv <= 0.0:
                        raise VerificationError("RAW_RUN_NONPOSITIVE_VALUE", f"{suite_key}:{raw_id}:{comp}")
                    rec[comp] = cv
                rmap[raw_id] = rec
            per_run_maps.append(rmap)

        item_ids = sorted(per_run_maps[0].keys(), key=lambda x: str(x))
        if any(sorted(rm.keys(), key=lambda x: str(x)) != item_ids for rm in per_run_maps[1:]):
            raise VerificationError("RAW_RUN_ITEM_UNIVERSE_MISMATCH", suite_key)

        # Bind real-dataset suites directly to verified 41-column unseen_input_manifest (closes C21v3-L1)
        if suite_key == "real_for" and set(item_ids) != unseen_col_universe:
            raise VerificationError("REAL_FOR_UNSEEN_COL_MISMATCH", expected_arch)
        if suite_key == "real_delta_seq" and not set(item_ids).issubset(unseen_col_universe):
            raise VerificationError("REAL_DELTA_UNSEEN_COL_MISMATCH", expected_arch)

        sealed_suite = sealed_grade[suite_key]
        if (
            not isinstance(sealed_suite, dict)
            or not isinstance(sealed_suite.get("comparisons"), dict)
            or set(sealed_suite["comparisons"].keys()) != set(competitors)
        ):
            raise VerificationError("SEALED_COMPARATOR_KEYSET_MISMATCH", suite_key)
        if (
            _require_strict_int(sealed_suite.get("items"), f"{suite_key}:items") != len(item_ids)
            or _require_strict_int(sealed_suite.get("n_processes"), f"{suite_key}:n_processes") != len(runs)
        ):
            mismatches += 1

        recomputed_gms[suite_key] = {}
        for comp in competitors:
            ratios = []
            for item_id in item_ids:
                c21_med = statistics.median(rm[item_id]["c21"] for rm in per_run_maps)
                comp_med = statistics.median(rm[item_id][comp] for rm in per_run_maps)
                ratios.append(c21_med / comp_med)
            gm = round(math.exp(sum(math.log(r) for r in ratios) / len(ratios)), 6)
            wins = sum(1 for r in ratios if r > 1.0)
            recomputed_gms[suite_key][comp] = gm
            sc = sealed_suite["comparisons"][comp]
            checked += 1
            if (
                _require_strict_int(sc.get("n"), f"{suite_key}:{comp}:n") != len(ratios)
                or _require_strict_int(sc.get("wins"), f"{suite_key}:{comp}:wins") != wins
                or _require_strict_num(sc.get("geomean"), f"{suite_key}:{comp}:geomean") != gm
            ):
                mismatches += 1

    return checked, mismatches, recomputed_gms


def run_verification(mode: str, expected_manifest_sha256: str | None = None) -> dict:
    if mode != "quick":
        raise VerificationError("UNSUPPORTED_MODE", mode)
    t0 = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="parallax_core21_") as td:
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

            src_dir = snap_dir / "source/core21_rev3_sota"
            sums_count, sums_sha, sums_map = verify_canonical_checksum_file(src_dir, "SHA256SUMS.txt")
            hdr_count, hdr_sha, hdr_map = verify_canonical_checksum_file(src_dir, "frozen_core21_rev3_sha256.txt")

            cxx_path, cxx_ver = resolve_cxx(work_dir)
            harness_cpp = work_dir / "test_rev3_lossless.cpp"
            harness_bin = work_dir / "test_rev3_lossless"
            harness_cpp.write_text(CPP_HARNESS_SRC, encoding="utf-8")

            c_rc, c_out, c_err = run_bounded_subprocess(
                [cxx_path, "-std=c++20", "-O2", f"-I{src_dir / 'frozen_headers'}", str(harness_cpp), "-o", str(harness_bin)],
                cwd=work_dir,
                env=make_clean_env(work_dir),
            )
            if c_rc != 0:
                raise VerificationError("CPP20_COMPILE_FAILED", redact_err(c_err or c_out))

            r_rc, r_out, r_err = run_bounded_subprocess(
                [str(harness_bin)], cwd=work_dir, env=make_clean_env(work_dir)
            )
            if r_rc != 0:
                raise VerificationError("CPP20_LOSSLESS_FAILED", redact_err(r_err or r_out))
            cpp_res = strict_json_loads(r_out)
            compiled_isa = str(cpp_res["compiled_isa"])

            t_rc, t_out, _t_err = run_bounded_subprocess(
                [str(harness_bin), "--tamper-bitflip"], cwd=work_dir, env=make_clean_env(work_dir)
            )
            neg1_ok = (t_rc == 2) and ("TAMPER_BITFLIP_DETECTED_OK" in t_out)

            cb_universe, pbi_universe = load_catalog_universes(src_dir)
            unseen_manifest = strict_json_loads(
                read_regular_file_nofollow(src_dir / "grade/unseen_input_manifest.json").decode("utf-8")
            )
            unseen_col_universe = validate_unseen_manifest_columns(unseen_manifest)
            plan_ok_data = run_unseen_plan(src_dir, EXPECTED_SEED, pyc_dir, work_dir)
            plan_ok_schema = validate_plan_schema(plan_ok_data, EXPECTED_SEED, cb_universe, pbi_universe)
            unseen_match_ok, n_parts, n_cols = check_plan_against_manifest(plan_ok_data, unseen_manifest)
            unseen_match_ok = unseen_match_ok and plan_ok_schema

            plan_bad_data = run_unseen_plan(src_dir, EXPECTED_SEED + 1, pyc_dir, work_dir)
            plan_bad_valid_schema = validate_plan_schema(plan_bad_data, EXPECTED_SEED + 1, cb_universe, pbi_universe)
            bad_match_ok, _, _ = check_plan_against_manifest(plan_bad_data, unseen_manifest)
            neg2_ok = (
                unseen_match_ok
                and plan_bad_valid_schema
                and (not bad_match_ok)
                and (plan_bad_data.get("clickbench_partitions") != plan_ok_data.get("clickbench_partitions"))
                and (canonical_plan_records(plan_bad_data) != canonical_plan_records(plan_ok_data))
            )

            total_comps_checked = 0
            total_regrade_mismatches = 0
            arches_verified = 0
            raw_runs_verified = 0
            archived_flags_all_true = True
            recomputed_claims_gt_1 = True
            loaded_runs_by_arch: dict[str, list[dict]] = {}
            loaded_grades_by_arch: dict[str, dict] = {}
            for arch in ARCHES:
                runs = [
                    strict_json_loads(
                        read_regular_file_nofollow(src_dir / f"grade/runs/{arch}/{arch}_run{i}.json").decode("utf-8")
                    )
                    for i in (1, 2, 3)
                ]
                grade = strict_json_loads(
                    read_regular_file_nofollow(src_dir / f"grade/grade_{arch}.json").decode("utf-8")
                )
                loaded_runs_by_arch[arch] = runs
                loaded_grades_by_arch[arch] = grade
                c_cnt, m_cnt, gms = pure_python_regrade_arch(
                    runs,
                    grade,
                    expected_arch=arch,
                    expected_seed=EXPECTED_SEED,
                    unseen_col_universe=unseen_col_universe,
                )
                total_comps_checked += c_cnt
                total_regrade_mismatches += m_cnt
                arches_verified += 1
                raw_runs_verified += len(runs)

                if not (
                    all(gms["a2_delta_seq"][c] > 1.0 for c in ("fls", "tp4", "sc", "fp4"))
                    and gms["a2_unpack"]["fls"] > 1.0
                    and gms["a2_for"]["fls"] > 1.0
                    and gms["real_for"]["fls"] > 1.0
                    and gms["a2_unpack"]["fp4"] > 1.0
                ):
                    recomputed_claims_gt_1 = False

                v = grade.get("verdict_this_arch", {})
                if not (
                    v.get("claim_I_delta_seq_all4_pass") is True
                    and v.get("claim_II_vs_fastlanes_all3_pass") is True
                    and v.get("claim_II_vs_fastpfor_a2_unpack_pass") is True
                ):
                    archived_flags_all_true = False

            # Negative control 3: mutate by canonical logical item ID (bw == 1) in all 3 runs (closes C21-R3)
            mutated_runs = json.loads(json.dumps(loaded_runs_by_arch["m2max_native"]))
            mutated_rows = 0
            for r in mutated_runs:
                for row in r["a2_unpack"]:
                    if type(row["bw"]) is int and row["bw"] == 1:
                        row["c21"] = float(row["c21"]) * 1.10
                        mutated_rows += 1
            _, mut_mismatches, _ = pure_python_regrade_arch(
                mutated_runs,
                loaded_grades_by_arch["m2max_native"],
                expected_arch="m2max_native",
                expected_seed=EXPECTED_SEED,
                unseen_col_universe=unseen_col_universe,
            )
            neg3_ok = (total_regrade_mismatches == 0) and (mutated_rows == 3) and (mut_mismatches >= 1)

            # Negative control 4: 1-byte tamper in bitpack_vnext.hpp on disposable copy
            tamper_kit_dir = work_dir / "disposable_kit"
            shutil.copytree(snap_dir, tamper_kit_dir)
            _unlock_tree_writable(tamper_kit_dir)
            copy_and_verify_closed_world_snapshot(tamper_kit_dir, work_dir / "disposable_ok_snap", lock_readonly=False)
            hdr_path = tamper_kit_dir / "source/core21_rev3_sota/frozen_headers/qc/bitpack_vnext.hpp"
            flipped = bytearray(read_regular_file_nofollow(hdr_path))
            flipped[-1] ^= 0x01
            with hdr_path.open("wb") as hf:
                hf.write(bytes(flipped))

            neg4_ok = False
            neg4_err_code = ""
            try:
                copy_and_verify_closed_world_snapshot(
                    tamper_kit_dir, work_dir / "disposable_tampered_snap", lock_readonly=False
                )
            except VerificationError as exc:
                neg4_err_code = exc.code
                neg4_ok = exc.code == "SNAPSHOT_SHA256_MISMATCH"

            input_sha256 = {
                "source/core21_rev3_sota/SHA256SUMS.txt": sums_sha,
                "source/core21_rev3_sota/frozen_core21_rev3_sha256.txt": hdr_sha,
                "source/core21_rev3_sota/frozen_headers/qc/bitpack.hpp": hdr_map["frozen_headers/qc/bitpack.hpp"],
                "source/core21_rev3_sota/frozen_headers/qc/bitpack_vnext.hpp": hdr_map["frozen_headers/qc/bitpack_vnext.hpp"],
                "source/core21_rev3_sota/grade/unseen_input_manifest.json": sums_map["grade/unseen_input_manifest.json"],
                "source/core21_rev3_sota/grade/grade_m2max_native.json": sums_map["grade/grade_m2max_native.json"],
                "source/core21_rev3_sota/grade/grade_zen4_avx2.json": sums_map["grade/grade_zen4_avx2.json"],
                "source/core21_rev3_sota/grade/grade_zen4_avx512.json": sums_map["grade/grade_zen4_avx512.json"],
            }

            positives = {
                "standalone_manifest_files_verified": len(verified_files),
                "upstream_sha256sums_verified": sums_count,
                "frozen_headers_verified": hdr_count,
                "cpp20_unpack_bw_checked": _require_strict_int(cpp_res["unpack_bw_checked"], "unpack_bw_checked"),
                "cpp20_for_bw_checked": _require_strict_int(cpp_res["for_bw_checked"], "for_bw_checked"),
                "cpp20_delta_actual_bws_verified": cpp_res["delta_actual_bws"],
                "unseen_manifest_seed_matches_plan": _require_strict_int(unseen_manifest["seed_S"], "seed_S"),
                "unseen_clickbench_partitions": n_parts,
                "unseen_total_columns": n_cols,
                "unseen_plan_canonical_match": unseen_match_ok,
                "regrade_arches_verified": arches_verified,
                "regrade_raw_runs_verified": raw_runs_verified,
                "regrade_comparisons_checked": total_comps_checked,
                "regrade_mismatches": total_regrade_mismatches,
                "recomputed_claim_geomeans_all_gt_1": recomputed_claims_gt_1,
                "archived_sota_verdict_flags_all_true": archived_flags_all_true,
                "independent_bootstrap_ci_recomputed": False,
            }

            negative_controls = {
                "neg1_packed_buffer_1bit_flip_causes_roundtrip_mismatch": neg1_ok,
                "neg2_perturbed_seed_fails_unseen_manifest_match": neg2_ok,
                "neg3_raw_run_perturbation_fails_regrade_gate": neg3_ok,
                "neg4_frozen_header_1byte_tamper_rejected_by_manifest_gate": neg4_ok,
            }

            assertion_errs = check_declarative_assertions(spec, positives, negative_controls, input_sha256)
            verdict = (
                "PASS"
                if unseen_match_ok
                and total_regrade_mismatches == 0
                and recomputed_claims_gt_1
                and archived_flags_all_true
                and all(negative_controls.values())
                and not assertion_errs
                else "FAIL"
            )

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
                    "cxx_compiler_path": cxx_path,
                    "cxx_compiler_version": cxx_ver,
                    "compiled_isa_path": compiled_isa,
                },
                "input_sha256": input_sha256,
                "positives": positives,
                "negative_controls": negative_controls,
                "diagnostics": {
                    "neg4_caught_error_code": neg4_err_code,
                    "standalone_assertion_errors": assertion_errs,
                },
                "non_claims": [
                    "Performs a fresh host-toolchain C++20 (-std=c++20 -O2, default compiler ISA path recorded in environment) lossless round-trip check of frozen Rev 3 headers, replays deterministic unseen dataset selection, and independently recomputes all 3-arch median ratios, 6dp geometric means, and win counts from 9 archived fresh-process runs.",
                    "Does NOT force non-default ISA flags (such as -mavx512f when not enabled by the host compiler's default target), does NOT re-benchmark competitor SIMD libraries live on ClickBench/PublicBI parquet files, and does NOT replay NumPy PCG64 10,000-resample bootstrap CIs (archived_sota_verdict_flags_all_true echoes sealed grade flags; full bootstrap replay requires upstream run_repro_grade.sh + numpy).",
                    "Upstream git commit binding is anchored by pinned bundled file SHA-256 hashes only (not verified against remote git history offline). Pre-import authentication of the runner script itself requires an external launcher (such as frozen scripts/verify_pack.py or a caller verifying runner bytes before running `python3 -IB --expected-manifest-sha256 <hex64>`).",
                ],
                "verdict": verdict,
            }
        finally:
            _unlock_tree_writable(snap_dir)


if __name__ == "__main__":
    raise SystemExit(run_cli_main("Standalone cleanroom verifier for Core 21 BitPack Rev 3 (IRC-SOTA v5)", run_verification))
