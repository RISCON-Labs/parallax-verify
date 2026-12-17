#!/usr/bin/env python3
"""D5 Flagship IRC Kit: Compound Disaster & Reinsurance Engine (v3, 100% Standalone).

Closes all Turn 12 findings (C12-H1, C12-M1..M3, C12-L1..L2, C2-01..07):
- Standalone closed-world `release_manifest.json` verification (all 22 files, pre-resolve
  symlink rejection, unlisted-file & bytecode rejection) BEFORE executing any bundled Python;
  copies ONLY manifest-verified source files into a fresh isolated temp snapshot with empty
  `-X pycache_prefix` before running unit tests and portal bridge.
- Explicit CONUS `labels.csv` cardinality (`17,015` rows) + exact `4,056`-cell scored test
  population identity across `answer_A.csv`, `answer_B.csv`, `reference.csv` (A & B) AND
  strict subset inclusion in `labels.csv` (`0` unknown keys).
- Custom `unittest.TestResult` subclass collecting actual `startTest` IDs plus zero
  failures/errors/skipped/expectedFailures/unexpectedSuccesses assertions.
- Bridge mutation control positively verifies each untouched copy first AND asserts the exact
  hash-gate `ValueError` message (`'unexpected release'` for `hashes.json`, filename for others).
- Every file handle uses a `with` context manager (zero unclosed handles / ResourceWarnings).
- Analytical Brier delta computed from exact serialized & scorer-clipped old/new probabilities.
"""
from __future__ import annotations

import argparse
import csv
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import json
import math
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone

KIT_DIR = pathlib.Path(__file__).resolve().parent
FIXTURES_CX2 = KIT_DIR / "fixtures/cx2"
SUBPROC_TIMEOUT_S = 60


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
    return hashlib.sha256(path.read_bytes()).hexdigest()


def q_str(val: float, places: int) -> str:
    q = Decimal(10) ** (-places)
    return str(Decimal(repr(val)).quantize(q, rounding=ROUND_HALF_UP))


def check_no_symlink_components(base: pathlib.Path, rel: pathlib.PurePosixPath) -> None:
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise VerificationError("SYMLINK_FORBIDDEN", rel.as_posix())


EXPECTED_RELEASE_ID = "compound-reinsurance-d5-v5"
POLICY_ID = "PARALLAX-M0-v5"
EXPECTED_MANIFEST_FILE_COUNT = 22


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

    return json.loads(raw, object_pairs_hook=no_dupes, parse_constant=reject_const)


def copy_and_verify_closed_world_snapshot(kit_dir: pathlib.Path, snap_root: pathlib.Path) -> tuple[dict[str, str], dict]:
    """Copy ALL 22 manifest files into snap_root FIRST, then verify EVERY destination file SHA-256 on disk
    against strict duplicate-key-rejected release_manifest.json (zero TOCTOU between verify and execute)."""
    mpath = kit_dir / "release_manifest.json"
    if kit_dir.is_symlink() or mpath.is_symlink() or not mpath.is_file():
        raise VerificationError("RELEASE_MANIFEST_MISSING")
    manifest = strict_json_loads(mpath.read_text(encoding="utf-8"))
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema_version") != "riscon.parallax.release-manifest.v1"
        or manifest.get("asset_id") != "compound-reinsurance"
        or manifest.get("release_id") != EXPECTED_RELEASE_ID
    ):
        raise VerificationError("RELEASE_MANIFEST_HEADER_INVALID")
    files = manifest.get("files")
    if (
        not isinstance(files, dict)
        or manifest.get("file_count") != EXPECTED_MANIFEST_FILE_COUNT
        or len(files) != EXPECTED_MANIFEST_FILE_COUNT
    ):
        raise VerificationError("RELEASE_MANIFEST_COUNT_INVALID")

    kit_resolved = kit_dir.resolve()
    actual_rel_files: set[str] = set()
    for fp in sorted(kit_dir.rglob("*")):
        rel = fp.relative_to(kit_dir)
        if fp.is_symlink():
            raise VerificationError("SYMLINK_FORBIDDEN", rel.as_posix())
        if fp.name == ".DS_Store":
            continue
        if fp.is_dir():
            if fp.name == "__pycache__":
                raise VerificationError("PYCACHE_FORBIDDEN_IN_KIT", rel.as_posix())
            continue
        rel_str = rel.as_posix()
        if rel_str == "release_manifest.json":
            continue
        actual_rel_files.add(rel_str)

    if actual_rel_files != set(files.keys()):
        extra = sorted(actual_rel_files - set(files.keys()))
        missing = sorted(set(files.keys()) - actual_rel_files)
        raise VerificationError("CLOSED_WORLD_MANIFEST_MISMATCH", f"extra={extra[:3]} missing={missing[:3]}")

    verified: dict[str, str] = {}
    for rel_str, exp_sha in sorted(files.items()):
        rel = pathlib.PurePosixPath(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            raise VerificationError("MANIFEST_PATH_ESCAPE", rel_str)
        check_no_symlink_components(kit_dir, rel)
        src = (kit_dir / rel_str).resolve()
        if not src.is_relative_to(kit_resolved) or not src.is_file():
            raise VerificationError("MANIFEST_FILE_INVALID", rel_str)
        dst = snap_root / rel_str
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        act = sha256_file(dst)
        if act != exp_sha:
            raise VerificationError("SNAPSHOT_SHA256_MISMATCH", rel_str)
        verified[rel_str] = act

    expected = strict_json_loads((snap_root / "expected_metrics.json").read_text(encoding="utf-8"))
    return verified, expected


def derive_compound_label_1pct(liability_usd: int | None, causes_cents: list[int]) -> tuple[bool, int]:
    """Authoritative CX-2 label rule (locked score.py:166):
    cause_indemnity_cents >= liability_usd  <=>  indemnity_usd / liability_usd >= 0.01 (1% loss ratio).
    """
    if liability_usd is None or liability_usd <= 0:
        return False, 0
    threshold_cents = liability_usd
    triggered = sum(1 for c in causes_cents if c >= threshold_cents)
    return True, (1 if triggered >= 2 else 0)


def check_1pct_threshold_boundaries() -> dict:
    cases = [
        ("below_1pct_both", 100, [99, 99, 0, 0, 0], (True, 0)),
        ("only_one_at_1pct", 100, [100, 99, 0, 0, 0], (True, 0)),
        ("exact_two_at_1pct", 100, [100, 100, 0, 0, 0], (True, 1)),
        ("above_1pct_two", 100, [101, 150, 0, 0, 0], (True, 1)),
        ("zero_liability_excluded", 0, [100, 100, 0, 0, 0], (False, 0)),
        ("missing_liability_excluded", None, [100, 100, 0, 0, 0], (False, 0)),
    ]
    for name, L, causes, exp in cases:
        got = derive_compound_label_1pct(L, causes)
        if got != exp:
            raise VerificationError("BOUNDARY_RULE_FAILURE", f"{name}: got={got} exp={exp}")
    return {"boundary_cases_passed": len(cases), "rule": "cause_cents >= liability_usd <=> 1% loss ratio"}


def verify_cx2_fixtures(fx_dir: pathlib.Path, exp_cx2: dict) -> dict:
    """Pure positive CX-2 verifier over CSV fixtures on disk (unchanged for both positive & negative runs)."""
    errors: list[str] = []
    labels_csv = fx_dir / "labels.csv"
    ans_a_csv = fx_dir / "answer_A.csv"
    ans_b_csv = fx_dir / "answer_B.csv"
    ref_csv = fx_dir / "reference.csv"

    label_map: dict[tuple[str, int], tuple[bool, int | None, int]] = {}
    label_mismatches = 0
    with labels_csv.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            key = (row["fips"].strip(), int(row["year"]))
            if key in label_map:
                errors.append("DUPLICATE_LABEL_KEY")
                continue
            raw_l = row["L"].strip()
            has_l = raw_l != ""
            L = int(raw_l) if has_l else None
            causes = [int(row[c]) for c in ("dry", "wet", "storm", "hail", "cold")]
            defined, y_der = derive_compound_label_1pct(L, causes)
            raw_y = row["Y"].strip()
            if defined:
                if raw_y not in ("0", "1"):
                    errors.append("INVALID_LABEL_VALUE")
                elif int(raw_y) != y_der:
                    label_mismatches += 1
            else:
                if raw_y != "":
                    errors.append("UNEXPECTED_LABEL_ON_UNDEFINED_CELL")
            label_map[key] = (has_l, L, y_der)
    if label_mismatches > 0:
        errors.append("LABEL_DERIVATION_MISMATCH")
    if len(label_map) != exp_cx2["conus_label_rows"]:
        errors.append("CONUS_LABEL_ROW_COUNT_MISMATCH")

    ref_by_view: dict[str, dict[tuple[str, int], float]] = {"A": {}, "B": {}}
    with ref_csv.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            v = row["view"].strip()
            if v not in ref_by_view:
                errors.append(f"UNKNOWN_REFERENCE_VIEW:{v}")
                continue
            key = (row["fips"].strip(), int(row["year"]))
            if key in ref_by_view[v]:
                errors.append(f"DUPLICATE_REFERENCE_KEY_{v}")
                continue
            t_raw = float(row["T"])
            if not math.isfinite(t_raw) or not (0.0 <= t_raw <= 1.0):
                errors.append(f"INVALID_REFERENCE_PROB_{v}")
                continue
            ref_by_view[v][key] = min(0.999, max(0.001, t_raw))

    def score_view(view_name: str, ans_csv: pathlib.Path) -> tuple[set[tuple[str, int]], dict]:
        seen: set[tuple[str, int]] = set()
        defined_cnt = miss_l_cnt = nonpos_l_cnt = unknown_key_cnt = events = 0
        sq_c: list[float] = []
        sq_t: list[float] = []
        preds_c: list[float] = []

        with ans_csv.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                key = (row["fips"].strip(), int(row["year"]))
                if key in seen:
                    errors.append(f"DUPLICATE_PREDICTION_KEY_{view_name}")
                    continue
                seen.add(key)
                p_raw = float(row["p"])
                if not math.isfinite(p_raw) or not (0.0 <= p_raw <= 1.0):
                    errors.append(f"INVALID_PROBABILITY_{view_name}")
                    continue
                p = min(0.999, max(0.001, p_raw))
                if key not in label_map:
                    unknown_key_cnt += 1
                    continue
                has_l, L, y = label_map[key]
                if not has_l:
                    miss_l_cnt += 1
                    continue
                if L is None or L <= 0:
                    nonpos_l_cnt += 1
                    continue
                if key not in ref_by_view[view_name]:
                    errors.append(f"MISSING_REFERENCE_CELL_{view_name}")
                    continue
                t_p = ref_by_view[view_name][key]
                defined_cnt += 1
                events += y
                preds_c.append(p)
                sq_c.append((p - y) ** 2)
                sq_t.append((t_p - y) ** 2)

        if defined_cnt == 0:
            errors.append(f"EMPTY_DEFINED_POPULATION_{view_name}")
            return seen, {"defined_cells": 0}
        bs_c = math.fsum(sq_c) / defined_cnt
        bs_t = math.fsum(sq_t) / defined_cnt
        base_rate = events / defined_cnt
        mean_p = math.fsum(preds_c) / defined_cnt
        bias_pp = (mean_p - base_rate) * 100.0
        rel_deg_pct = ((bs_c / bs_t) - 1.0) * 100.0
        return seen, {
            "total_test_cells": len(seen),
            "defined_cells": defined_cnt,
            "excluded_missing_liability": miss_l_cnt,
            "excluded_nonpositive_liability": nonpos_l_cnt,
            "excluded_unknown_key": unknown_key_cnt,
            "excluded_total": miss_l_cnt + nonpos_l_cnt + unknown_key_cnt,
            "events": events,
            "base_rate": round(base_rate, 6),
            "mean_pred": round(mean_p, 6),
            "candidate_brier_unrounded": bs_c,
            "anchor_T_brier_unrounded": bs_t,
            "candidate_brier_6dp": q_str(bs_c, 6),
            "anchor_T_brier_6dp": q_str(bs_t, 6),
            "bias_pp_4dp": q_str(bias_pp, 4),
            "rel_degradation_pct_4dp": q_str(rel_deg_pct, 4),
            "worse_than_anchor_T": bs_c > bs_t,
        }

    keys_a, res_a = score_view("A", ans_a_csv)
    keys_b, res_b = score_view("B", ans_b_csv)
    if (
        keys_a != keys_b
        or keys_a != set(ref_by_view["A"].keys())
        or keys_b != set(ref_by_view["B"].keys())
        or not keys_a.issubset(label_map.keys())
    ):
        errors.append("TEST_POPULATION_MISMATCH")

    for vname, vres, exp_v in (("A", res_a, exp_cx2["view_A"]), ("B", res_b, exp_cx2["view_B"])):
        if vres.get("total_test_cells") != exp_cx2["total_test_cells"]:
            errors.append(f"TOTAL_CELL_COUNT_MISMATCH_{vname}")
        if vres.get("defined_cells") != exp_cx2["defined_cells"]:
            errors.append("DEFINED_CELL_COUNT_MISMATCH")
        if vres.get("excluded_missing_liability") != exp_cx2["excluded_missing_liability"]:
            errors.append(f"EXCLUDED_MISSING_MISMATCH_{vname}")
        if vres.get("excluded_nonpositive_liability") != exp_cx2["excluded_nonpositive_liability"]:
            errors.append(f"EXCLUDED_NONPOS_MISMATCH_{vname}")
        if vres.get("excluded_unknown_key", 0) != 0:
            errors.append(f"UNEXPECTED_UNKNOWN_KEYS_{vname}")
        if vres.get("events") != exp_cx2["events"]:
            errors.append(f"EVENT_COUNT_MISMATCH_{vname}")
        if vres.get("candidate_brier_6dp") != exp_v["candidate_brier_6dp"]:
            errors.append("BRIER_SCORE_MISMATCH")
        if vres.get("anchor_T_brier_6dp") != exp_v["anchor_T_brier_6dp"]:
            errors.append(f"ANCHOR_T_BRIER_MISMATCH_{vname}")
        if vres.get("bias_pp_4dp") != exp_v["bias_pp_4dp"]:
            errors.append(f"BIAS_MISMATCH_{vname}")
        if vres.get("rel_degradation_pct_4dp") != exp_v["rel_degradation_pct_4dp"]:
            errors.append(f"REL_DEGRADATION_MISMATCH_{vname}")
        if not vres.get("worse_than_anchor_T"):
            errors.append(f"FAILED_EXAM_DIRECTION_MISMATCH_{vname}")

    return {
        "verdict": "PASS" if not errors else "FAIL",
        "errors": sorted(set(errors)),
        "conus_label_rows": len(label_map),
        "label_derivation_mismatches": label_mismatches,
        "view_A": res_a,
        "view_B": res_b,
        "reproduces_failed_prediction_exam_honestly": bool(res_a.get("worse_than_anchor_T") and res_b.get("worse_than_anchor_T")),
    }


def run_isolated_pure_unittests(snap_reins_dir: pathlib.Path, pycache_dir: pathlib.Path, expected_names: list[str]) -> dict:
    """Execute pinned 13 standalone tests from isolated snapshot using a real TestResult.startTest collector."""
    runner_code = (
        "import json, sys, unittest\n"
        "sys.path.insert(0, '.')\n"
        "class RecordingResult(unittest.TestResult):\n"
        "    def __init__(self):\n"
        "        super().__init__()\n"
        "        self.started_ids = []\n"
        "    def startTest(self, test):\n"
        "        super().startTest(test)\n"
        "        self.started_ids.append(test.id())\n"
        "loader = unittest.TestLoader()\n"
        "req = json.loads(sys.argv[1])\n"
        "suite = unittest.TestSuite([loader.loadTestsFromName(f'test_model.Research.{n}') for n in req])\n"
        "res = RecordingResult()\n"
        "suite.run(res)\n"
        "out = {\n"
        "    'tests_run': res.testsRun,\n"
        "    'failures': len(res.failures),\n"
        "    'errors': len(res.errors),\n"
        "    'skipped': len(res.skipped),\n"
        "    'expected_failures': len(res.expectedFailures),\n"
        "    'unexpected_successes': len(res.unexpectedSuccesses),\n"
        "    'started_ids': res.started_ids,\n"
        "}\n"
        "print(json.dumps(out))\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", "-X", f"pycache_prefix={pycache_dir}", "-c", runner_code, json.dumps(expected_names)],
            cwd=str(snap_reins_dir),
            capture_output=True,
            text=True,
            timeout=SUBPROC_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerificationError("PURE_UNITTEST_EXEC_ERROR", str(exc), exit_code=2) from exc
    if proc.returncode != 0:
        raise VerificationError("PURE_UNITTEST_PROCESS_FAILED", proc.stderr)
    data = json.loads(proc.stdout.strip())
    actual_methods = [tid.split(".")[-1] for tid in data["started_ids"]]
    if (
        data["tests_run"] != len(expected_names)
        or data["failures"] != 0
        or data["errors"] != 0
        or data["skipped"] != 0
        or data["expected_failures"] != 0
        or data["unexpected_successes"] != 0
        or len(set(data["started_ids"])) != len(expected_names)
        or sorted(actual_methods) != sorted(expected_names)
    ):
        raise VerificationError("PURE_UNITTEST_COVERAGE_FAILED", json.dumps(data))
    data["executed_names"] = sorted(actual_methods)
    return data


def run_isolated_portal_bridge_check(snap_reins_dir: pathlib.Path, pycache_dir: pathlib.Path, expected_year: int, expected_muts: int) -> dict:
    """Execute bundled compound_forecast.py in an isolated -IB subprocess (never in-process runpy)
    verifying untouched copy first and asserting exact ValueError message per mutated file."""
    bridge_code = (
        "import json, pathlib, runpy, shutil, sys, tempfile\n"
        "reins = pathlib.Path(sys.argv[1])\n"
        "exp_year = int(sys.argv[2])\n"
        "mod = runpy.run_path(str(reins / 'compound_forecast.py'))\n"
        "read_fn = mod['read_forecast']\n"
        "results_dir = reins / 'results'\n"
        "fc = read_fn(results_dir)\n"
        "if fc['forecast']['year'] != exp_year:\n"
        "    raise SystemExit('BRIDGE_FORECAST_YEAR_MISMATCH')\n"
        "mut_files = ('forecast.json', 'scores.json', 'reconciliation.json', 'years.csv', 'hashes.json')\n"
        "rej = {}\n"
        "for name in mut_files:\n"
        "    exp_msg = 'unexpected release' if name == 'hashes.json' else name\n"
        "    with tempfile.TemporaryDirectory() as td:\n"
        "        fake = pathlib.Path(td) / 'fake'\n"
        "        shutil.copytree(results_dir, fake)\n"
        "        if read_fn(fake)['forecast']['year'] != exp_year:\n"
        "            raise SystemExit(f'BRIDGE_UNTOUCHED_COPY_FAILED:{name}')\n"
        "        with (fake / name).open('ab') as fh:\n"
        "            fh.write(b' ')\n"
        "        try:\n"
        "            read_fn(fake)\n"
        "        except ValueError as exc:\n"
        "            if str(exc) != exp_msg:\n"
        "                raise SystemExit(f'BRIDGE_UNEXPECTED_ERROR_MSG:{name}:{exc!r}')\n"
        "            rej[name] = str(exc)\n"
        "        else:\n"
        "            raise SystemExit(f'BRIDGE_TAMPER_NOT_REJECTED:{name}')\n"
        "print(json.dumps({'forecast_year': exp_year, 'mutations_total': len(mut_files), 'mutations_rejected': len(rej), 'rejected_error_messages': rej}))\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-IB", "-X", f"pycache_prefix={pycache_dir}", "-c", bridge_code, str(snap_reins_dir), str(expected_year)],
            cwd=str(snap_reins_dir),
            capture_output=True,
            text=True,
            timeout=SUBPROC_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerificationError("BRIDGE_SUBPROC_EXEC_ERROR", str(exc), exit_code=2) from exc
    if proc.returncode != 0:
        raise VerificationError("BRIDGE_CHECK_FAILED", (proc.stderr or proc.stdout).strip())
    data = json.loads(proc.stdout.strip())
    if data.get("mutations_rejected") != expected_muts:
        raise VerificationError("BRIDGE_MUTATION_REJECTION_FAILED", json.dumps(data))
    return data


def run_negative_controls_e2e(fx_dir: pathlib.Path, exp_cx2: dict, pin_neg: dict, pos_base: dict) -> dict:
    """Copy CSV fixtures to temp dirs, mutate actual CSV files on disk (using with-blocks), run UNCHANGED verify_cx2_fixtures."""
    # Neg 1: Flip stored Y on pinned cell ("01021", 2020) -> LABEL_DERIVATION_MISMATCH
    with tempfile.TemporaryDirectory() as td:
        d1 = pathlib.Path(td) / "fx"
        shutil.copytree(fx_dir, d1)
        t_fips, t_yr = str(pin_neg["label_tamper_key"][0]), str(pin_neg["label_tamper_key"][1])
        with (d1 / "labels.csv").open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        fields = list(rows[0].keys())
        hit = False
        for r in rows:
            if r["fips"].strip() == t_fips and r["year"].strip() == t_yr:
                r["Y"] = "0" if r["Y"].strip() == "1" else "1"
                hit = True
                break
        if not hit:
            raise VerificationError("NEG1_TARGET_CELL_MISSING")
        with (d1 / "labels.csv").open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)
        n1 = verify_cx2_fixtures(d1, exp_cx2)
        neg1_ok = (n1["verdict"] == "FAIL") and ("LABEL_DERIVATION_MISMATCH" in n1["errors"])

    # Neg 2: Set L=0 and Y="" on pinned cell ("01021", 2020) -> DEFINED_CELL_COUNT_MISMATCH on BOTH views
    with tempfile.TemporaryDirectory() as td:
        d2 = pathlib.Path(td) / "fx"
        shutil.copytree(fx_dir, d2)
        t_fips, t_yr = str(pin_neg["liability_corrupt_key"][0]), str(pin_neg["liability_corrupt_key"][1])
        with (d2 / "labels.csv").open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        fields = list(rows[0].keys())
        for r in rows:
            if r["fips"].strip() == t_fips and r["year"].strip() == t_yr:
                r["L"] = "0"
                r["Y"] = ""
                break
        with (d2 / "labels.csv").open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)
        n2 = verify_cx2_fixtures(d2, exp_cx2)
        neg2_ok = (
            n2["verdict"] == "FAIL"
            and "DEFINED_CELL_COUNT_MISMATCH" in n2["errors"]
            and n2["view_A"]["defined_cells"] == exp_cx2["defined_cells"] - 1
            and n2["view_B"]["defined_cells"] == exp_cx2["defined_cells"] - 1
            and n2["view_A"]["excluded_nonpositive_liability"] == exp_cx2["excluded_nonpositive_liability"] + 1
            and n2["view_B"]["excluded_nonpositive_liability"] == exp_cx2["excluded_nonpositive_liability"] + 1
        )

    # Neg 3: Perturb prediction p on pinned high-slope cell ("01095", 2020) -> exact clipped/serialized analytical delta
    with tempfile.TemporaryDirectory() as td:
        d3 = pathlib.Path(td) / "fx"
        shutil.copytree(fx_dir, d3)
        t_fips, t_yr = str(pin_neg["high_slope_pred_key"][0]), str(pin_neg["high_slope_pred_key"][1])
        with (d3 / "answer_A.csv").open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        fields = list(rows[0].keys())
        orig_clipped = None
        new_clipped = None
        for r in rows:
            if r["fips"].strip() == t_fips and r["year"].strip() == t_yr:
                orig_raw = float(r["p"])
                orig_clipped = min(0.999, max(0.001, orig_raw))
                new_str = f"{min(0.999, orig_raw + 0.5):.10f}"
                r["p"] = new_str
                new_clipped = min(0.999, max(0.001, float(new_str)))
                break
        if orig_clipped is None or new_clipped is None:
            raise VerificationError("NEG3_TARGET_CELL_MISSING")
        with (d3 / "answer_A.csv").open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)
        y_cell = None
        with (d3 / "labels.csv").open(encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                if r["fips"].strip() == t_fips and r["year"].strip() == t_yr:
                    y_cell = int(r["Y"])
                    break
        if y_cell is None:
            raise VerificationError("NEG3_LABEL_MISSING")
        expected_delta = (((new_clipped - y_cell) ** 2) - ((orig_clipped - y_cell) ** 2)) / exp_cx2["defined_cells"]
        n3 = verify_cx2_fixtures(d3, exp_cx2)
        actual_delta = n3["view_A"]["candidate_brier_unrounded"] - pos_base["view_A"]["candidate_brier_unrounded"]
        neg3_ok = (
            n3["verdict"] == "FAIL"
            and "BRIER_SCORE_MISMATCH" in n3["errors"]
            and abs(actual_delta - expected_delta) <= 1e-12
        )

    return {
        "neg1_stored_label_tamper_rejected": neg1_ok,
        "neg1_errors": n1["errors"],
        "neg2_liability_zero_both_views_rejected": neg2_ok,
        "neg2_defined_after": {"A": n2["view_A"]["defined_cells"], "B": n2["view_B"]["defined_cells"]},
        "neg2_nonpos_after": {"A": n2["view_A"]["excluded_nonpositive_liability"], "B": n2["view_B"]["excluded_nonpositive_liability"]},
        "neg3_high_slope_pred_tamper_rejected": neg3_ok,
        "neg3_target_key": pin_neg["high_slope_pred_key"],
        "neg3_analytical_delta_6dp": q_str(expected_delta, 6),
        "neg3_actual_delta_6dp": q_str(actual_delta, 6),
    }


def run_kit(mode: str) -> tuple[int, dict]:
    t0 = time.monotonic()
    if sys.version_info < (3, 10):
        raise VerificationError("PYTHON_3_10_OR_NEWER_REQUIRED", sys.version.split()[0], exit_code=2)

    if mode != "quick":
        return 2, {
            "schema_version": "riscon.parallax.irc-receipt.v2",
            "run_id": uuid.uuid4().hex,
            "release_id": EXPECTED_RELEASE_ID,
            "verification_policy": POLICY_ID,
            "asset_id": "compound-reinsurance",
            "irc_track": "IRC-D5",
            "oracle_tier": "O3",
            "mode": mode,
            "mode_effective": "UNSUPPORTED",
            "error_code": "MODE_NOT_IMPLEMENTED",
            "supported_modes": ["quick"],
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_s": round(time.monotonic() - t0, 3),
            "verdict": "ERROR",
        }

    # Copy ALL 22 manifest files into disposable snapshot FIRST, verify destination SHA-256s,
    # and run unit tests, portal bridge, positive CX-2 scoring, and negative controls strictly from snapshot.
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        snap_root = tdp / "snap"
        pycache_dir = tdp / "empty_pycache"
        snap_root.mkdir()
        pycache_dir.mkdir()

        verified_manifest_files, expected = copy_and_verify_closed_world_snapshot(KIT_DIR, snap_root)
        input_hashes: dict[str, str] = {}
        for rel, exp_sha in sorted(expected["pinned_fixture_sha256"].items()):
            act = verified_manifest_files.get(rel)
            if act != exp_sha:
                raise VerificationError("FIXTURE_SHA256_MISMATCH", rel)
            input_hashes[rel] = act

        snap_reins = snap_root / "source/compound-reinsurance"
        snap_fx = snap_root / "fixtures/cx2"

        # Score O3 CX-2 fixtures and end-to-end negative controls STRICTLY BEFORE executing ANY bundled code (C14-M1)
        boundary_res = check_1pct_threshold_boundaries()
        cx2_res = verify_cx2_fixtures(snap_fx, expected["expected_cx2"])
        if cx2_res["verdict"] != "PASS":
            raise VerificationError("CX2_POSITIVE_VERIFICATION_FAILED", ",".join(cx2_res["errors"]))
        neg_res = run_negative_controls_e2e(snap_fx, expected["expected_cx2"], expected["pinned_negative_control_cells"], cx2_res)

        # Now run bundled model tests and portal bridge in isolated -IB subprocesses
        unit_res = run_isolated_pure_unittests(snap_reins, pycache_dir, expected["expected_pure_unittest_names"])
        bridge_res = run_isolated_portal_bridge_check(
            snap_reins,
            pycache_dir,
            expected["expected_bridge_year"],
            expected["expected_bridge_mutations_rejected"],
        )

    negs_ok = (
        neg_res["neg1_stored_label_tamper_rejected"]
        and neg_res["neg2_liability_zero_both_views_rejected"]
        and neg_res["neg3_high_slope_pred_tamper_rejected"]
    )
    overall = (cx2_res["verdict"] == "PASS") and negs_ok

    def clean_view(v: dict) -> dict:
        return {k: val for k, val in v.items() if not k.endswith("_unrounded")}

    receipt = {
        "schema_version": "riscon.parallax.irc-receipt.v2",
        "run_id": uuid.uuid4().hex,
        "release_id": EXPECTED_RELEASE_ID,
        "verification_policy": POLICY_ID,
        "asset_id": "compound-reinsurance",
        "irc_track": "IRC-D5",
        "oracle_tier": expected["oracle_tier"],
        "oracle_by_claim": expected["oracle_by_claim"],
        "claim_type": expected["claim_type"],
        "non_claims": expected["non_claims"],
        "mode": mode,
        "mode_effective": "quick",
        "execution_profile": "single",
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_s": round(time.monotonic() - t0, 3),
        "environment": {
            "python": sys.version.split()[0],
            "requires_python": expected["requires_python"],
        },
        "input_sha256": input_hashes,
        "positives": {
            "standalone_manifest_files_verified": len(verified_manifest_files),
            "boundary_1pct_rule": boundary_res,
            "unittest_tests_run": unit_res["tests_run"],
            "unittest_failures": unit_res["failures"],
            "unittest_errors": unit_res["errors"],
            "unittest_skipped": unit_res["skipped"],
            "unittest_expected_failures": unit_res["expected_failures"],
            "unittest_unexpected_successes": unit_res["unexpected_successes"],
            "unittest_names": unit_res["executed_names"],
            "bridge_forecast_year": bridge_res["forecast_year"],
            "bridge_mutations_total": bridge_res["mutations_total"],
            "bridge_mutations_rejected": bridge_res["mutations_rejected"],
            "bridge_rejected_error_messages": bridge_res["rejected_error_messages"],
            "cx2_conus_label_rows": cx2_res["conus_label_rows"],
            "cx2_label_derivation_mismatches": cx2_res["label_derivation_mismatches"],
            "cx2_view_A": clean_view(cx2_res["view_A"]),
            "cx2_view_B": clean_view(cx2_res["view_B"]),
            "cx2_reproduces_failed_prediction_exam_honestly": cx2_res["reproduces_failed_prediction_exam_honestly"],
        },
        "negative_controls": neg_res,
        "verdict": "PASS" if overall else "FAIL",
    }
    return (0 if overall else 1), receipt


def main() -> int:
    ap = argparse.ArgumentParser(description="Compound-Reinsurance / CX-2 D5 external reproduction verifier (v3)")
    ap.add_argument("--mode", choices=("quick", "full"), default="quick")
    ap.add_argument("--out", type=pathlib.Path, default=None)
    args = ap.parse_args()
    try:
        rc, res = run_kit(args.mode)
    except VerificationError as exc:
        rc = exc.exit_code
        res = {
            "schema_version": "riscon.parallax.irc-receipt.v2",
            "run_id": uuid.uuid4().hex,
            "release_id": EXPECTED_RELEASE_ID,
            "verification_policy": POLICY_ID,
            "asset_id": "compound-reinsurance",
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
