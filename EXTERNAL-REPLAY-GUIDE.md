# PROJECT PARALLAX — Independent External Cleanroom Replay Guide (`M1 / E3`)

**Purpose:** Enable any unaffiliated third-party reviewer, security researcher, or institutional auditor to independently reproduce, verify, and (if defective) refute RISCON Labs' 6 `ADMITTED_M0` standalone verification kits (`3 IRC-D5 + 3 W1 IRC-SOTA`) on their own machine using standard open-source tools (Python 3.10+, OpenSSL, C11/C++20 compiler, Go toolchain, Git) — with **zero proprietary credentials, zero RISCON cloud dependencies, and zero trust in RISCON-generated logs**.

> **Honest Scope & Non-Claims Notice:**
> - `ADMITTED_M0` means **founder-attested internal cleanroom readiness** (frozen verifier core `scripts/verify_pack.py` + two distinct non-maker AI judge families `Claude Fable 5.2` + `GPT-6.3 Astra` issuing `0H/0M/0L` against pinned closure hashes, sealed in Sillok).
> - `M0` and RISCON-run GitHub Actions (`E1`) are **NOT** unaffiliated external proof. Only an **unaffiliated third party** posting a public reproduction URL + matching `deterministic_result_sha256` advances `M1 (E3)`.
> - Refutations and failure reports are explicitly welcomed and recorded verbatim in the public ledger.
> - **Standalone CLI `--out` note:** If `--out` cannot be safely pinned (e.g., forbidden `..`, symlink parent, or unwritable path), the process exit code and stdout JSON error receipt remain authoritative.

---

## Frozen Verifier Core (`PARALLAX-M0-v8`)
- **Core Verifier (0 bytes modified since M0 freeze):** `scripts/verify_pack.py` — SHA-256 `5c772f8d4bcffe3f44cb3a930a5ea3fc54ab45e58aef4b894776fc5ce7c705d2`
- **Externalized Bindings:** `config/runner_bindings.json` — SHA-256 `9b3331b80e91bc22d5c3922c75dc1b67bef2488b5a12243385034f87f73c73f9`
- **Admissions Manifest (6 `ADMITTED_M0` kits):** `config/admissions.json` — SHA-256 `f53d8c2b4c73edede3724e8bbc4354094aff8a18c031fbc4d08f30821fc8912c`
- **Published Asset Registry Subset:** `registry/assets-rev160.jsonl` (sanitized to the 6 published `ADMITTED_M0` rows only) — SHA-256 `b9ac6b918ca5bc5072e8508b6040ffaffe57e1ebaba8ba9352c262f5ba567ae4`

---

## Kit 1 — `sillok` (`Pack-F`, `IRC-D5`, Oracle Tier `O1`)
- **What is independently verified:** Cryptographic recomputation of the canonical Sillok public commitment hash chain (`S-20261217-5458..5460`), canonical DER SHA-256 `TimeStampReq` imprint verification, CMS `SignerInfo.sid` certificate resolution, independent OpenSSL RFC 3161 dual-TSA verification against Mozilla/Apple Root Store pinned DigiCert & Certum root fingerprints, and 6 structural tamper-rejection negative controls.
- **Explicit Non-Claims:** Does not verify private text bodies (public hash-only commitment layer); does not verify Bitcoin OpenTimestamps finality offline; offline OpenSSL verification does not query live CRL/OCSP.
- **Pinned Release:** `sillok-d5-v4` (`release_manifest_sha256 = 1f38dfc43bc69b4f175f418836a4f1fdc0f88408ec51b400ba24e84e1b7e8624`, `runner_sha256 = 7acddeba11cd7dd268163f9f469fc1e418589ebed98e69a432c83ca099283cc2`, Sillok `S-20261217-5532` / `S-20261217-5533`).
- **One-Command Replay (< 1 second, Python 3.10+ & OpenSSL):**
  ```bash
  python3 -IB scripts/verify_pack.py --asset sillok --mode quick --out /tmp/sillok_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/sillok_replay.json --against-live
  ```

---

## Kit 2 — `compound-reinsurance` (`Pack-E`, `IRC-D5`, Oracle Tier `O3`)
- **What is independently verified:** Closed-world 22-file fixture/source manifest verification, independent re-scoring of all `4,056` CONUS compound disaster test cells (`4,014` defined cells, `1,340` events, `17,015` CONUS label rows) across View A & View B, **honest reproduction of the candidate model's FAILED out-of-sample prediction exam (`S-20261216-5304`: `+0.3246%` / `+0.5560%` Brier degradation vs anchor `T`, bias `-3.36` / `-5.45pp`)**, isolated `-IB` model unit tests, 5 portal-bridge tamper-rejection controls, and 3 end-to-end negative controls.
- **Explicit Non-Claims:** Reproduces the evaluation and **failure** of the candidate forecast honestly; does **NOT** claim forecast superiority over baseline `T`; does not regenerate raw NOAA/FEMA upstream inputs locally.
- **Pinned Release:** `compound-reinsurance-d5-v5` (`release_manifest_sha256 = e10c0fa5e1ce9e7b49c1647cf4d6d63cde44e01f5f906249f7febb1121915c49`, `runner_sha256 = 8e551d9a9941d65868abd7ea41cb39ea06564946aa42fa4a18b5a5a0645e08c0`, Sillok `S-20261217-5532` / `S-20261217-5533`).
- **One-Command Replay (~2 seconds, Python 3.10+ stdlib only):**
  ```bash
  python3 -IB scripts/verify_pack.py --asset compound-reinsurance --mode quick --out /tmp/cx2_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/cx2_replay.json --against-live
  ```

---

## Kit 3 — `pq-verify` (`Pack-A`, `IRC-D5`, Oracle Tier `O1`)
- **What is independently verified:** Fresh hermetic compilation of two independent implementations (ISO C11 + Go) from an immutable `git archive` snapshot of `RISCON-Labs/pq-verify@bacf2dcd1528b01454dc5e0f8c36c9d2bce38a7a`, differential conformance against official NIST ACVP vectors (`FIPS 203` ML-KEM + `FIPS 204` ML-DSA in `quick` mode: `980` vectors × 2 engines = `1,960` evaluations; exact cross-engine output stream SHA-256 `aabb8e3caef7a7017bdb7d8d9a26aeac41558c4d74440417aba81ee6675d81bc`), multi-position ML-DSA signature/message tamper rejection, and independent stdlib SHAKE256 verification of FIPS 203 implicit rejection.
- **Explicit Non-Claims:** `quick` mode covers FIPS 203 & FIPS 204 (`SLH-DSA / FIPS 205` requires `--mode full`, not yet M0-certified); conformance does not certify constant-time hardware side-channel resistance (see separate CBMC proofs in repo).
- **Pinned Release:** `pq-verify-d5-v9` (`release_manifest_sha256 = 08e0ed00dd6b64e1785ac0aa7bbdf3ffdb7a7b77890ba530f10107617dead773`, `runner_sha256 = 9594bac7d0b2a0f035c21526e4adbdd2bf3463739dcc6823226ad302baeb323a`, Sillok `S-20261217-5534` / `S-20261217-5535`).
- **One-Command Replay (~15 seconds, Python 3.10+, C11 compiler, Go, Git):**
  ```bash
  bash kits/pq-verify-d5/fetch_source.sh
  python3 -IB scripts/verify_pack.py --asset pq-verify --mode quick --out /tmp/pq_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/pq_replay.json --against-live
  ```

---

## Kit 4 — `pqc-inventory` (`Pack-A`, `IRC-SOTA`, Oracle Tier `O1`)
- **What is independently verified:** Closed-world 28-file kit manifest and all 25 upstream `SHA256SUMS.txt` entries (`RISCON-Labs/pqc-inventory@bc8fbdeed24155782faa9803c94d9a92f1d1e40d`); isolated `-IB` replay of 38 discovered unit tests (`37` passed, `1` explicitly permitted public-repo skip `test_r1_competitor_normalizer_fixes: scripts dir not present`); deterministic offline polyglot CycloneDX 1.6 CBOM generation pinning exact per-algorithm verdicts (`7` components across `app.py`, `lib.rs`, `srv.go`: `4` survives, `3` broken, `0` unknown); and 3 end-to-end negative controls (counterfactual `allowed_counterfactual/secret_vault.py` vs forbidden `private-keys/` secret-exclusion with fresh per-run sentinel zero-leak check, 1-byte `taxonomy.py` manifest tamper rejection, and live broken-primitive injection preserving clean primitives).
- **Explicit Non-Claims:** Does not re-benchmark external competitor scanners or private enterprise repositories; upstream git commit binding is anchored via pinned bundled file SHA-256 hashes only.
- **Pinned Release:** `pqc-inventory-sota-v5` (`release_manifest_sha256 = 31eedcf830c5023d5852f143507d4ed6afae55d1eba62861558a804cad42a9ea`, `runner_sha256 = 785878873e40f68c23140c30d67384314ecf1bfb18ab734cb6b799d02da1e3cb`, `runner_binding_sha256 = 6b02c252385dc6f6088ede4fdc2844c97855ee3a8c1d084aeb00cacb0217765b`, Sillok `S-20261217-5545` / `S-20261217-5546`).
- **One-Command Replay (~2 seconds, Python 3.10+ stdlib only):**
  ```bash
  python3 -IB scripts/verify_pack.py --asset pqc-inventory --mode quick --out /tmp/pqc_inventory_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/pqc_inventory_replay.json --against-live
  ```

---

## Kit 5 — `repo-cpp-kernels-core21-bitpack-rev3` (`Pack-B`, `IRC-SOTA`, Oracle Tier `O2`)
- **What is independently verified:** Closed-world 29-file kit manifest, all 26 upstream `SHA256SUMS.txt` entries, and both frozen Rev 3 C++20 headers (`RISCON-Labs/wstiger-cpp-kernels-public@ec8f79c2f2f9dad315fde716ce665315246e7224`); fresh host-toolchain C++20 (`-std=c++20 -O2`) compilation and lossless round-trip execution (`unpack_1024` `bw=0..32`, `unffor_1024` `bw=0..32`, `delta_prepare_u32_1024` + `delta_unpack_seq_1024` realizing exact `actual_bw == bw` across `bw=1..20`); isolated `-IB` unseen dataset plan replay (`seed = 2420368647`, 16 ClickBench partitions, 41 columns); independent pure-Python stdlib re-aggregation of 9 archived fresh-process runs across 3 architectures (`m2max_native`, `zen4_avx2`, `zen4_avx512`, 54/54 exact 6dp comparison match, all SOTA claim geometric means `> 1.0`); and 4 end-to-end negative controls (1-bit packed-buffer flip, perturbed seed `2420368648`, raw-run `+10%` perturbation, and 1-byte frozen header tamper).
- **Explicit Non-Claims:** Does not force non-default ISA flags (such as `-mavx512f`), does not live-benchmark competitor SIMD libraries on ClickBench/PublicBI parquet files, and does not replay NumPy PCG64 10,000-resample bootstrap CIs (`independent_bootstrap_ci_recomputed: false`).
- **v6 Release Note:** Strict `unseen_input_manifest.json` `columns` schema validation (`list` of 41 `dict`s with distinct non-empty `str` `col` values) runs immediately upon manifest load, prior to `run_unseen_plan` and `check_plan_against_manifest`.
- **Pinned Release:** `core21-bitpack-rev3-sota-v6` (`release_manifest_sha256 = d80bd9aebd669395c2ba242ad5323948004eabb1ec66ba49825782f1aad30382`, `runner_sha256 = c1f3fec2e646cc573f4e13ee7e4a44d2fde2a082a58b2c88e66997e1737952e0`, `runner_binding_sha256 = 2b983e3d3d2c0b1a269130bb354c55a8d5710fc27aefcf7fbac488a09cac0d3e`, Sillok `S-20261217-5547` / `S-20261217-5548`).
- **One-Command Replay (~15 seconds, Python 3.10+ & C++20 compiler):**
  ```bash
  python3 -IB scripts/verify_pack.py --asset repo-cpp-kernels-core21-bitpack-rev3 --mode quick --out /tmp/core21_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/core21_replay.json --against-live
  ```

---

## Kit 6 — `repo-cpp-kernels-core24-qp` (`Pack-B`, `IRC-SOTA`, Oracle Tier `O2`)
- **What is independently verified:** Closed-world 16-file kit manifest and full canonical parsing of `grade/EVIDENCE.sha256` (`21` total entries accounted for: `2` bundled lock metadata files verified on disk, `19` external unbundled raw trace entries) from `RISCON-Labs/wstiger-cpp-kernels-public@ec8f79c2f2f9dad315fde716ce665315246e7224`; fresh host-toolchain ISO C11 (`-std=c11 -O2 -Wall -Wextra -Werror -ffp-contract=off`) compilation and isolated child execution of an analytical KKT harness linked directly against `qp_kkt_verify.h` / `qp_kkt_verify.c` (2 analytical positive controls + all 5 C11 KKT rejection codes including an isolated complementary-slackness duality-gap violation `QP_VFY_GAP_VIOL == 9` on gap `0.75`); isolated `-IB` replay of `verify_dual_agreement.py --require-complete` plus strict native-type cross-check of `score_a_final.json`, `score_b_final.json`, and `SEED-v612.json` (`30/30` graded cells, `120/120` `fmt6` fields with `0` mismatches, `5,670` archived solves with `0` false-solved); and 7 total end-to-end negative controls.
- **Explicit Non-Claims:** Does not live-benchmark external QP solvers (`OSQP`/`Clarabel`/`DAQP`/`HiGHS`) or re-grade unbundled raw solver traces (`raw_solver_traces_regraded: false`, `evidence_entries_external_unbundled: 19`).
- **Pinned Release:** `core24-qp-v612-sota-v5` (`release_manifest_sha256 = b36cdc6986014839c8af0612cb8e3c82208a1a7ece284c0977e0075cf321de0e`, `runner_sha256 = e5e9034b826f94c86ff2fcfbf56eb4dc1d6c5f40766160aef32876f62b061bb2`, `runner_binding_sha256 = 110e1dd35dce38c4ecaf5db0eb1ac6981ac36c097df5bee8be235f263403d46e`, Sillok `S-20261217-5545` / `S-20261217-5546`).
- **One-Command Replay (~2 seconds, Python 3.10+ & C11 compiler):**
  ```bash
  python3 -IB scripts/verify_pack.py --asset repo-cpp-kernels-core24-qp --mode quick --out /tmp/core24_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/core24_replay.json --against-live
  ```

---

## How to Submit an Official `M1 (E3)` Independent Replay (or Refutation)
1. Run any kit above on your own machine or public CI runner (e.g., GitHub Actions on a fork).
2. Publish the emitted receipt JSON (`deterministic_result_sha256` + `verdict` + OS/toolchain versions) as a public GitHub Issue comment, public Gist, or CI run URL.
3. Unaffiliated third-party public reproductions with matching `deterministic_result_sha256` (or valid refutations) are recorded in `measurements/events.jsonl` as `VU_I` events with full public URL attribution.
