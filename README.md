# RISCON Labs — `parallax-verify`

Independent cleanroom verification kits and frozen verifier core (`PARALLAX-M0-v8`) for **PROJECT PARALLAX**.

Any third-party reviewer can replay these standalone kits on a clean Linux or macOS machine using standard open-source toolchains (Python 3.10+, OpenSSL, C11/C++20 compiler, Go, Git) with zero proprietary credentials and zero RISCON cloud dependencies.

## Scope and Honest Non-Claims

- **`ADMITTED_M0`** denotes internal cleanroom readiness: a frozen shared verifier core (`scripts/verify_pack.py`, 0 bytes modified since M0 freeze) plus two distinct non-maker AI judge families (`Claude Fable 5.2` + `GPT-6.3 Astra`) issuing `0H/0M/0L` against pinned closure SHA-256 hashes, recorded in Sillok.
- **GitHub Actions CI (`E1`)** in this repository verifies cross-OS Linux cleanroom repeatability under RISCON Labs' own account. It does **not** count as unaffiliated external proof.
- **`M1 (E3)`** advances **only** when an unaffiliated third party reproduces a kit independently and posts a public replay URL with matching `deterministic_result_sha256` (or a valid refutation). Refutations and defect reports are recorded verbatim.
- **Standalone `--out` error contract:** If a standalone kit's `--out` path cannot be safely pinned before verification starts (e.g., forbidden `..`, symlink parent, or unwritable parent directory), the process exit code and stdout JSON error receipt are authoritative.

## Frozen Core Hashes

| File | SHA-256 |
| :--- | :--- |
| `scripts/verify_pack.py` (frozen core, 0 bytes changed) | `5c772f8d4bcffe3f44cb3a930a5ea3fc54ab45e58aef4b894776fc5ce7c705d2` |
| `config/runner_bindings.json` | `9b3331b80e91bc22d5c3922c75dc1b67bef2488b5a12243385034f87f73c73f9` |
| `config/admissions.json` (6 `ADMITTED_M0` kits) | `f53d8c2b4c73edede3724e8bbc4354094aff8a18c031fbc4d08f30821fc8912c` |
| `registry/assets-rev160.jsonl` (public 6-row `ADMITTED_M0` subset) | `b9ac6b918ca5bc5072e8508b6040ffaffe57e1ebaba8ba9352c262f5ba567ae4` |

## Published `ADMITTED_M0` Kits (Wave 1 — 6 Kits: 3 `IRC-D5` + 3 `IRC-SOTA`)

| Asset ID | Track | Pack | Oracle Tier | Release ID | Quick Replay (`ADMITTED_M0_ONLY`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sillok` | `IRC-D5` | `Pack-F` | `O1` | `sillok-d5-v4` | `python3 -IB scripts/verify_pack.py --asset sillok --mode quick --out /tmp/sillok.json` |
| `compound-reinsurance` | `IRC-D5` | `Pack-E` | `O3` | `compound-reinsurance-d5-v5` | `python3 -IB scripts/verify_pack.py --asset compound-reinsurance --mode quick --out /tmp/cx2.json` |
| `pq-verify` | `IRC-D5` | `Pack-A` | `O1` | `pq-verify-d5-v9` | `bash kits/pq-verify-d5/fetch_source.sh && python3 -IB scripts/verify_pack.py --asset pq-verify --mode quick --out /tmp/pq.json` |
| `pqc-inventory` | `IRC-SOTA` | `Pack-A` | `O1` | `pqc-inventory-sota-v5` | `python3 -IB scripts/verify_pack.py --asset pqc-inventory --mode quick --out /tmp/pqc_inventory.json` |
| `repo-cpp-kernels-core21-bitpack-rev3` | `IRC-SOTA` | `Pack-B` | `O2` | `core21-bitpack-rev3-sota-v6` | `python3 -IB scripts/verify_pack.py --asset repo-cpp-kernels-core21-bitpack-rev3 --mode quick --out /tmp/core21.json` |
| `repo-cpp-kernels-core24-qp` | `IRC-SOTA` | `Pack-B` | `O2` | `core24-qp-v612-sota-v5` | `python3 -IB scripts/verify_pack.py --asset repo-cpp-kernels-core24-qp --mode quick --out /tmp/core24.json` |

Verify any generated receipt against the live workspace snapshot:

```bash
python3 -IB scripts/verify_pack.py --verify-receipt /tmp/pqc_inventory.json --against-live
```

Full replay instructions, exact pinned digests, release notes, and explicit per-kit non-claims are in [`EXTERNAL-REPLAY-GUIDE.md`](EXTERNAL-REPLAY-GUIDE.md).

## Submitting an Independent Replay or Refutation

Open an issue on this repository with:
1. Kit `asset_id` and `mode`
2. Your emitted receipt JSON (or `deterministic_result_sha256` and `verdict`)
3. OS, architecture, and compiler/runtime versions (or a link to your own public CI run / fork)

## License

Dual-licensed under Apache-2.0 and MIT (see `LICENSE`).
