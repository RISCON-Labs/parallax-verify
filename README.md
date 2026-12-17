# RISCON Labs — `parallax-verify`

Independent cleanroom verification kits and frozen verifier core (`PARALLAX-M0-v8`) for **PROJECT PARALLAX**.

Any third-party reviewer can replay these standalone kits on a clean Linux or macOS machine using standard open-source toolchains (Python 3.10+, OpenSSL, C11/C++20 compiler, Go, Git) with zero proprietary credentials and zero RISCON cloud dependencies.

## Scope and Honest Non-Claims

- **`ADMITTED_M0`** denotes internal cleanroom readiness: a frozen shared verifier core (`scripts/verify_pack.py`) plus two distinct non-maker AI judge families (`Claude Fable 5.2` + `GPT-6.3 Astra`) issuing `0H/0M/0L` against pinned closure SHA-256 hashes, recorded in Sillok.
- **GitHub Actions CI (`E1`)** in this repository verifies cross-OS Linux cleanroom repeatability under RISCON Labs' own account. It does **not** count as unaffiliated external proof.
- **`M1 (E3)`** advances **only** when an unaffiliated third party reproduces a kit independently and posts a public replay URL with matching `deterministic_result_sha256` (or a valid refutation). Refutations and defect reports are recorded verbatim.

## Frozen Core Hashes

| File | SHA-256 |
| :--- | :--- |
| `scripts/verify_pack.py` | `5c772f8d4bcffe3f44cb3a930a5ea3fc54ab45e58aef4b894776fc5ce7c705d2` |
| `config/runner_bindings.json` | `1358f288db46ce88cb191ce2f45fee414835d95854ccfc889621a9ec911fca2a` |
| `config/admissions.json` | `7480ed4e423e22868e47b6278d6b9c0cf7d1453f5c09995050c904b66ba08598` |
| `registry/assets-rev160.jsonl` (public `ADMITTED_M0` subset) | `ef67400bf95498f39f43e6a87a38d1e2433d88d25e00a837d45d635b3844a3da` |

## Published `ADMITTED_M0` Kits (Wave 1 — Initial 3)

| Asset ID | Track | Pack | Oracle Tier | Release ID | Quick Replay |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sillok` | `IRC-D5` | `Pack-F` | `O1` | `sillok-d5-v4` | `python3 -IB scripts/verify_pack.py --asset sillok --mode quick --out /tmp/sillok.json` |
| `compound-reinsurance` | `IRC-D5` | `Pack-E` | `O3` | `compound-reinsurance-d5-v5` | `python3 -IB scripts/verify_pack.py --asset compound-reinsurance --mode quick --out /tmp/cx2.json` |
| `pq-verify` | `IRC-D5` | `Pack-A` | `O1` | `pq-verify-d5-v9` | `bash kits/pq-verify-d5/fetch_source.sh && python3 -IB scripts/verify_pack.py --asset pq-verify --mode quick --out /tmp/pq.json` |

Verify any generated receipt against the live workspace snapshot:

```bash
python3 -IB scripts/verify_pack.py --verify-receipt /tmp/sillok.json --against-live
```

Full replay instructions, exact pinned digests, and explicit per-kit non-claims are in [`EXTERNAL-REPLAY-GUIDE.md`](EXTERNAL-REPLAY-GUIDE.md).

## Submitting an Independent Replay or Refutation

Open an issue on this repository with:
1. Kit `asset_id` and `mode`
2. Your emitted receipt JSON (or `deterministic_result_sha256` and `verdict`)
3. OS, architecture, and compiler/runtime versions (or a link to your own public CI run / fork)

## License

Dual-licensed under Apache-2.0 and MIT (see `LICENSE`).
