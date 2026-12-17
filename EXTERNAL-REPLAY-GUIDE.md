# PROJECT PARALLAX — Independent External Cleanroom Replay Guide (`M1 / E3`)

**Purpose:** Enable any unaffiliated third-party reviewer, security researcher, or institutional auditor to independently reproduce, verify, and (if defective) refute RISCON Labs' first 3 `ADMITTED_M0` standalone verification kits on their own machine using standard open-source tools (Python 3.10+, OpenSSL, C11 compiler, Go toolchain) — with **zero proprietary credentials, zero RISCON cloud dependencies, and zero trust in RISCON-generated logs**.

> **Honest Scope & Non-Claims Notice:**
> - `ADMITTED_M0` means **founder-attested internal cleanroom readiness** (frozen verifier core `scripts/verify_pack.py` + two distinct non-maker AI judge families `Claude Fable 5.2` + `GPT-6.3 Astra` issuing `0H/0M/0L` against pinned closure hashes, sealed in Sillok).
> - `M0` is **NOT** unaffiliated external proof. Only an **unaffiliated third party** posting a public reproduction URL + matching deterministic receipt SHA-256 advances `M1 (E3)`.
> - Refutations and failure reports are explicitly welcomed and recorded verbatim in the public ledger.

---

## Frozen Verifier Core (`PARALLAX-M0-v8`)
- **Core Verifier:** `scripts/verify_pack.py` — SHA-256 `5c772f8d4bcffe3f44cb3a930a5ea3fc54ab45e58aef4b894776fc5ce7c705d2`
- **Externalized Bindings:** `config/runner_bindings.json` — SHA-256 `1358f288db46ce88cb191ce2f45fee414835d95854ccfc889621a9ec911fca2a`
- **Published Asset Registry Subset:** `registry/assets-rev160.jsonl` (sanitized to published `ADMITTED_M0` rows only) — SHA-256 `ef67400bf95498f39f43e6a87a38d1e2433d88d25e00a837d45d635b3844a3da`

---

## Kit 1 — `sillok` (`Pack-F`, `IRC-D5`, Oracle Tier `O1`)
- **What is independently verified:** Cryptographic recomputation of the canonical Sillok public commitment hash chain (`S-20261217-5458..5460`), canonical DER SHA-256 `TimeStampReq` imprint verification, CMS `SignerInfo.sid` certificate resolution, independent OpenSSL RFC 3161 dual-TSA verification against Mozilla/Apple Root Store pinned DigiCert & Certum root fingerprints, and 6 structural tamper-rejection negative controls.
- **Explicit Non-Claims:** Does not verify private text bodies (public hash-only commitment layer); does not verify Bitcoin OpenTimestamps finality offline; offline OpenSSL verification does not query live CRL/OCSP.
- **Pinned Release:** `sillok-d5-v4` (`release_manifest_sha256 = 1f38dfc43bc69b4f175f418836a4f1fdc0f88408ec51b400ba24e84e1b7e8624`, `runner_sha256 = 7acddeba11cd7dd268163f9f469fc1e418589ebed98e69a432c83ca099283cc2`).
- **One-Command Standalone Replay (< 1 second, Python 3.10+ & OpenSSL):**
  ```bash
  python3 -IB kits/sillok-d5/verify_sillok.py --mode quick
  # Or via unified frozen pack verifier:
  python3 -IB scripts/verify_pack.py --asset sillok --mode quick --out /tmp/sillok_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/sillok_replay.json --against-live
  ```

---

## Kit 2 — `compound-reinsurance` (`Pack-E`, `IRC-D5`, Oracle Tier `O3`)
- **What is independently verified:** Closed-world 22-file fixture/source manifest verification, independent re-scoring of all `4,056` CONUS compound disaster test cells (`4,014` defined cells, `1,340` events, `17,015` CONUS label rows) across View A & View B, **honest reproduction of the candidate model's FAILED out-of-sample prediction exam (`S-20261216-5304`: `+0.3246%` / `+0.5560%` Brier degradation vs anchor `T`, bias `-3.36` / `-5.45pp`)**, isolated `-IB` model unit tests, 5 portal-bridge tamper-rejection controls, and 3 end-to-end negative controls.
- **Explicit Non-Claims:** Reproduces the evaluation and **failure** of the candidate forecast honestly; does **NOT** claim forecast superiority over baseline `T`; does not regenerate raw NOAA/FEMA upstream inputs locally.
- **Pinned Release:** `compound-reinsurance-d5-v5` (`release_manifest_sha256 = e10c0fa5e1ce9e7b49c1647cf4d6d63cde44e01f5f906249f7febb1121915c49`, `runner_sha256 = 8e551d9a9941d65868abd7ea41cb39ea06564946aa42fa4a18b5a5a0645e08c0`).
- **One-Command Standalone Replay (~2 seconds, Python 3.10+ stdlib only):**
  ```bash
  python3 -IB kits/compound-reinsurance-d5/verify_cx2.py --mode quick
  # Or via unified frozen pack verifier:
  python3 -IB scripts/verify_pack.py --asset compound-reinsurance --mode quick --out /tmp/cx2_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/cx2_replay.json --against-live
  ```

---

## Kit 3 — `pq-verify` (`Pack-A`, `IRC-D5`, Oracle Tier `O1`)
- **What is independently verified:** Fresh hermetic compilation of two independent implementations (ISO C11 + Go) from an immutable `git archive` snapshot of `RISCON-Labs/pq-verify@bacf2dcd1528b01454dc5e0f8c36c9d2bce38a7a`, differential conformance against official NIST ACVP vectors (`FIPS 203` ML-KEM + `FIPS 204` ML-DSA in `quick` mode: `980` vectors × 2 engines = `1,960` evaluations; exact cross-engine output stream SHA-256 `aabb8e3caef7a7017bdb7d8d9a26aeac41558c4d74440417aba81ee6675d81bc`), multi-position ML-DSA signature/message tamper rejection, and independent stdlib SHAKE256 verification of FIPS 203 implicit rejection.
- **Explicit Non-Claims:** `quick` mode covers FIPS 203 & FIPS 204 (`SLH-DSA / FIPS 205` requires `--mode full`, not yet M0-certified); conformance does not certify constant-time hardware side-channel resistance (see separate CBMC proofs in repo).
- **One-Command Standalone Replay (~15 seconds, Python 3.10+, C11 compiler, Go, Git):**
  ```bash
  bash kits/pq-verify-d5/fetch_source.sh
  python3 -IB kits/pq-verify-d5/verify_pq.py --mode quick
  # Or via unified frozen pack verifier:
  python3 -IB scripts/verify_pack.py --asset pq-verify --mode quick --out /tmp/pq_replay.json
  python3 -IB scripts/verify_pack.py --verify-receipt /tmp/pq_replay.json --against-live
  ```

---

## How to Submit an Official `M1 (E3)` Independent Replay (or Refutation)
1. Run any kit above on your own machine or public CI runner (e.g., GitHub Actions on a fork).
2. Publish the emitted receipt JSON (`deterministic_result_sha256` + `verdict` + OS/toolchain versions) as a public GitHub Issue comment, public Gist, or CI run URL.
3. Unaffiliated third-party public reproductions with matching `deterministic_result_sha256` (or valid refutations) are recorded in `measurements/events.jsonl` as `VU_I` events with full public URL attribution.
