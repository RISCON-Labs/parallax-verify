# PROJECT PARALLAX — External Independent Verification (`M1 / E3`) Policy

This document defines the exact, pre-committed rules governing what counts as an official **`M1 (E3)` Independent External Reproduction** versus internal cleanroom checks (`M0 / E1`). These definitions are published before soliciting external replays so scoring cannot be adjusted retroactively.

---

## 1. Evidence Tier Separation

| Tier | Who Executes | Counts Toward `M1 (E3)`? | What It Proves |
| :--- | :--- | :---: | :--- |
| **`M0`** | RISCON Labs internal cleanroom + 2 non-maker AI judge families (`0H/0M/0L`, Sillok-sealed) | **No** | Code/manifest hygiene and internal cleanroom readiness only. |
| **`E1`** | RISCON Labs GitHub Actions (`ubuntu-latest`) + local macOS (`arm64`) | **No** | Cross-OS repeatability under RISCON's own account only. |
| **`E3` (`M1`)** | **Unaffiliated third party** on independent hardware or their own public CI account | **Yes** | Independent third-party reproduction (or refutation) with public URL + hash. |

---

## 2. Definitions Locked Before First Outreach

### A. Unaffiliated Verifier
A verifier qualifies as **unaffiliated** if and only if:
1. They are **not** the founder, an employee, a family member, or a paid contractor of RISCON Labs, and do not run under an account controlled by RISCON Labs.
2. They are **not** paid contingent on reporting a `PASS` result. *(Any future symmetric refutation bounty — if ever introduced — must pay identically for valid `PASS`, `MISMATCH`, and `REFUTATION` reports and be explicitly disclosed in the receipt.)*
3. If an independent researcher runs a replay as part of a **reciprocal replay exchange** (we independently replay one of their public artifacts in return), the exchange MUST be explicitly flagged (`reciprocal: true`) in the receipt record.

### B. Distinct Organization (`org`)
Two external verifiers count as **distinct organizations** only if they belong to different employers, universities, research institutions, or clearly distinct independent public researcher identities with separate histories. Multiple runs from the same person or the same lab/team count as `1` organization.

### C. `IRC-W` (Whitebox) vs `IRC-B` (Blackbox / Partial) Qualification

| Published Kit (`ADMITTED_M0`) | Track | Replay Mode | Qualification Scope |
| :--- | :---: | :---: | :--- |
| `sillok` | `IRC-D5` | **`IRC-W`** | Full verifier source + public hash chain + independent OpenSSL RFC 3161 root verification. |
| `compound-reinsurance` | `IRC-D5` | **`IRC-W`** | Full verifier/model source + CONUS fixtures + honest reproduction of failed OOS exam. |
| `pq-verify` | `IRC-D5` | **`IRC-W`** | Full C11 + Go implementation sources compiled fresh from pinned git commit + NIST ACVP vectors. |
| `pqc-inventory` | `IRC-SOTA` | **`IRC-W`** | Full Python scanner/CBOM source + 37 passing unit tests + polyglot CycloneDX 1.6 replay. |
| `repo-cpp-kernels-core21-bitpack-rev3` | `IRC-SOTA` | **`IRC-W`** | Full frozen C++20 headers compiled fresh + lossless round-trip + stdlib re-aggregation of 9 archived runs. |
| `repo-cpp-kernels-core24-qp` | `IRC-SOTA` | **`IRC-B` (partial-W)** | Full C11 KKT verifier source compiled fresh + archived dual-agreement re-check (core QP solver source not bundled in this kit). |

- **5 of the 6 published kits qualify as `IRC-W`.**

---

## 3. Zero-Install 1-Minute Fork-CI Replay Path

You do **not** need to install compilers or Go locally:
1. Click **Fork** on `https://github.com/RISCON-Labs/parallax-verify` into your own GitHub account.
2. Open the **Actions** tab on your fork and enable workflows.
3. Select **Cleanroom Replay (E1 Cross-OS — 6 ADMITTED_M0 Kits)** and click **Run workflow** (`main`).
4. Wait ~40 seconds for the run to complete on GitHub's Ubuntu runner under **your** account.
5. Open a **[Replay Receipt Issue](https://github.com/RISCON-Labs/parallax-verify/issues/new?template=replay-receipt.yml)** on `RISCON-Labs/parallax-verify` pasting your fork's public Actions run URL and the `UBUNTU_M0_PASS` digest lines (or any mismatch/failure log).

Alternatively, run locally on Linux or macOS (`python3 -IB scripts/verify_pack.py --asset <asset_id> --mode quick --out /tmp/receipt.json`) and attach the receipt JSON or a public Gist URL.

---

## 4. Verbatim Handling of Failures, Mismatches, and Refutations

- Every external `PASS`, `MISMATCH`, `ERROR`, and `REFUTATION` submission is logged verbatim in the public ledger — **failed or refuting replays are never deleted or hidden**.
- Reviewing RISCON's own CI link without running independently on external infrastructure does **not** count as `E3`.
