#!/usr/bin/env python3
"""D5 Flagship IRC Kit: Sillok RFC 3161 & Canonical Hash-Chain Independent Verifier (v3).

Closes all Turn 12 findings (S12-H1, S12-M1..M3, S12-L1, S2-01..04):
- Canonical DER decoder enforcing minimal long-form lengths, minimal base-128 OID arcs,
  and strict TimeStampReq version == 1.
- Exact CMS SignerInfo.sid (issuerAndSerialNumber) certificate resolution directly from DER
  SignedData.certificates (asserts exactly 1 matching signer cert per TSA, pinned DER SHA-256,
  and distinct DigiCert vs Certum signer fingerprints).
- Mode validation BEFORE spawning OpenSSL; OSError/TimeoutExpired caught as structured ERROR.
- Machine-independent normalized reason codes in `negative_controls` (raw redacted OpenSSL
  stderr moved to volatile `diagnostics` so `deterministic_result_sha256` is cross-host identical).
- Signature-specific OpenSSL failure classification for neg3 (excludes generic "verification failure").
- 6 structural negative controls: DigiCert imprint flip, chain prev-hash 1-byte flip, DigiCert
  CMS SignerInfo.signature flip, intermediate content tamper, realistic re-hashed chain tamper
  (neg5), and Certum imprint flip (neg6).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone

KIT_DIR = pathlib.Path(__file__).resolve().parent
FIX_DIR = KIT_DIR / "fixtures"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_OID = "2.16.840.1.101.3.4.2.1"
RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1"
SIGNED_DATA_OID = "1.2.840.113549.1.7.2"
SUBPROC_TIMEOUT_S = 15


class VerificationError(Exception):
    def __init__(self, code: str, detail: str = "", exit_code: int = 1) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.exit_code = exit_code


def redact_err(msg: str) -> str:
    msg = re.sub(r"/(Users|Volumes|opt|private|var|tmp|etc|usr)/[^\n:'\"]+", "<REDACTED_PATH>", msg)
    return msg[:220]


# ---- Canonical pure-Python ASN.1 DER decoder ----
def der_read_tlv(data: bytes, offset: int = 0) -> tuple[int, int, int, int]:
    """Return (tag, value_start, value_end, next_offset) enforcing canonical DER length encoding."""
    if offset >= len(data):
        raise VerificationError("DER_TRUNCATED", f"offset={offset}")
    tag = data[offset]
    if (tag & 0x1F) == 0x1F:
        raise VerificationError("DER_HIGH_TAG_UNSUPPORTED", f"tag={tag:#x}")
    pos = offset + 1
    if pos >= len(data):
        raise VerificationError("DER_TRUNCATED_LENGTH")
    first_len = data[pos]
    pos += 1
    if first_len == 0x80:
        raise VerificationError("DER_INDEFINITE_LENGTH_FORBIDDEN")
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or pos + num_octets > len(data):
            raise VerificationError("DER_INVALID_LENGTH_OCTETS")
        if data[pos] == 0x00:
            raise VerificationError("DER_NONMINIMAL_LENGTH_LEADING_ZERO")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        if length < 0x80:
            raise VerificationError("DER_NONMINIMAL_LONG_FORM_LENGTH")
        pos += num_octets
    end = pos + length
    if end > len(data):
        raise VerificationError("DER_VALUE_OVERRUN", f"end={end} > len={len(data)}")
    return tag, pos, end, end


def der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """Return list of (tag, tlv_start, val_start, val_end)."""
    out: list[tuple[int, int, int, int]] = []
    pos = start
    while pos < end:
        tag, v_start, v_end, nxt = der_read_tlv(data, pos)
        out.append((tag, pos, v_start, v_end))
        pos = nxt
    if pos != end:
        raise VerificationError("DER_TRAILING_BYTES")
    return out


def der_decode_oid(raw: bytes) -> str:
    """Canonical DER OID decoder: decodes EVERY base-128 subidentifier (including multi-octet first subidentifier)
    with strict minimal-encoding rejection (leading 0x80 forbidden on every subidentifier)."""
    if not raw:
        raise VerificationError("DER_EMPTY_OID")
    subids: list[int] = []
    val = 0
    in_sub = False
    for b in raw:
        if not in_sub and b == 0x80:
            raise VerificationError("DER_NONMINIMAL_OID_SUBID")
        in_sub = True
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            subids.append(val)
            val = 0
            in_sub = False
    if in_sub or not subids:
        raise VerificationError("DER_TRUNCATED_OID")
    first = subids[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(subids[1:])
    return ".".join(str(a) for a in arcs)


def decode_timestamp_req(der: bytes) -> tuple[str, bytes, tuple[int, int]]:
    """Decode RFC 3161 TimeStampReq DER -> (hash_oid, hashed_message, (val_start, val_end))."""
    tag, s, e, nxt = der_read_tlv(der, 0)
    if tag != 0x30 or nxt != len(der):
        raise VerificationError("TSQ_NOT_STRICT_SEQUENCE")
    top = der_children(der, s, e)
    if len(top) < 2 or top[0][0] != 0x02 or top[1][0] != 0x30:
        raise VerificationError("TSQ_INVALID_STRUCTURE")
    ver_bytes = der[top[0][2] : top[0][3]]
    if ver_bytes != b"\x01":
        raise VerificationError("TSQ_UNEXPECTED_VERSION", ver_bytes.hex())
    mi_kids = der_children(der, top[1][2], top[1][3])
    if len(mi_kids) != 2 or mi_kids[0][0] != 0x30 or mi_kids[1][0] != 0x04:
        raise VerificationError("TSQ_INVALID_MESSAGE_IMPRINT")
    alg_kids = der_children(der, mi_kids[0][2], mi_kids[0][3])
    if len(alg_kids) not in (1, 2) or alg_kids[0][0] != 0x06:
        raise VerificationError("TSQ_INVALID_HASH_ALGORITHM_IDENTIFIER")
    if len(alg_kids) == 2 and (alg_kids[1][0] != 0x05 or alg_kids[1][2] != alg_kids[1][3]):
        raise VerificationError("TSQ_HASH_ALG_NON_NULL_PARAMS")
    oid = der_decode_oid(der[alg_kids[0][2] : alg_kids[0][3]])
    h_start, h_end = mi_kids[1][2], mi_kids[1][3]
    return oid, der[h_start:h_end], (h_start, h_end)


def parse_cms_signer_info_and_cert(der: bytes) -> dict:
    """Resolve SignerInfo.sid -> exact matching certificate in SignedData.certificates and SignerInfo.signature span."""
    tag, s, e, nxt = der_read_tlv(der, 0)
    if tag != 0x30 or nxt != len(der):
        raise VerificationError("TSR_NOT_STRICT_SEQUENCE")
    top = der_children(der, s, e)
    if len(top) < 2 or top[1][0] != 0x30:
        raise VerificationError("TSR_MISSING_TOKEN")
    ci_kids = der_children(der, top[1][2], top[1][3])
    if len(ci_kids) != 2 or ci_kids[0][0] != 0x06 or ci_kids[1][0] != 0xA0:
        raise VerificationError("TSR_INVALID_CONTENT_INFO")
    if der_decode_oid(der[ci_kids[0][2] : ci_kids[0][3]]) != SIGNED_DATA_OID:
        raise VerificationError("TSR_NOT_SIGNED_DATA")
    sd_tag, sd_s, sd_e, sd_nxt = der_read_tlv(der, ci_kids[1][2])
    if sd_tag != 0x30 or sd_nxt != ci_kids[1][3]:
        raise VerificationError("TSR_INVALID_SIGNED_DATA")
    sd_kids = der_children(der, sd_s, sd_e)
    certs_node = next((c for c in sd_kids if c[0] == 0xA0), None)
    if certs_node is None or not sd_kids or sd_kids[-1][0] != 0x31:
        raise VerificationError("TSR_MISSING_CERTS_OR_SIGNER_INFOS")
    sis = der_children(der, sd_kids[-1][2], sd_kids[-1][3])
    if len(sis) != 1 or sis[0][0] != 0x30:
        raise VerificationError("TSR_EXPECTED_EXACTLY_ONE_SIGNER_INFO")
    si_kids = der_children(der, sis[0][2], sis[0][3])
    if len(si_kids) < 5 or si_kids[0][0] != 0x02 or si_kids[1][0] != 0x30:
        raise VerificationError("TSR_UNSUPPORTED_SIGNER_IDENTIFIER")
    # SignerIdentifier ::= IssuerAndSerialNumber SEQUENCE { issuer Name, serialNumber INTEGER }
    ias = der_children(der, si_kids[1][2], si_kids[1][3])
    if len(ias) != 2 or ias[0][0] != 0x30 or ias[1][0] != 0x02:
        raise VerificationError("TSR_INVALID_ISSUER_AND_SERIAL")
    sid_issuer_raw = der[ias[0][1] : ias[0][3]]
    sid_serial_raw = der[ias[1][1] : ias[1][3]]

    # Match exactly ONE embedded X.509 certificate by (tbsCertificate.issuer, tbsCertificate.serialNumber)
    cert_nodes = der_children(der, certs_node[2], certs_node[3])
    matched_fps: list[str] = []
    for cn in cert_nodes:
        if cn[0] != 0x30:
            continue
        c_raw = der[cn[1] : cn[3]]
        c_kids = der_children(der, cn[2], cn[3])
        if not c_kids or c_kids[0][0] != 0x30:
            raise VerificationError("TSR_INVALID_EMBEDDED_CERT")
        tbs = der_children(der, c_kids[0][2], c_kids[0][3])
        idx = 1 if (tbs and tbs[0][0] == 0xA0) else 0
        if len(tbs) <= idx + 2:
            raise VerificationError("TSR_INVALID_TBS_CERT")
        c_serial_raw = der[tbs[idx][1] : tbs[idx][3]]
        c_issuer_raw = der[tbs[idx + 2][1] : tbs[idx + 2][3]]
        if c_serial_raw == sid_serial_raw and c_issuer_raw == sid_issuer_raw:
            matched_fps.append(hashlib.sha256(c_raw).hexdigest())

    if len(matched_fps) != 1:
        raise VerificationError("TSR_SIGNER_CERT_RESOLUTION_AMBIGUOUS", f"matches={len(matched_fps)}")

    # Locate signatureAlgorithm SEQUENCE followed by signature OCTET STRING (0x04)
    sig_oid = ""
    sig_span: tuple[int, int] | None = None
    for i in range(len(si_kids) - 1):
        if si_kids[i][0] == 0x30 and si_kids[i + 1][0] == 0x04:
            alg_kids = der_children(der, si_kids[i][2], si_kids[i][3])
            if alg_kids and alg_kids[0][0] == 0x06:
                sig_oid = der_decode_oid(der[alg_kids[0][2] : alg_kids[0][3]])
                sig_span = (si_kids[i + 1][2], si_kids[i + 1][3])
                break
    if sig_span is None:
        raise VerificationError("TSR_SIGNER_SIGNATURE_NOT_FOUND")

    return {
        "embedded_cert_count": len(cert_nodes),
        "signer_cert_der_sha256": matched_fps[0],
        "sig_oid": sig_oid,
        "sig_span": sig_span,
    }


def pem_cert_der_sha256(pem_path: pathlib.Path) -> str:
    txt = pem_path.read_text(encoding="ascii")
    m = re.search(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----", txt)
    if not m:
        raise VerificationError("INVALID_PEM_CERTIFICATE", pem_path.name)
    der = base64.b64decode("".join(m.group(1).split()), validate=True)
    return hashlib.sha256(der).hexdigest()


def run_openssl(args: list[str]) -> tuple[int, str, str]:
    try:
        res = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=SUBPROC_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        raise VerificationError("OPENSSL_TIMEOUT", str(exc), exit_code=2) from exc
    except OSError as exc:
        raise VerificationError("OPENSSL_UNAVAILABLE", str(exc), exit_code=2) from exc
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def extract_tsr_text_fields(tsr: pathlib.Path) -> dict:
    rc_t, out_t, err_t = run_openssl(["ts", "-reply", "-in", str(tsr), "-text"])
    if rc_t != 0:
        raise VerificationError("TSR_TEXT_PARSE_FAILED", err_t[:160])
    gen_time = ""
    policy_oid = ""
    for ln in out_t.splitlines():
        if ln.startswith("Time stamp:"):
            gen_time = ln.split(":", 1)[1].strip()
        elif ln.startswith("Policy OID:"):
            policy_oid = ln.split(":", 1)[1].strip()
    return {"gen_time": gen_time, "policy_oid": policy_oid}


def sillok_canonical_line_hash(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "lineSha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def verify_chain_strict(records: list[dict], expected: dict) -> tuple[bool, list[str]]:
    errs: list[str] = []
    exp_seqs = expected["expected_sequences"]
    exp_ids = expected["expected_record_ids"]
    if len(records) != len(exp_seqs):
        errs.append(f"RECORD_COUNT_MISMATCH:{len(records)}!={len(exp_seqs)}")
        return False, errs
    for i, rec in enumerate(records):
        seq = rec.get("seq")
        if type(seq) is not int or seq != exp_seqs[i]:
            errs.append(f"UNEXPECTED_SEQUENCE_AT_IDX_{i}:{seq}")
        if rec.get("id") != exp_ids[i]:
            errs.append(f"UNEXPECTED_RECORD_ID_AT_SEQ_{seq}:{rec.get('id')}")
        if rec.get("schema") != "riscon-seal-commitment/v0":
            errs.append(f"UNEXPECTED_SCHEMA_AT_SEQ_{seq}")
        for fld in ("lineSha256", "prevLineSha256", "commitSha256"):
            val = rec.get(fld)
            if not isinstance(val, str) or not HEX64_RE.fullmatch(val):
                errs.append(f"INVALID_HEX64_{fld}_AT_SEQ_{seq}")
        recomputed = sillok_canonical_line_hash(rec)
        if recomputed != rec.get("lineSha256"):
            errs.append(f"LINE_HASH_MISMATCH_AT_SEQ_{seq}")
        if i == 0:
            if rec.get("prevLineSha256") != expected["expected_initial_prev_line_sha256"]:
                errs.append(f"INITIAL_PREV_HASH_MISMATCH_AT_SEQ_{seq}")
        else:
            if rec.get("prevLineSha256") != records[i - 1].get("lineSha256"):
                errs.append(f"CHAIN_BREAK_AT_SEQ_{seq}")
    return len(errs) == 0, errs


def run_kit(mode: str) -> tuple[int, dict]:
    t0 = time.monotonic()
    expected = json.loads((KIT_DIR / "expected_metrics.json").read_text(encoding="utf-8"))

    # Mode check FIRST before spawning external tools
    if mode not in expected["supported_modes"]:
        return 2, {
            "schema_version": "riscon.parallax.irc-receipt.v2",
            "run_id": uuid.uuid4().hex,
            "release_id": "sillok-d5-v4",
            "verification_policy": "PARALLAX-M0-v4",
            "asset_id": "sillok",
            "irc_track": "IRC-D5",
            "oracle_tier": expected["oracle_tier"],
            "oracle_by_claim": expected["oracle_by_claim"],
            "mode": mode,
            "mode_effective": "UNSUPPORTED",
            "error_code": "MODE_NOT_IMPLEMENTED",
            "supported_modes": expected["supported_modes"],
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_s": round(time.monotonic() - t0, 3),
            "verdict": "ERROR",
        }

    openssl_rc, openssl_ver, _ = run_openssl(["version"])
    if openssl_rc != 0:
        raise VerificationError("OPENSSL_UNAVAILABLE", exit_code=2)

    # 1. Verify exact SHA-256 of ALL 7 shipped fixtures (pre-resolve symlink check + set equality)
    pinned_fix = expected["pinned_fixture_sha256"]
    actual_fix: dict[str, str] = {}
    dir_entries = [f for f in FIX_DIR.iterdir() if not f.name.startswith(".")]
    for f in dir_entries:
        if f.is_symlink() or not f.is_file():
            raise VerificationError("FIXTURE_INVALID_TYPE", f.name)
    dir_files = sorted(f.name for f in dir_entries)
    if set(dir_files) != set(pinned_fix.keys()):
        raise VerificationError("FIXTURE_SET_MISMATCH", f"got={dir_files}")
    for fname, exp_sha in sorted(pinned_fix.items()):
        fp = FIX_DIR / fname
        act = hashlib.sha256(fp.read_bytes()).hexdigest()
        actual_fix[fname] = act
        if act != exp_sha:
            raise VerificationError("FIXTURE_SHA256_MISMATCH", fname)

    # 2. Verify pinned Mozilla/Apple Root Store DER SHA-256 of both root CAs
    dc_ca = FIX_DIR / "digicert_trusted_root_g4.pem"
    ct_ca = FIX_DIR / "certum_trusted_network_ca.pem"
    dc_ca_der_sha = pem_cert_der_sha256(dc_ca)
    ct_ca_der_sha = pem_cert_der_sha256(ct_ca)
    pinned_roots = expected["pinned_root_ca_der_sha256"]
    roots_ok = (
        dc_ca_der_sha == pinned_roots["digicert_trusted_root_g4"]
        and ct_ca_der_sha == pinned_roots["certum_trusted_network_ca"]
        and dc_ca_der_sha != ct_ca_der_sha
    )
    if not roots_ok:
        raise VerificationError("ROOT_CA_FINGERPRINT_MISMATCH")

    # 3. Full cryptographic hash-chain authentication (Contract A)
    chain_path = FIX_DIR / "commitment_chain_5458_5460.jsonl"
    records = [json.loads(ln) for ln in chain_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    chain_ok, chain_errs = verify_chain_strict(records, expected)
    target = records[-1]
    target_hash = target["lineSha256"]
    hash_match = target_hash == expected["expected_target_line_sha256"]

    # 4. Canonical ASN.1 DER TimeStampReq decoding + CMS SignerInfo.sid exact certificate resolution
    dc_tsq = FIX_DIR / "005460-digicert.tsq"
    dc_tsr = FIX_DIR / "005460-digicert.tsr"
    ct_tsq = FIX_DIR / "005460-certum.tsq"
    ct_tsr = FIX_DIR / "005460-certum.tsr"

    dc_oid, dc_digest_bytes, dc_digest_span = decode_timestamp_req(dc_tsq.read_bytes())
    ct_oid, ct_digest_bytes, ct_digest_span = decode_timestamp_req(ct_tsq.read_bytes())
    tsq_oid_ok = (dc_oid == SHA256_OID) and (ct_oid == SHA256_OID)
    tsq_digest_ok = (dc_digest_bytes.hex() == target_hash) and (ct_digest_bytes.hex() == target_hash)

    dc_cms = parse_cms_signer_info_and_cert(dc_tsr.read_bytes())
    ct_cms = parse_cms_signer_info_and_cert(ct_tsr.read_bytes())
    pinned_signers = expected["pinned_signer_cert_der_sha256"]
    distinct_tsa_signers = (
        dc_cms["signer_cert_der_sha256"] == pinned_signers["digicert"]
        and ct_cms["signer_cert_der_sha256"] == pinned_signers["certum"]
        and dc_cms["signer_cert_der_sha256"] != ct_cms["signer_cert_der_sha256"]
    )

    # 5. OpenSSL RFC 3161 verification + metadata
    dc_rc, _, _ = run_openssl(["ts", "-verify", "-in", str(dc_tsr), "-queryfile", str(dc_tsq), "-CAfile", str(dc_ca)])
    ct_rc, _, _ = run_openssl(["ts", "-verify", "-in", str(ct_tsr), "-queryfile", str(ct_tsq), "-CAfile", str(ct_ca)])
    dc_txt = extract_tsr_text_fields(dc_tsr)
    ct_txt = extract_tsr_text_fields(ct_tsr)

    positives_pass = (
        roots_ok
        and chain_ok
        and hash_match
        and tsq_oid_ok
        and tsq_digest_ok
        and dc_rc == 0
        and ct_rc == 0
        and distinct_tsa_signers
    )
    if not positives_pass:
        raise VerificationError("POSITIVE_CONTROL_FAILED", f"chain={chain_ok} dc={dc_rc} ct={ct_rc} signers={distinct_tsa_signers}")

    # 6. 6 Structural Negative Controls (normalized machine-independent reason codes; raw excerpts in volatile diagnostics)
    diagnostics: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)

        # Neg 1: DigiCert DER MessageImprint.hashedMessage 1-byte flip
        raw_tsq = bytearray(dc_tsq.read_bytes())
        raw_tsq[dc_digest_span[1] - 1] ^= 0x01
        m_oid, m_dig, _ = decode_timestamp_req(bytes(raw_tsq))
        tampered_tsq = tdp / "tampered_dc.tsq"
        tampered_tsq.write_bytes(bytes(raw_tsq))
        neg1_rc, neg1_out, neg1_err = run_openssl(["ts", "-verify", "-in", str(dc_tsr), "-queryfile", str(tampered_tsq), "-CAfile", str(dc_ca)])
        neg1_msg = (neg1_out + " " + neg1_err).lower()
        neg1_ok = (m_oid == SHA256_OID) and (m_dig != dc_digest_bytes) and (neg1_rc == 1) and ("message imprint mismatch" in neg1_msg)
        diagnostics["neg1_openssl_stderr"] = redact_err(neg1_err or neg1_out)

        # Neg 2: Genuine 1-byte flip in prevLineSha256 of seq 5460
        bad_link_records = json.loads(json.dumps(records))
        prev_bytes = bytearray.fromhex(bad_link_records[-1]["prevLineSha256"])
        prev_bytes[0] ^= 0x01
        bad_link_records[-1]["prevLineSha256"] = prev_bytes.hex()
        neg2_chain_ok, neg2_errs = verify_chain_strict(bad_link_records, expected)
        neg2_ok = (not neg2_chain_ok) and ("CHAIN_BREAK_AT_SEQ_5460" in neg2_errs) and ("LINE_HASH_MISMATCH_AT_SEQ_5460" in neg2_errs)

        # Neg 3: Structural 1-byte flip strictly inside CMS SignerInfo.signature -> signature-specific rejection ONLY
        raw_tsr = bytearray(dc_tsr.read_bytes())
        sig_start, sig_end = dc_cms["sig_span"]
        sig_len = sig_end - sig_start
        raw_tsr[sig_start + (sig_len // 2)] ^= 0x01
        cms_after = parse_cms_signer_info_and_cert(bytes(raw_tsr))
        tampered_tsr = tdp / "tampered_dc.tsr"
        tampered_tsr.write_bytes(bytes(raw_tsr))
        parse_rc, _, _ = run_openssl(["ts", "-reply", "-in", str(tampered_tsr), "-text"])
        neg3_rc, neg3_out, neg3_err = run_openssl(["ts", "-verify", "-in", str(tampered_tsr), "-queryfile", str(dc_tsq), "-CAfile", str(dc_ca)])
        neg3_msg = (neg3_out + " " + neg3_err).lower()
        sig_specific_err = any(
            k in neg3_msg
            for k in ("rsa_padding_check", "invalid padding", "signature failure", "bad signature", "digest failure")
        )
        neg3_ok = (
            dc_cms["sig_oid"] == RSA_ENCRYPTION_OID
            and cms_after["sig_oid"] == dc_cms["sig_oid"]
            and cms_after["sig_span"] == (sig_start, sig_end)
            and parse_rc == 0
            and neg3_rc == 1
            and sig_specific_err
        )
        diagnostics["neg3_openssl_stderr"] = redact_err(neg3_err or neg3_out)

        # Neg 4: Un-rehashed content tamper on intermediate record 5459
        bad_content_records = json.loads(json.dumps(records))
        bad_content_records[1]["domain"] = "tampered-domain"
        neg4_chain_ok, neg4_errs = verify_chain_strict(bad_content_records, expected)
        neg4_ok = (not neg4_chain_ok) and ("LINE_HASH_MISMATCH_AT_SEQ_5459" in neg4_errs)

        # Neg 5: Realistic attacker mutates record 5459 AND validly re-hashes 5459..5460 -> stopped by pinned target & TSQ imprints
        rehashed = json.loads(json.dumps(records))
        rehashed[1]["domain"] = "tampered-domain"
        rehashed[1]["lineSha256"] = sillok_canonical_line_hash(rehashed[1])
        rehashed[2]["prevLineSha256"] = rehashed[1]["lineSha256"]
        rehashed[2]["lineSha256"] = sillok_canonical_line_hash(rehashed[2])
        n5_chain_ok, _ = verify_chain_strict(rehashed, expected)
        rehashed_head = rehashed[2]["lineSha256"]
        neg5_ok = (
            n5_chain_ok
            and rehashed_head != expected["expected_target_line_sha256"]
            and rehashed_head != dc_digest_bytes.hex()
            and rehashed_head != ct_digest_bytes.hex()
        )

        # Neg 6: Certum DER MessageImprint.hashedMessage 1-byte flip -> Certum TSA rejects with imprint mismatch
        raw_ct_tsq = bytearray(ct_tsq.read_bytes())
        raw_ct_tsq[ct_digest_span[1] - 1] ^= 0x01
        cm_oid, cm_dig, _ = decode_timestamp_req(bytes(raw_ct_tsq))
        tampered_ct_tsq = tdp / "tampered_ct.tsq"
        tampered_ct_tsq.write_bytes(bytes(raw_ct_tsq))
        neg6_rc, neg6_out, neg6_err = run_openssl(["ts", "-verify", "-in", str(ct_tsr), "-queryfile", str(tampered_ct_tsq), "-CAfile", str(ct_ca)])
        neg6_msg = (neg6_out + " " + neg6_err).lower()
        neg6_ok = (cm_oid == SHA256_OID) and (cm_dig != ct_digest_bytes) and (neg6_rc == 1) and ("message imprint mismatch" in neg6_msg)
        diagnostics["neg6_openssl_stderr"] = redact_err(neg6_err or neg6_out)

    # Human-readable OpenSSL display fields belong in volatile diagnostics (S13-L1)
    diagnostics["digicert_openssl_display"] = dc_txt
    diagnostics["certum_openssl_display"] = ct_txt

    overall_pass = positives_pass and neg1_ok and neg2_ok and neg3_ok and neg4_ok and neg5_ok and neg6_ok
    receipt = {
        "schema_version": "riscon.parallax.irc-receipt.v2",
        "run_id": uuid.uuid4().hex,
        "release_id": "sillok-d5-v4",
        "verification_policy": "PARALLAX-M0-v4",
        "asset_id": "sillok",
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
            "openssl": openssl_ver,
            "python": sys.version.split()[0],
            "verification_time_policy": "present_time_openssl_ts_verify_offline_no_crl_ocsp",
        },
        "diagnostics": diagnostics,
        "input_sha256": actual_fix,
        "positives": {
            "chain_records_verified": len(records),
            "chain_sequences_verified": [r["seq"] for r in records],
            "chain_ids_verified": [r["id"] for r in records],
            "line_hash_recomputed_ok": chain_ok,
            "chain_errors": chain_errs,
            "target_id": target["id"],
            "target_line_sha256_match": hash_match,
            "tsq_hash_algorithm_oid_sha256_ok": tsq_oid_ok,
            "tsq_digest_matches_commitment": tsq_digest_ok,
            "pinned_root_ca_ok": roots_ok,
            "root_ca_der_sha256": {"digicert": dc_ca_der_sha, "certum": ct_ca_der_sha},
            "digicert_openssl_verify_rc": dc_rc,
            "certum_openssl_verify_rc": ct_rc,
            "distinct_tsa_signers_ok": distinct_tsa_signers,
            "digicert_tsa_metadata": {
                "embedded_cert_count": dc_cms["embedded_cert_count"],
                "sid_matched_signer_cert_der_sha256": dc_cms["signer_cert_der_sha256"],
            },
            "certum_tsa_metadata": {
                "embedded_cert_count": ct_cms["embedded_cert_count"],
                "sid_matched_signer_cert_der_sha256": ct_cms["signer_cert_der_sha256"],
            },
        },
        "negative_controls": {
            "neg1_der_imprint_1byte_tamper_rejected": neg1_ok,
            "neg1_reason_code": "MESSAGE_IMPRINT_MISMATCH" if neg1_ok else "UNEXPECTED_FAILURE",
            "neg2_prev_hash_1byte_tamper_rejected": neg2_ok,
            "neg2_errors": neg2_errs,
            "neg3_cms_signer_sig_1byte_tamper_rejected": neg3_ok,
            "neg3_sig_oid": dc_cms["sig_oid"],
            "neg3_sig_len_bytes": sig_len,
            "neg3_mutated_der_valid": parse_rc == 0,
            "neg3_reason_code": "RSA_SIGNATURE_INVALID" if neg3_ok else "UNEXPECTED_FAILURE",
            "neg4_record_5459_content_tamper_rejected": neg4_ok,
            "neg4_errors": neg4_errs,
            "neg5_rehashed_chain_rejected_by_target_and_tsq": neg5_ok,
            "neg6_certum_der_imprint_1byte_tamper_rejected": neg6_ok,
            "neg6_reason_code": "MESSAGE_IMPRINT_MISMATCH" if neg6_ok else "UNEXPECTED_FAILURE",
        },
        "verdict": "PASS" if overall_pass else "FAIL",
    }
    return (0 if overall_pass else 1), receipt


def main() -> int:
    ap = argparse.ArgumentParser(description="Sillok D5 external reproduction verifier (v3)")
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
            "release_id": "sillok-d5-v4",
            "verification_policy": "PARALLAX-M0-v4",
            "asset_id": "sillok",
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
