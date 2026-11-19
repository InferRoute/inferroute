#!/usr/bin/env python3
"""Independent verifier for an attested prior-art record — ONE file, no InferRoute code.

Ships inside every export bundle so that anyone holding the record can re-derive its claims WITHOUT
trusting the tool that produced it. It needs Python 3.9+ and the `cryptography` package; nothing else.
Read it end to end (it is short on purpose): every check below states what it recomputes and from what.

    python3 verify_record.py <export-directory>

What it re-derives, per sealed search, from the bundle alone:

  bundle    every file's SHA-256 matches MANIFEST.json (tamper evidence)
  statement the enclave's Ed25519 signature over the canonical statement verifies under the signer key
  binding   that signer key is the one committed inside the hardware-bound runtime data; the statement's
            runtime_data_sha256 / lifetime / index / model commitments equal the runtime data's
  hardware  REPORT_DATA in the SEV-SNP attestation report == SHA-256(runtime data) ‖ 32 zero bytes,
            so the AMD chip signed a report over exactly that runtime data (hence over that signer key)
  amd       the report's ECDSA P-384 signature verifies under the VCEK; VCEK ← ASK ← ARK (self-signed);
            ARK's public key hashes to AMD's published root for the product line (pin printed for you to
            compare at https://kdsintf.amd.com/vcek/v1/<Product>/cert_chain); VCEK is for this chip and
            this firmware TCB; guest policy forbids debugging
  uvm       Microsoft's COSE_Sign1 (PS384) endorsement of the utility VM verifies under its x5chain, the
            chain roots at Microsoft's Supply Chain RSA Root CA 2022 (pin printed), and the endorsed launch
            measurement equals the report's MEASUREMENT
  policy    HOST_DATA in the report == SHA-256(the container policy), when the policy is in the bundle
  content   query_sha256 == SHA-256(request_id ‖ canonical(query text)); result_sha256 == SHA-256(request_id
            ‖ canonical(result)); hits_n == len(hits); cutoff_date == the matter's date bound
  recipient the enclave's signed reply_to_sha256 == SHA-256(the public key recorded in this search row).
            This binds the signed destination to the row; it does NOT establish that no other copy or
            disclosure channel existed, or independently prove how the recorded key was created or used.

  identity  ONLY WITH --reference: HOST_DATA (the container policy hash) and the index / encoder manifest
            hashes equal values obtained from InferRoute OUT OF BAND. Without this the bundle proves a genuine
            Azure confidential container — NOT that it was InferRoute's code or index — and this check FAILS.

READ THIS: a SEV-SNP report plus Microsoft's endorsement prove that SOME confidential container ran on a
genuine AMD chip inside Microsoft's utility VM. Anyone with an Azure account can produce such a bundle with
their own signer key, their own statement over any query and result, and their own policy. The MEASUREMENT
endorses Microsoft's utility VM, not our container. What identifies InferRoute's enclave is the policy hash
(HOST_DATA) and the manifest hashes — and those mean nothing unless you compare them against values you got
from InferRoute independently of this bundle. Pass that file with --reference; until then, treat the record
as "a genuine confidential container searched this text", no more.

What it does NOT do:
  * It does not fetch anything. AMD certificate validity dates ARE enforced (as in the live verifier); the
    Microsoft COSE chain's are not (endorsements outlive their signing certificates; Microsoft's own
    reference verifier behaves the same). No revocation checking; no basicConstraints / keyUsage / path
    length validation — trust is two root pins plus signature links, nothing more.
  * It cannot verify that the machine which made this record was confined — that is the device's self-report.
  * Completeness: each statement carries a per-enclave sequence number; the record is checked for gaps and
    duplicates per enclave lifetime, so a dropped search is visible — except one dropped from the very END
    of a lifetime, and except an ENTIRE lifetime dropped from the record (the check is per enclave shown;
    nothing says how many enclaves a matter used). Statements without sequence numbers or without a
    lifetime_id get a SKIP that says so.
  * The reference may be SIGNED by InferRoute's long-lived publication key: record that key once at first
    use and pass --reference-key; each reference entry may carry a validity window or a retired flag, and a
    match that was not current at the search's time FAILS and says which entry matched.
  * MANIFEST.json is an index, not a seal: it is unsigned. The enclave-signed statements are the seal.
  * `--extract DIR` writes each search's raw evidence (report.bin, vcek.pem, ask_ark.pem,
    uvm_endorsement.cose, runtime_data.json, policy.rego) for independent tools; VERIFY.md names them
    honestly as tools that consume these bytes, without claiming invocations we have run here.

Exit status 0 iff every check passes (a bundle with no sealed searches, or without --reference, does not).
Output is plain text: one line per check.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import sys
from typing import Any, Dict, List, Optional, Tuple

# ───────────────────────────── published roots (pins) ─────────────────────────────
# AMD: SHA-256 over the SubjectPublicKeyInfo of the ARK per product line, as served by AMD's KDS
# (kdsintf.amd.com/vcek/v1/<Product>/cert_chain). Compare these yourself; do not take this file's word.
AMD_ARK_SPKI_SHA256 = {
    "Milan": "9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9",
    "Genoa": "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831",
    "Turin": "4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08",
}
ZEN5 = {"Turin"}
# Microsoft: base64url(SHA-256(DER)) of "Microsoft Supply Chain RSA Root CA 2022", the root named by the
# did:x509 issuer of every utility-VM endorsement.
MS_UVM_ROOT_SHA256_B64URL = "I__iuL25oXEVFdTP_aBLx_eT1RPHbCQ_ECBQfYZpt9s"
UVM_EKU = "1.3.6.1.4.1.311.76.59.1.2"
UVM_FEED = "ContainerPlat-AMD-UVM"
UVM_MIN_SVN = 100

MIN_CRYPTOGRAPHY = 42            # not_valid_before_utc needs 42+; signature_algorithm_parameters 41+
REQUIRED_FILES = ("record.html", "searches.json", "verify_record.py", "VERIFY.md")
# Present in the folder and deliberately NOT in the manifest's file list. REPORT-TEMPLATE.md is stationery
# — an audit pack invites the auditor to fill it in, so pinning it would fail the integrity check the
# moment they did what they were asked. On 2026-09-25 exactly that happened: one auditor filled it in where
# it lay, and a second auditor running in the same folder found the pack broken and was one step from
# filing evidence tampering that was really a colleague's scratch edit.
UNLISTED_OK = {"MANIFEST.json", "MANIFEST.json.ots", "SHA256SUMS", "REPORT-TEMPLATE.md"}
OPTIONAL_FILES = ("unanswered.json",)            # present only when a sealed search went unanswered

_AMD = "1.3.6.1.4.1.3704.1."
OID_PRODUCT, OID_HWID = _AMD + "2", _AMD + "4"
OID_TCB = {"blSPL": _AMD + "3.1", "teeSPL": _AMD + "3.2", "snpSPL": _AMD + "3.3", "ucodeSPL": _AMD + "3.8", "fmcSPL": _AMD + "3.9"}

# ───────────────────────────── report of checks ─────────────────────────────


class Checks:
    def __init__(self) -> None:
        self.rows: List[Tuple[str, str, str]] = []      # (status, name, detail)  status ∈ PASS FAIL SKIP
        # Set only by check_tdx_image (--tdx-image): True iff every required image row passed. None = not assessed.
        self.tdx_posture_verified: Optional[bool] = None
        self.tdx_posture_state: Optional[str] = None

    def add(self, ok: Optional[bool], name: str, detail: str) -> bool:
        self.rows.append(("SKIP" if ok is None else "PASS" if ok else "FAIL", name, detail))
        return bool(ok)

    @property
    def failed(self) -> List[str]:
        return [n for s, n, _ in self.rows if s == "FAIL"]

    def dump(self, indent: str = "  ") -> None:
        for s, n, d in self.rows:
            print(f"{indent}{s:4} {n}: {d}")


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def salted(request_id: str, obj: Any) -> str:
    """Exactly how the enclave commits to a query or a result: SHA-256(request_id ‖ canonical JSON)."""
    return sha256_hex(request_id.encode() + canonical(obj))


# ───────────────────────────── minimal CBOR (definite lengths only) ─────────────────────────────


class CBORError(ValueError):
    pass


class Tag:
    def __init__(self, tag: int, value: Any) -> None:
        self.tag, self.value = tag, value


def _cbor_head(data: bytes, i: int) -> Tuple[int, int, int]:
    if i >= len(data):
        raise CBORError("truncated")
    b = data[i]
    major, info = b >> 5, b & 0x1F
    i += 1
    if info < 24:
        return major, info, i
    n = {24: 1, 25: 2, 26: 4, 27: 8}.get(info)
    if n is None:
        raise CBORError("indefinite or reserved length")
    if i + n > len(data):
        raise CBORError("truncated")
    return major, int.from_bytes(data[i:i + n], "big"), i + n


def _cbor_item(data: bytes, i: int, depth: int = 0) -> Tuple[Any, int]:
    if depth > 32:
        raise CBORError("nesting too deep")
    start = i
    major, arg, i = _cbor_head(data, i)
    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major in (2, 3):
        if i + arg > len(data):
            raise CBORError("truncated")
        raw = data[i:i + arg]
        return (raw if major == 2 else raw.decode("utf-8")), i + arg
    if major == 4:
        out = []
        for _ in range(arg):
            v, i = _cbor_item(data, i, depth + 1)
            out.append(v)
        return out, i
    if major == 5:
        m: Dict[Any, Any] = {}
        for _ in range(arg):
            k, i = _cbor_item(data, i, depth + 1)
            v, i = _cbor_item(data, i, depth + 1)
            if isinstance(k, (list, dict)):
                raise CBORError("unhashable map key")
            m[k] = v
        return m, i
    if major == 6:
        v, i = _cbor_item(data, i, depth + 1)
        return Tag(arg, v), i
    info = data[start] & 0x1F
    if info == 20:
        return False, i
    if info == 21:
        return True, i
    if info in (22, 23):
        return None, i
    if info == 25:
        return struct.unpack(">e", data[i - 2:i])[0], i
    if info == 26:
        return struct.unpack(">f", data[i - 4:i])[0], i
    if info == 27:
        return struct.unpack(">d", data[i - 8:i])[0], i
    raise CBORError("unsupported simple value")


def cbor_loads(data: bytes) -> Any:
    v, end = _cbor_item(data, 0)
    if end != len(data):
        raise CBORError("trailing bytes")
    return v


def _cbor_enc_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < (1 << (8 * size)):
            return bytes([(major << 5) | info]) + n.to_bytes(size, "big")
    raise CBORError("integer too large")


def cbor_dumps(v: Any) -> bytes:
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _cbor_enc_head(0, v) if v >= 0 else _cbor_enc_head(1, -1 - v)
    if isinstance(v, bytes):
        return _cbor_enc_head(2, len(v)) + v
    if isinstance(v, str):
        raw = v.encode()
        return _cbor_enc_head(3, len(raw)) + raw
    if isinstance(v, (list, tuple)):
        return _cbor_enc_head(4, len(v)) + b"".join(cbor_dumps(x) for x in v)
    if isinstance(v, dict):
        return _cbor_enc_head(5, len(v)) + b"".join(cbor_dumps(k) + cbor_dumps(x) for k, x in v.items())
    if isinstance(v, Tag):
        return _cbor_enc_head(6, v.tag) + cbor_dumps(v.value)
    raise CBORError(f"cannot encode {type(v).__name__}")


# ───────────────────────────── SEV-SNP attestation report ─────────────────────────────

REPORT_LEN = 1184
_OFF = {"version": 0x000, "policy": 0x008, "vmpl": 0x030, "flags": 0x048, "report_data": 0x050,
        "measurement": 0x090, "host_data": 0x0C0, "reported_tcb": 0x180, "chip_id": 0x1A0, "signature": 0x2A0}
SIGNING_KEY = {0: "VCEK", 1: "VLEK", 7: "NONE"}


def parse_report(report: bytes) -> Dict[str, Any]:
    if len(report) != REPORT_LEN:
        raise ValueError(f"report must be {REPORT_LEN} bytes, got {len(report)}")
    g = lambda k, n: report[_OFF[k]:_OFF[k] + n]                           # noqa: E731
    flags, = struct.unpack("<I", g("flags", 4))
    policy, = struct.unpack("<Q", g("policy", 8))
    return {"version": struct.unpack("<I", g("version", 4))[0], "policy": policy,
            "vmpl": struct.unpack("<I", g("vmpl", 4))[0],
            "debug_allowed": bool((policy >> 19) & 1), "mask_chip_id": bool((flags >> 1) & 1),
            "signing_key": SIGNING_KEY.get((flags >> 2) & 0x7, "reserved"),
            "report_data": g("report_data", 64), "measurement": g("measurement", 48), "host_data": g("host_data", 32),
            "chip_id": g("chip_id", 64), "reported_tcb": g("reported_tcb", 8), "signature": g("signature", 512),
            "signed_bytes": report[:_OFF["signature"]]}


def tcb_params(reported_tcb: bytes, *, zen5: bool) -> Dict[str, int]:
    b = list(reported_tcb)
    if zen5:                                                # Turin reordered TCB_VERSION
        return {"fmcSPL": b[0], "blSPL": b[1], "teeSPL": b[2], "snpSPL": b[3], "ucodeSPL": b[7]}
    return {"blSPL": b[0], "teeSPL": b[1], "snpSPL": b[6], "ucodeSPL": b[7]}


# ───────────────────────────── X.509 helpers (cryptography) ─────────────────────────────


def _x509():
    from cryptography import x509
    return x509


def load_certs(data: bytes) -> list:
    import warnings
    x509 = _x509()
    with warnings.catch_warnings():
        # Some published AMD/Microsoft certificates carry a non-positive serial; the library warns but parses.
        warnings.simplefilter("ignore")
        if b"-----BEGIN CERTIFICATE-----" in data:
            return x509.load_pem_x509_certificates(data)
        return [x509.load_der_x509_certificate(data)]


def _ext(cert, oid: str) -> Optional[bytes]:
    for e in cert.extensions:
        if e.oid.dotted_string == oid:
            return getattr(e.value, "value", None)
    return None


def _der_int(b: Optional[bytes]) -> Optional[int]:
    if not b or len(b) < 3 or b[0] != 0x02 or b[1] != len(b) - 2:
        return None
    return int.from_bytes(b[2:], "big")


def _der_ia5(b: Optional[bytes]) -> Optional[str]:
    if not b or len(b) < 2 or b[0] != 0x16 or b[1] != len(b) - 2:
        return None
    return b[2:].decode("ascii", "replace")


def _cn(cert) -> str:
    from cryptography.x509.oid import NameOID
    got = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(got[0].value) if got else ""


def spki_sha256(cert) -> str:
    from cryptography.hazmat.primitives import serialization
    return sha256_hex(cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def signed_by(child, parent) -> bool:
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    pub = parent.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            params = child.signature_algorithm_parameters
            pad = params if isinstance(params, padding.PSS) else padding.PKCS1v15()
            pub.verify(child.signature, child.tbs_certificate_bytes, pad, child.signature_hash_algorithm)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        else:
            return False
        return True
    except Exception:                                       # noqa: BLE001 — any failure is a refusal
        return False


def report_signature_ok(p: Dict[str, Any], cert) -> bool:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    sig = p["signature"]
    r = int.from_bytes(sig[0:48][::-1], "big")              # R and S: little-endian 72-byte fields, P-384 uses 48
    s = int.from_bytes(sig[72:72 + 48][::-1], "big")
    try:
        pub = cert.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            return False
        pub.verify(encode_dss_signature(r, s), p["signed_bytes"], ec.ECDSA(hashes.SHA384()))
        return True
    except Exception:                                       # noqa: BLE001
        return False


# ───────────────────────────── the checks ─────────────────────────────


def check_amd(c: Checks, p: Dict[str, Any], vcek_pem: bytes, chain_pem: bytes, pins: Dict[str, str],
              min_tcb: Optional[Dict[str, Dict[str, int]]] = None, *,
              floor_source: str = "configured", floor_skip: Optional[str] = None) -> None:
    import datetime as dt
    # The comparison is done before the f-string, not inside it: a backslash in an f-string expression is
    # a syntax error before Python 3.12, and this file has to run wherever the auditor's firm is.
    signed = p["signature"] != b"\x00" * 512
    c.add(p["version"] >= 2 and signed, "hardware report",
          f"SNP report version {p['version']}, {'signed' if signed else 'UNSIGNED'}")
    c.add(not p["debug_allowed"], "debug disabled", "guest policy forbids debugging" if not p["debug_allowed"]
          else "guest policy ALLOWS debugging — the host could inspect this VM")
    if not c.add(p["signing_key"] == "VCEK", "signed by a chip key", f"signing key is {p['signing_key']} (only VCEK accepted)"):
        return
    c.add(p["vmpl"] == 0, "report from VMPL 0", f"VMPL {p['vmpl']}" + ("" if p["vmpl"] == 0 else " — ACI runs the guest at VMPL 0; a higher VMPL is not the container's own report"))
    try:
        vcek = load_certs(vcek_pem)[0]
        chain = load_certs(chain_pem)
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "certificates parse", type(exc).__name__)
        return
    product = (_der_ia5(_ext(vcek, OID_PRODUCT)) or "").split("-", 1)[0]
    if not c.add(product in pins, "product line", f"VCEK is for {product or 'an unnamed product'}; pinned roots: {', '.join(sorted(pins))}"):
        return
    ask = next((x for x in chain if _cn(x) == f"SEV-{product}"), None)
    ark = next((x for x in chain if _cn(x) == f"ARK-{product}"), None)
    if not c.add(ask is not None and ark is not None, "chain present", f"ASK and ARK for {product}"):
        return
    got = spki_sha256(ark)
    c.add(got == pins[product], "AMD root pinned",
          f"ARK-{product} SPKI sha256 {got} — compare with https://kdsintf.amd.com/vcek/v1/{product}/cert_chain")
    c.add(signed_by(ark, ark), "ARK self-signed", f"ARK-{product}")
    c.add(signed_by(ask, ark), "ASK signed by ARK", f"SEV-{product}")
    c.add(signed_by(vcek, ask), "VCEK signed by ASK", "chip endorsement key under the product signing key")
    now = dt.datetime.now(dt.timezone.utc)
    outside = [_cn(x) or "VCEK" for x in (vcek, ask, ark) if not (x.not_valid_before_utc <= now <= x.not_valid_after_utc)]
    c.add(not outside, "AMD certificates in date", "VCEK, ASK and ARK all valid now" if not outside
          else f"outside validity now: {outside} (enforced for the AMD chain, as in the live verifier; the Microsoft COSE chain is date-exempt by design)")
    hwid = _ext(vcek, OID_HWID) or b""
    chip = p["chip_id"]
    same = bool(hwid) and not p["mask_chip_id"] and chip[:len(hwid)] == hwid and not any(chip[len(hwid):])
    c.add(same, "VCEK is for this chip", f"hwid {hwid.hex()[:16]}… {'matches' if same else 'does NOT match'} the report's chip id")
    want = tcb_params(p["reported_tcb"], zen5=product in ZEN5)
    mismatch = [k for k, v in want.items() if _der_int(_ext(vcek, OID_TCB[k])) != v]
    c.add(not mismatch, "VCEK is for this firmware", f"reported TCB {want}" + ("" if not mismatch else f"; certificate differs on {mismatch}"))
    # A minimum firmware TCB, same shape as the UVM SVN floor: a VCEK that agrees with the report still
    # passes on known-vulnerable firmware unless a floor is pinned.
    floor = (min_tcb or {}).get(product)
    if floor_skip:
        c.add(None, "configured firmware TCB floor", floor_skip + f"; reported {want}")
    elif floor:
        low = {k: (want.get(k), v) for k, v in floor.items() if want.get(k) is None or want[k] < v}
        # A PASS establishes only that the observed TCB is not below the signed reference's declared
        # threshold, not that the threshold is AMD's recommended minimum or an independent baseline.
        c.add(not low, "configured firmware TCB floor",
              f"{floor_source} threshold {floor}; this comparison does not verify the threshold's source or vendor guidance"
              + ("" if not low else f"; BELOW on {low}"))
    else:
        c.add(None, "configured firmware TCB floor",
              f"no minimum pinned for {product} (pass --min-tcb {product}=snpSPL:N,ucodeSPL:N); reported {want}")
    ok = report_signature_ok(p, vcek)
    c.add(ok, "report signature", "ECDSA P-384 over the report verifies under the VCEK" if ok else "does NOT verify under the VCEK")


def check_uvm(c: Checks, blob: bytes, root_b64url: str, min_svn: int) -> Optional[bytes]:
    """Returns the endorsed launch measurement (48 bytes) when the endorsement verifies."""
    x509 = _x509()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    try:
        obj = cbor_loads(blob)
        if isinstance(obj, Tag):
            if obj.tag != 18:
                raise CBORError(f"tag {obj.tag} is not COSE_Sign1")
            obj = obj.value
        if not (isinstance(obj, list) and len(obj) == 4 and isinstance(obj[0], bytes) and isinstance(obj[2], bytes) and isinstance(obj[3], bytes)):
            raise CBORError("not a COSE_Sign1 structure")
        protected_raw, unprotected, payload, signature = obj
        ph = cbor_loads(protected_raw) if protected_raw else {}
        if not isinstance(ph, dict):
            raise CBORError("protected header is not a map")
    except (CBORError, UnicodeDecodeError) as exc:
        c.add(False, "UVM endorsement structure", str(exc))
        return None
    if not c.add(ph.get(1) == -38, "UVM endorsement structure", "COSE_Sign1, PS384" if ph.get(1) == -38 else f"alg {ph.get(1)!r} is not PS384"):
        return None
    chain_der = ph.get(33)
    chain_der = [chain_der] if isinstance(chain_der, bytes) else (chain_der or [])
    try:
        certs = [x509.load_der_x509_certificate(d) for d in chain_der]
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "UVM certificate chain", f"does not parse ({type(exc).__name__})")
        return None
    if not c.add(len(certs) >= 2, "UVM certificate chain", f"{len(certs)} certificate(s) carried"):
        return None
    cwt = ph.get(15) if isinstance(ph.get(15), dict) else {}
    issuer = cwt.get(1) or ph.get("iss") or ""
    did = None
    if isinstance(issuer, str):
        parts = issuer.split("::")
        head = parts[0].split(":")
        if len(head) == 5 and head[:4] == ["did", "x509", "0", "sha256"] and len(parts) == 2 and parts[1].startswith("eku:"):
            did = {"fingerprint": head[4], "eku": parts[1][4:]}
    c.add(bool(did) and did["fingerprint"] == root_b64url and did["eku"] == UVM_EKU, "UVM issuer pinned",
          f"issuer names root {did['fingerprint']} usage {did['eku']}" if did else "issuer is not a did:x509 name")
    root_fp = base64.urlsafe_b64encode(hashlib.sha256(chain_der[-1]).digest()).rstrip(b"=").decode()
    c.add(root_fp == root_b64url, "UVM root is Microsoft's",
          f"chain root fingerprint {root_fp} (pinned: {root_b64url} = Microsoft Supply Chain RSA Root CA 2022)")
    links = all(signed_by(certs[k], certs[k + 1]) for k in range(len(certs) - 1)) and signed_by(certs[-1], certs[-1])
    c.add(links, "UVM chain signatures", "each certificate signed by the next; root self-signed (dates not enforced)")
    try:
        ekus = [o.dotted_string for o in certs[0].extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]
    except Exception:                                       # noqa: BLE001
        ekus = []
    c.add(UVM_EKU in ekus, "UVM signer usage", f"signing certificate usages {ekus}")
    pub = certs[0].public_key()
    try:
        if not isinstance(pub, rsa.RSAPublicKey):
            raise TypeError("not RSA")
        pub.verify(signature, cbor_dumps(["Signature1", protected_raw, b"", payload]),
                   padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())
        sig_ok = True
    except Exception:                                       # noqa: BLE001
        sig_ok = False
    c.add(sig_ok, "UVM endorsement signature", "PS384 over Sig_structure verifies under the signing certificate" if sig_ok
          else "does NOT verify")
    feed = cwt.get(2) or ph.get("feed")
    c.add(feed == UVM_FEED, "UVM feed", f"{feed!r}")
    try:
        body = json.loads(payload)
        meas = bytes.fromhex(body["x-ms-sevsnpvm-launchmeasurement"])
        svn = int(cwt.get("svn", body.get("x-ms-sevsnpvm-guestsvn")))
        if len(meas) != 48:
            raise ValueError("measurement is not 48 bytes")
    except (ValueError, KeyError, TypeError) as exc:
        c.add(False, "UVM endorsed measurement", f"payload unreadable ({type(exc).__name__})")
        return None
    c.add(svn >= min_svn, "UVM security version", f"SVN {svn}, minimum {min_svn}")
    return meas


ZERO32 = "0" * 64
# SHA-256 of b"": what a manifest builder returns when it found no files (e.g. over a root whose directories
# are symlinks, which Python 3.12's rglob does not follow). A real-looking digest that names no bytes and is the
# same for every index — a match on it proves nothing about WHICH index ran. Kept in step with the issuer's
# refusal in the reference-issuing tool; duplicated here only because this file must import nothing of ours.
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _names_bytes(v: Any) -> bool:
    """A manifest digest that actually identifies something: well-formed, not a placeholder, not empty."""
    return _is_hex32(v) and str(v).lower() not in (ZERO32, EMPTY_SHA256)


def _is_hex32(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(ch in "0123456789abcdef" for ch in v.lower())


# ───────────────────────────── the reference (identity), signed and time-bounded ─────────────────────────────


def _ref_entries(reference: Dict[str, Any], field: str, image: Optional[str] = None) -> List[Dict[str, Any]]:
    """Entries may be plain hashes or objects {value, valid_from, valid_to, retired}. Times are ISO-8601 UTC
    ('YYYY-MM-DDTHH:MM:SSZ'), compared lexicographically against the statement's started_utc.

    Index entries added under a delegated key count ONLY for a machine whose measured boot image the delegation names
    (`image`, the quoted tdx_image_sha384): without that binding a delegated "index" could carry other ranking models
    to an image whose model fingerprint does not cover them (v14). Callers that pass no image get the publication
    key's own entries only."""
    out: List[Dict[str, Any]] = []
    extra = []
    if field == "index_manifest_sha256" and isinstance(image, str):
        extra = [e for e in (reference.get(INDEX_ADDED_KEY) or []) if image.lower() in e.get("images", ())]
    for e in list(reference.get(field, []) or []) + extra:
        if isinstance(e, str):
            out.append({"value": e.lower(), "valid_from": None, "valid_to": None, "retired": False})
        elif isinstance(e, dict) and isinstance(e.get("value"), str):
            out.append({"value": e["value"].lower(), "valid_from": e.get("valid_from") or None,
                        "valid_to": e.get("valid_to") or None, "retired": bool(e.get("retired"))})
    return out


def _parse_time(s: Any) -> Optional["datetime.datetime"]:
    """ISO-8601 → aware UTC datetime, or None if it does not parse. A trailing Z is normalised; an offset is
    honoured (2026-09-15T01:00:00+02:00 is 23:00Z on the 14th); fractional seconds are accepted; a naive
    time is taken as UTC. A string compare is the wrong instrument for 'was this current at the time'."""
    import datetime
    if not isinstance(s, str) or not s.strip():
        return None
    t = s.strip()
    if t[-1] in "Zz":
        t = t[:-1] + "+00:00"
    try:
        d = datetime.datetime.fromisoformat(t)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.timezone.utc)
    return d.astimezone(datetime.timezone.utc)


# --- What the policy PERMITS, not just what it hashes to -----------------------------------------------
#
# Until 25 Sep this program hashed the archived policy against HOST_DATA and never read it. The hash
# answers "is this the policy the hardware ran"; it says nothing about what that policy ALLOWS. An
# auditor who wanted to know had to read 9.5 KB of Rego by hand, and the one who did found
# allow_stdio_access:true in all three containers — a permission that bears directly on whether anyone
# outside the enclave could observe what it handled, and which no check here would ever have surfaced.
#
# These rows do not change the exit code. The exit code answers "is this record intact", and a permissive
# policy is not a damaged record. What they change is the SENTENCE the evidence licenses, which is
# computed below and printed — so the strongest confidentiality claim a reader may make is mechanical
# rather than a matter of how boldly the report is written.

CONFIDENTIALITY_POSTURE = (
    # (key, per-container, wanted, row name, what it bears on)
    ("allow_stdio_access", True, False, "policy denies host access to the enclave's stdio",
     "with this true, the operator can attach to the container's standard streams"),
    ("allow_elevated", True, False, "policy denies elevated execution",
     "an elevated process can reach outside the container's confinement"),
    ("allow_runtime_logging", False, False, "policy denies runtime logging",
     "runtime logging surfaces container activity to the host"),
    ("allow_dump_stacks", False, False, "policy denies stack dumps",
     "a stack dump can carry live memory contents out of the enclave"),
    ("allow_unencrypted_scratch", False, False, "policy denies unencrypted scratch space",
     "unencrypted scratch writes plaintext to storage the operator can read"),
)


def _policy_containers(text: str) -> Optional[List[Dict[str, Any]]]:
    """Read exactly one top-level containers array; ambiguous policies are not auditable."""
    assignments = list(re.finditer(r"(?m)^[ \t]*containers[ \t]*:=", text))
    if len(assignments) != 1:
        return None
    start = assignments[0].end()
    while start < len(text) and text[start].isspace():
        start += 1
    if start >= len(text) or text[start] != "[":
        return None
    depth, in_str, esc = 0, False, False
    for j in range(start, len(text)):
        ch = text[j]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                try:
                    out = json.loads(text[start:j + 1])
                except ValueError:
                    return None
                return out if isinstance(out, list) and all(isinstance(x, dict) for x in out) else None
    return None


def _policy_flag(text: str, name: str) -> Optional[bool]:
    """Read one unambiguous simple rule; defaults and duplicate rules are not evaluated here."""
    ident = re.escape(name)
    if re.search(r"(?m)^[ \t]*default[ \t]+" + ident + r"\b", text):
        return None
    matches = re.findall(r"(?m)^[ \t]*" + ident + r"[ \t]*:=[ \t]*(true|false)[ \t]*$", text)
    return (matches[0] == "true") if len(matches) == 1 else None


def _policy_external_dependencies(text: str) -> List[str]:
    """Conservatively find CCE fragment arrays and non-language Rego imports.

    Unknown, malformed, or duplicate fragment declarations block the self-contained claim.
    """
    dependencies: List[str] = []
    assignments = list(re.finditer(r"(?m)^[ \t]*fragments[ \t]*:=", text))
    defaults = list(re.finditer(r"(?m)^[ \t]*default[ \t]+fragments\b", text))
    if len(assignments) > 1 or defaults:
        dependencies.append("<ambiguous fragments assignment>")
    elif assignments:
        start = assignments[0].end()
        while start < len(text) and text[start].isspace():
            start += 1
        if start >= len(text) or text[start] != "[":
            dependencies.append("<unparseable fragments assignment>")
        else:
            depth, in_string, escaped = 0, False, False
            parsed = None
            for end in range(start, len(text)):
                ch = text[end]
                if in_string:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        in_string = False
                    continue
                if ch == '"':
                    in_string = True
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        try:
                            parsed = json.loads(text[start:end + 1])
                        except (TypeError, ValueError):
                            parsed = None
                        break
            if not isinstance(parsed, list):
                dependencies.append("<unparseable fragments assignment>")
            else:
                for i, item in enumerate(parsed):
                    label = None
                    if isinstance(item, dict):
                        label = item.get("feed") or item.get("source_uri") or item.get("uri")
                    dependencies.append(str(label or f"fragment[{i}]"))

    for line in text.splitlines():
        code = line.split("#", 1)[0]
        if not re.match(r"^\s*import\b", code):
            continue
        match = re.match(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)\b", code)
        if not match:
            dependencies.append("<unparseable import>")
            continue
        module = match.group(1)
        if module != "future.keywords" and not module.startswith("future.keywords."):
            dependencies.append(f"import {module}")
    return sorted(set(dependencies))


# --- What the PLATFORM adds, named rather than left as "unresolved" ---------------------------------
#
# An ACI policy always references Microsoft's infrastructure fragment, and it cannot not: excluding it
# leaves the platform unable to mount its own layers and the container group never starts (tested
# 2026-09-28 against a real Confidential group -- rule "mount_device", "deviceHash not found").
#
# So "unresolved external dependency" is the wrong thing to tell a reader. It suggests nobody looked.
# Somebody looked. Every published version of that fragment was fetched from MCR and read: its
# containers are declared with allow_stdio_access TRUE, without exception, and most with
# allow_elevated true. They are the platform's own mount and network sidecars.
#
# Naming that is strictly more honest than "unresolved" in BOTH directions. It stops understating what
# we know, and it stops the permission rows above from reading as though they covered the whole policy.
# The census below is a MEASUREMENT BY THE AUDITED PARTY, which is not evidence on its own -- so the
# digests are given, and an auditor who wants to check fetches the blob and counts for themselves.
PLATFORM_DEPENDENCIES: Dict[str, Dict[str, Any]] = {
    "mcr.microsoft.com/aci/aci-cc-infra-fragment": {
        "who": "Microsoft, as the Azure Container Instances platform",
        "issuer": ("did:x509:0:sha256:I__iuL25oXEVFdTP_aBLx_eT1RPHbCQ_ECBQfYZpt9s"
                   "::eku:1.3.6.1.4.1.311.76.59.1.3"),
        "min_svn": 4,
        "measured": {
            "sha256:924bba1607f65439a26e22532312c75a327415507f3b884e0d56b679bac55089":
                {"tag": "int_svn_20250602.1", "containers": 12, "stdio_true": 12, "elevated_true": 9},
            "sha256:0a70feb8c295": {"tag": "int_svn_20250320.1", "containers": 12,
                                    "stdio_true": 12, "elevated_true": None},
        },
        "measured_utc": "2026-09-28",
        "says": ("every published version declares ALL of its containers with allow_stdio_access true "
                 "(12 of 12 in 2025 builds, 6 of 6 in 2023 builds; none set it false), and most with "
                 "allow_elevated true, which means they run with elevated privileges inside the same "
                 "protected machine as the search"),
        # The pin is a FLOOR, so the version actually in force may be one no measurement here covers.
        # Without this the census reads as a statement about what ran; it is a statement about what was
        # published up to the measurement date.
        "floor_caveat": ("the policy pins a MINIMUM version, so the version actually in force may be "
                         "newer than any measured here; this census describes what Microsoft had "
                         "published by the measurement date, not necessarily what ran"),
    },
}


def _fragment_entries(text: str) -> Optional[List[Dict[str, Any]]]:
    """The policy's fragment declarations as objects, or None when it does not admit one reading."""
    assignments = list(re.finditer(r"(?m)^[ \t]*fragments[ \t]*:=", text))
    if len(assignments) != 1 or re.search(r"(?m)^[ \t]*default[ \t]+fragments\b", text):
        return None
    start = assignments[0].end()
    while start < len(text) and text[start].isspace():
        start += 1
    if start >= len(text) or text[start] != "[":
        return None
    depth, in_str, esc = 0, False, False
    for j in range(start, len(text)):
        ch = text[j]
        if in_str:
            esc = (ch == "\\") if not esc else False
            if not esc and ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                try:
                    out = json.loads(text[start:j + 1])
                except ValueError:
                    return None
                return out if isinstance(out, list) and all(isinstance(x, dict) for x in out) else None
    return None


def platform_dependency_disclosure(policy_text: str) -> Optional[Dict[str, Any]]:
    """Describe the policy's dependencies when EVERY one is a platform dependency we have measured.

    Returns None if any dependency is unknown, mis-issued, below its version floor, or unparseable --
    in that case the honest report really is "unresolved", and the caller must not soften it.
    """
    entries = _fragment_entries(policy_text)
    if not entries:
        return None
    known: List[Dict[str, Any]] = []
    for item in entries:
        pin = PLATFORM_DEPENDENCIES.get(str(item.get("feed") or ""))
        if pin is None or str(item.get("issuer") or "") != pin["issuer"]:
            return None
        try:
            if int(str(item.get("minimum_svn"))) < pin["min_svn"]:
                return None
        except (TypeError, ValueError):
            return None
        known.append({"feed": item["feed"], **pin})
    return {"dependencies": known} if known else None

def _dep_noun(items: List[str]) -> str:
    return "dependency" if len(items) == 1 else "dependencies"


def _dep_list(items: List[str], show: int = 5) -> str:
    """Name up to `show` dependencies and SAY when more were hidden.

    Silent truncation matters most in the unresolved branch: a reader told about unidentified foreign
    code, shown five of twelve, with nothing saying there are twelve.
    """
    head = ", ".join(items[:show])
    return head + (f" (+{len(items) - show} more)" if len(items) > show else "")


def check_policy_posture(c: Checks, policy_b64: Optional[str]) -> Dict[str, Optional[bool]]:
    """Report each permission that bears on whether anything outside the enclave could observe the work.
    Returns {condition: True/False/None}; None is "the document does not say", which is NOT satisfied."""
    out: Dict[str, Optional[bool]] = {k: None for k, *_ in CONFIDENTIALITY_POSTURE}
    out["image_pinned"] = None
    out["no_exec"] = None
    if not policy_b64:
        c.add(None, "policy permissions", "no policy archived in the bundle — nothing to read")
        return out
    try:
        text = base64.b64decode(policy_b64).decode("utf-8", "replace")
    except Exception:                                       # noqa: BLE001
        c.add(False, "policy permissions", "policy in bundle is not valid base64")
        return out
    containers = _policy_containers(text)
    if containers is None:
        c.add(False, "policy permissions", "could not read the containers list out of the policy document")
        return out

    # A policy may PULL IN containers it does not contain. This document declares an external fragment,
    # and counting only the containers written here understates what the hardware actually enforced: an
    # auditor on 25 Sep fetched the fragment this record names and found ten more containers, eight of
    # them allowing elevated execution and one with a non-empty exec_processes. Every row below counts
    # what is IN THIS FILE, so when a fragment can add containers, the rows are a floor and not a census.
    dependencies = _policy_external_dependencies(text)
    out["self_contained"] = not dependencies
    # A policy on ACI can never be self-contained: the platform cannot mount its own layers without its
    # infrastructure fragment, and the group does not start (tested 2026-09-28). A condition nothing can
    # satisfy is not a safety property. What the condition was FOR is knowing what else is in force, and
    # that is answerable: identified by feed, signing identity and version floor, with its contents
    # measured and disclosed. An UNIDENTIFIED dependency still fails -- that is the case where we really
    # do not know.
    #
    # This does not widen what the rows below cover. They are computed over the literal containers, which
    # are ours; the platform's are not in that array and never were. The gate was never keeping the
    # platform's containers out of the rows -- it was flagging that the rows are silent about them. The
    # honest fix is to say so in the sentence, which STATEMENT_ENCLOSED now does.
    disclosed = platform_dependency_disclosure(text)
    # `dependencies` carries Rego IMPORTS and parse sentinels as well as fragment feeds, and
    # platform_dependency_disclosure only ever examines fragments. Judging the whole list by it makes
    # the verifier vouch for items nothing looked at -- an adversarial review reproduced exactly that
    # on 2026-09-29, with an unparseable import described as "identified, pinned and disclosed below".
    _disclosed_feeds = {str(d["feed"]) for d in (disclosed or {}).get("dependencies", [])}
    fully_disclosed = bool(disclosed) and set(dependencies) <= _disclosed_feeds
    _unresolved = sorted(set(dependencies) - _disclosed_feeds) or list(dependencies)
    out["dependencies_identified"] = bool(out["self_contained"] or fully_disclosed)
    # "Unresolved" is the honest word for a dependency we could NOT identify, and a lie for one we
    # pinned, measured and printed a census of. Saying it in both branches made a single run tell the
    # reader the same dependency is unresolved (this row) and identified (the next) -- an audit on
    # 2026-09-29 called that out, and it destroys trust in the instrument. The ROW still fails either
    # way, because self_contained is a security property and identification is bookkeeping; only the
    # detail distinguishes what we actually know.
    c.add(out["self_contained"], "policy is self-contained",
          "no external fragments or imports found" if out["self_contained"] else
          (f"external policy {_dep_noun(dependencies)} INSIDE the trust boundary: "
           f"{_dep_list(dependencies)} — NOT constrained by the permission rows, which cover only the "
           "containers in this document, so those rows are not the effective policy; "
           f"{'it is' if len(dependencies) == 1 else 'each is'} identified, pinned to a signing "
           "identity and a MINIMUM version, and its measured contents are disclosed below"
           if fully_disclosed else
           # Only the items actually unresolved go under the word. Listing a recognised fragment here
           # while the DISCLOSED line below prints its measured census re-creates, in miniature, the
           # same-run contradiction this branch exists to end.
           f"unresolved external policy {_dep_noun(_unresolved)}: {_dep_list(_unresolved)} — "
           "the permission rows below cover only the literal containers in this document, not the "
           "effective policy"))
    if not out["self_contained"]:
        c.add(out["dependencies_identified"], "every external dependency is identified",
              "each is pinned by feed, signing identity and a version floor, and its contents are "
              "disclosed below" if out["dependencies_identified"] else
              "at least one dependency is NOT identified, so what else is in force is unknown")

    for key, per_container, wanted, name, bears_on in CONFIDENTIALITY_POSTURE:
        if per_container:
            vals = [cont.get(key) for cont in containers]
            got = all(v is wanted for v in vals) if vals else None
            n_bad = sum(1 for v in vals if v is not wanted)
            detail = (f"all {len(vals)} container(s) set {key}={str(wanted).lower()}" if got else
                      f"{n_bad} of {len(vals)} container(s) do not explicitly set {key}={str(wanted).lower()} "
                      f"({sum(v is (not wanted) for v in vals)} explicitly set it to {str(not wanted).lower()}); "
                      f"when enabled, {bears_on}")
        else:
            v = _policy_flag(text, key)
            got = (v is wanted)
            detail = (f"{key}={str(wanted).lower()}" if got else
                      (f"the policy does not carry {key} at all, so nothing denies it" if v is None
                       else f"{key}={str(v).lower()} — {bears_on}"))
        out[key] = got
        c.add(got, name, detail)

    layered = [cont for cont in containers if isinstance(cont.get("layers"), list) and cont["layers"]]
    out["image_pinned"] = len(layered) == len(containers) and bool(containers)
    c.add(out["image_pinned"], "policy lists pinned image layers",
          f"{len(layered)} of {len(containers)} container(s) pin their filesystem layer roots"
          + ("" if out["image_pinned"] else " — an unpinned container can be any image"))

    no_exec = [cont for cont in containers if cont.get("exec_processes") == []]
    out["no_exec"] = len(no_exec) == len(containers) and bool(containers)
    c.add(out["no_exec"], "policy lists no additional exec processes",
          f"{len(no_exec)} of {len(containers)} container(s) set exec_processes: []"
          + ("" if out["no_exec"] else " — a permitted exec can run code the measurement never covered"))
    return out


# --- Claims supported by the archived evidence --------------------------------------------------------
# Passing configuration checks does not prove runtime non-disclosure. In particular, a pinned,
# reproducibly built application can itself send plaintext over the network. None of the flags below
# prohibits that. Keep each licensed sentence bounded by what this program actually checks.

STATEMENT_SEALED = (
    "For the archived SEARCH operations checked here, statement signatures verify under keys bound "
    "to AMD hardware reports with debugging disabled, under the configured production trust roots. "
    "This does not establish encryption on the user's device, secrecy of private keys, or absence "
    "of other plaintext copies.")
STATEMENT_ENCLOSED = (
    "For those archived SEARCH operations, the containers INFERROUTE CONTROLS are listed in the "
    "hardware-committed policy with image layer roots and empty exec_processes, and with stdio access, "
    "elevated execution, runtime logging, stack dumps and unencrypted scratch set to false. The "
    "configured firmware-floor and ASK-revocation checks passed. The cloud platform supplies further "
    "containers alongside them, identified and disclosed above and NOT constrained by these settings. "
    "These are checks of specified controls over our own containers, not proof that every disclosure "
    "channel is closed.")
STATEMENT_CONFIDENTIAL = (
    "Privacy throughout is NOT ESTABLISHED: this verifier does not prove client-side sealing, "
    "exclusive key custody, the application's handling of plaintext, all runtime output and retention "
    "channels, or the AI conversation's confidentiality.")

# Intel TDX running InferRoute's own boot image. There is no container policy to read, so the AMD ladder's
# level 1 (specified controls over the containers) has nothing to grade and is NOT reachable here. Level 0 is:
# the statements are signed by a key the TD bound into its quote, the boot log replays, and the image, host
# configuration, index and encoders match the signed reference -- all inside record_ok. What the IMAGE lets the
# operator see (its console) or send out is a property of the image this program does not read, so it is said
# as a gap, never left to silence: the first TDX test image writes its program's output to the serial console.
STATEMENT_SEALED_TDX = (
    "For the archived SEARCH operations checked here, statement signatures verify under keys bound "
    "to Intel TDX quotes reporting the debug attribute off (one route by which whoever runs the machine could read "
    "its memory, Intel's debug interface, was not enabled; the attribute says nothing about any other route, and "
    "does not limit what the image itself writes to its console or sends over the network), from machines whose "
    "boot log replays to the quote and "
    "whose boot image, host-supplied boot configuration (RTMR0, as the firmware measured it), index and "
    "encoders match the supplied reference, under the "
    "configured production trust roots. This does not establish encryption on the user's device, "
    "secrecy of private keys, or absence of other plaintext copies.")
# The shared last blocker ends "closing the configuration gaps alone is insufficient", and its plain words end
# "fixing the listed settings alone does not establish privacy". A TDX rendering lists no settings, so that
# clause would cite something absent. Same gap, without the clause.
TDX_NOT_ESTABLISHED = ("client-side sealing, exclusive key custody, runtime egress/retention and application "
                       "non-disclosure were not established")
# image_source is a generic top-level field; nothing binds it to the TDX image and this verifier reads no TDX
# source field. So the gap is stated as the verifier's limit, not as a fact about the reference's contents.
TDX_NO_SOURCE = ("this run was not given the image's source, so source-to-image verification was not made (see "
                 "--tdx-source)")
# Level 0 has two states (fifth audit): the published image was NOT SUPPLIED to this run (tdx_posture_verified None),
# or it was checked and a required row FAILED (False). The first is an omission the reader can repair; the second is a
# finding. Neither is "not assessed".
TDX_IMAGE_NOT_SUPPLIED = ("the published boot image was not supplied to this run, so nothing here is about what the image "
                          "permits; run this verifier again with --tdx-image (uki.efi, root.img, verity.img) and --tdx-source "
                          "(the source commit the image names) for the image check")
TDX_IMAGE_INCOMPLETE = ("the published image was supplied but the check could not be completed (see the image rows above for "
                        "what was missing: the image's artefact files (uki.efi, root.img, verity.img), the source commit it "
                        "names, or a tool; or for a supplied file that could not be read as what it should be — obtain a fresh "
                        "copy; if a fresh copy reads the same way, the supplied file is not the published artefact, which is a "
                        "finding); supply it and run again")
# The one incomplete cause the reader cannot repair by supplying something: a root tree given with --tdx-root-tree
# cannot be tied to root.img here. Said instead of the generic ask when that row is the only required row not PASS.
TDX_ROOT_TREE_ASK = ("the supplied root tree cannot be tied to root.img on this machine; re-run on a host with fsck.erofs "
                     "and without --tdx-root-tree, or ask InferRoute to run it")
TDX_ROOT_TREE_ROW = "D. root tree is root.img's contents"
TDX_IMAGE_FAILED = ("the published image was checked and a required row found a difference (see the image rows above); the "
                    "image statement is not licensed")
# The ordinary run without --reference-key: the image passed every required row, and the reference that names it as
# the one these searches measured was checked against no key. Its own gap and ask; not "not supplied".
TDX_IMAGE_UNAUTHENTICATED = ("the published image was supplied and passed every required row, but the reference that names "
                             "it was not verified under a supplied key, so the image statement is not licensed; run again "
                             "with --reference-key")
TDX_IMAGE_UNASSESSED = (
    "the Intel TDX image's own permissions were not assessed: these checks establish which signed image "
    "and boot configuration booted, not what that image lets the machine's operator observe (its console "
    "output, were it to write there) or where it can send data")

# The scope line matters as much as the sentences. This program checks the SEARCH lane (AMD SEV-SNP).
# The conversation with the AI machine is a different machine on different hardware, attested in the
# session receipts, which this program deliberately does not parse. An auditor on 25 Sep found three
# things there that bear directly on these sentences and that nothing here can see, so they are named
# rather than left to be discovered:
# These NAME the fields and ask the question. They used to print the answers too, and an auditor on
# 25 Sep reported confirming a sentence it had been handed rather than working it out -- one of the three
# word for word. A pointer with the key attached is a quiz, not a pointer.
AI_LANE_CONDITIONS = (
    "that every AI instance a session actually used is attested, not only one of them — read "
    "`counters.instance_switches` and `events` against the `attestation` block, and against the times "
    "of the searches that session covers",
    "what actually BINDS a receipt to the searches it is offered as covering, and whether that binding "
    "is signed — compare the identifiers in the receipt, in searches.json, and in the signed statements",
    "that no request was served by an instance the device itself later stopped trusting — read `events` "
    "and `refusal` against the request timings, and against the receipt's own verdict",
)


# --- The same verdict, in words a client can read ------------------------------------------------------
#
# A professional hands this record to someone who will not read a posture table. That reader needs one
# sentence. The danger is that simplification is where an overclaim comes back: "your search was private"
# and "nobody could read it" both read as fine and are false, because each asserts a negative over every
# channel, which no evidence here reaches.
#
# So this is a RENDERING of confidentiality_reach's level, never a second opinion. It takes the level that
# was already computed and looks up one sentence. If a level ever appears that has no sentence written for
# it -- a future level 2, say -- it prints nothing and says so, rather than falling back to the nearest
# sentence it has, which would be the strongest one.
PLAIN_BY_REACH: Dict[int, Tuple[str, str]] = {
    -1: ("This verifier cannot give a privacy assurance from this record.",
         "The details above explain which evidence is missing, failed, or outside this verifier's scope."),
    0: ("The saved search statements have valid signatures linked to hardware evidence for a protected "
        "computer \u2014 which establishes that this record is genuine, not that your text was protected.",
        "This does not show who could read your text or verify protection of your own computer or the AI "
        "conversation. The program's publication and behavior were not verified."),
    # Level 1 requires self_contained, which means the policy declares NO external fragments -- so
    # platform_dependency_disclosure returns None and no platform container is identified at all. The
    # previous sentence asserted an identification its own gate makes impossible, and turned a check of
    # a DOCUMENT into "passed the listed protection checks", which a reader hears as a runtime test.
    # Both found by audit 2026-09-29.
    1: ("The saved search statements have valid signatures linked to hardware evidence for a protected "
        "computer \u2014 which establishes that this record is genuine, not that your text was protected \u2014 "
        # NOT "listed above": reach 1 also requires image_pinned and no_exec, which are not among
        # PLAIN_CLOSED_WORDS, so "listed above" invites the reader to treat the short plain list as
        # the whole of what was checked.
        "and for the containers your provider controls, the policy document records every protection setting this "
        "verifier requires, only some of which are named in plain words above.",
        "This does not show who could read your text or verify protection of your own computer or the AI "
        "conversation. The program's publication and behavior were not verified."),
}

# A lint for known bad phrases, NOT a semantic safety check. A synonym can overclaim without matching
# any entry here. Evidence-configuration regressions and review must establish what each sentence says.
PLAIN_FORBIDDEN = ("never exposed", "could not have been read", "remained confidential", "was private",
                   "completely private", "nobody can see", "no one can see", "we cannot see",
                   "guaranteed private", "proof of privacy", "in a position to read",
                   "every time it answers", "the program is published", "could not attach to it")


# A caveat that says "this does not show who could read your text" is true and tells the reader nothing
# they can act on. The REASON is already computed -- it is the blocker list -- and a client can understand
# it if it is said in words. Rendering the reasons rather than fixing prose has a second property that
# matters more: when a deployment closes stdio or resolves its fragments, the plain caveat shrinks by
# itself. Nobody has to rewrite a sentence, which is the step where an overclaim gets reintroduced.
# ── Intel TDX level 1: the image was checked against its published files (verify_record --tdx-image) ──
# Earned only when every TDX search's image passed every required image row AND the reference that names the
# image is authenticated. It grades how the program was BUILT, as published; never what happened while it ran.
STATEMENT_TDX_IMAGE_CHECKED = (
    "For these searches, the Intel TDX boot image the quote names was also checked against the files InferRoute "
    "publishes (image v13 or later): its command line names no console, silences kernel messages and imports no "
    "host-supplied credentials; its root filesystem matches the integrity hash on that command line; a firewall "
    "loaded at boot drops all outbound traffic except replies from the search port by the search account, DHCP by "
    "the network daemon's account, and the index fetch by a separate fetch account whose rule is removed and read "
    "back as removed before the search service starts; the search service runs as an unprivileged account with no "
    "capabilities, no devices, a read-only system and index, and no memory that is both writable and executable, "
    "with its output discarded; the published entry point binds its socket, applies a seal refusing new sockets to "
    "every thread, and only then loads the search engine; hardware quotes come from a separate helper with no "
    "network; the files under /opt/ir/app equal the published commit, except that the ranking modules' source is "
    "not published; the installed Python packages match the install records that travel inside the image (not an "
    "independent hash) and their names and versions are those of a hash-pinned requirements file, whose wheel hashes "
    "are not re-checked; the operating system files were compared to nothing but the published image. This establishes the "
    "image's contents and its published code's configuration, not its behaviour while it ran.")
TDX_RANKER_CLOSED = ("the ranking modules inside the image are pinned by hash, but their source is not published, so "
                     "what they do with a query cannot be reviewed")
TDX_RUNS_PRIVILEGED = "the search service runs with full privileges inside the machine"
TDX_TRUSTED_BASE = ("Intel's CPU and TDX module, Google's firmware and host-supplied boot configuration, and the "
                    "operating system's own network daemon (which keeps raw network access) are taken on their makers' "
                    "word")
TDX_METADATA = ("when, how often and from where requests arrive, and their size class and number of reply slots, "
                "remain visible outside the machine")
TDX_OWN_KEY = ("which image counts as InferRoute's rests on InferRoute's own signing key, and no outside party has "
               "rebuilt the image")
TDX_LEVEL1_NOT_ESTABLISHED = ("sealing on the user's computer and the AI conversation are not covered by this record")
TDX_KEYS_RETENTION = ("who holds the keys that could unseal the query or sign these statements, and whether the program "
                      "kept a copy of the query, are not established")
TDX_PARTIES = ("the physical machine is Google's and the virtual machine on it is InferRoute's; what either could see "
               "is not established, and the reference is InferRoute's own")
TDX_PRESEAL = ("before the firewall and seal are installed the program fetches its index over the network, and its "
               "ranking modules have already run with full control of the machine")

# ── Intel TDX image v14: wording keyed to the rows the posture checker PASSED for this image ──
# The v13 sentence above stays for v13 images. A v14 image (its command line names ir-sealed-search-tdx-v14 and the
# checker's v14 rows exist for it) gets the clauses below, each printed only when the row that establishes it PASSED.
# Every clause describes what the image CONTAINS and how its published code is CONFIGURED; none describes a run.
TDX_V14_IMAGE_NAME = "ir-sealed-search-tdx-v14"
# v15 = v14 + idle=poll (8 Nov 2026). It gets every v14 clause; idle=poll is recorded as its own fact, and the v15
# wording of two blockers (TDX_V15_*) rests on the signed release image's boot test and an adversarial wording review
# (8 Nov: the first draft overclaimed and was rewritten).
# v16 (9 Nov 2026) = v15's command line and clauses; its root pin row is stricter (an image whose pin cannot see the
# whole root fails that row, and the pin clause is then not printed). v14/v15 images are checked on that row by the
# v15-era rules, under which a pin that could NOT see the whole root passed (ProtectKernelModules hid /usr/lib/modules,
# 174 MB unpinned while the pin's own check passed: InferRoute's 9 Nov v16 diagnostic boot), so the pin clause is
# printed only when facts["pin_sees_root"] holds: a TDX_PIN_SEES_ROOT_IMAGES image whose pin row PASSED under the
# v16 rules. The row itself still counts for the level.
TDX_IDLE_POLL_IMAGES = ("ir-sealed-search-tdx-v15", "ir-sealed-search-tdx-v16", "ir-sealed-search-tdx-v17",
                        "ir-sealed-search-tdx-v18", "ir-sealed-search-tdx-v19",
                        "ir-sealed-search-tdx-v20")
TDX_V14_FAMILY = (TDX_V14_IMAGE_NAME,) + TDX_IDLE_POLL_IMAGES
TDX_INTRO_TEMPLATE = ("For these searches, the Intel TDX boot image the quote names was also checked against the files "
                      "InferRoute publishes (image {version}). Established by the rows that passed:")
TDX_V14_INTRO = TDX_INTRO_TEMPLATE.format(version="v14")      # v15 names itself (review 8 Nov: it printed "v14")
# Each clause: (the rows that establish it, its words). {slot}/{survey_slot} are the reply intervals read from the image's
# unit ({budget}/{survey_budget} the engine's), {waiting} the queue bound read from the published front.
TDX_V14_HEAD_CLAUSES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("B. UKI command line",),
     "its command line names no console, silences kernel messages and imports no host-supplied credentials"),
    (("C. root bytes hash to the roothash",),
     "its root filesystem matches the integrity hash on that command line"),
    (("D6. firewall rules",),
     "a firewall ruleset, loaded before the network comes up, whose output policy drops everything except loopback, "
     "replies from the search port by the search account, DHCP by the network daemon's account, and — in a fetch "
     "chain that the fetch step's close empties and reads back as empty before the search service starts — any "
     "traffic by a separate fetch account (its program is published and compared, not checked here for what it "
     "fetches), and the resolver's DNS"),
    (("D1. published files equal the source", "D1. closed engine files match their published hashes"),
     "the files under /opt/ir/app equal the published commit, except that the ranking modules' source is not "
     "published and those files are matched by hash only"),
    (("D3. installed packages match their RECORDs", "D3. requirements equal the source", "D3. installed distributions are the pinned requirements",
      "D3. no interpreter start-up hook"),
     "the installed Python packages match the install records that travel inside the image (not an independent hash); "
     "their names and versions are those of a hash-pinned requirements file; the wheel hashes are not re-checked; and "
     "the package directory holds no interpreter start-up hook"),
)
# Printed only when facts["pin_sees_root"] (CLAUSE_FACTS below), whatever rows passed.
TDX_PIN_CLAUSE = ("its published pin step is written to read and lock every regular non-empty file of the root filesystem "
                  "in memory before the engine starts, and to refuse if it meets a directory it cannot read or another "
                  "filesystem it was not told about, or if the locked total falls short; whether reads then reached the "
                  "disk is a first-boot measurement, not part of this record; directory lookups are not locked")
TDX_V14_CLAUSES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("D7. the warm parent imports no closed module", "D7. one engine process per request"),
     "the search engine's long-lived process imports no unpublished code, statically or dynamically, among the "
     "published files under /opt/ir/app: the ranking modules are loaded only inside a child process started for one "
     "request, which answers that request and exits"),
    (("D7. seal before serve", "D7. no memory outlives a request", "D4. engine unit properties", "D7. no writable kernel object"),
     "that child is already sealed when it loads them: the no-socket and no-shared-memory seals its parent installed "
     "before any request are inherited, the unit gives it no path to write, and every descriptor it inherited but its "
     "own channel (and standard streams that lead nowhere) is closed first"),
    (("D7. one engine process per request",),
     "the parent reads no request and ends a child that outruns its kind's fixed budget ({budget} s, or "
     "{survey_budget} s for a survey), the kind being named by the published code before any closed code runs"),
    (("D7. one reply size and two reply slots",),
     "every reply on the search path to a request of acceptable length (not empty, not over the size limit; one "
     "outside it, or a POST to another path, gets an unpadded refusal at the HTTP layer) has one length, and a reply "
     "to a request the box accepts — one it could read and had room for — is held until a fixed interval has elapsed "
     "since the box took it up, never earlier: {survey_slot} s in this image for a request whose payload declares "
     "itself a survey, {slot} s for any other, chosen from that declared kind alone, so the interval shows whether a "
     "request declared itself a survey; requests are taken up one at a time, so the time from arrival also includes "
     "waiting for those ahead of it; the engine's whole share of the interval, including starting its helper process, "
     "is bounded by one deadline, {survey_budget} s for a declared survey and {budget} s otherwise, counted from "
     "take-up, at which the front stops waiting; the engine ends that request's process at the same budget counted "
     "from when the process read the request, plus up to a second to collect it; that the rest fits is a "
     "first-boot measurement (FIRST-BOOT items 3-4), not part of this record; a refusal of bytes the box cannot open, "
     "or of a request arriving while {waiting} are "
     "already queued or being answered, is padded to that same length, unsigned, and leaves at once, so it is visible "
     "by its timing; a request it opens but cannot answer to is answered with a signed, sealed refusal of that same "
     "length at the end of its interval (one it opens that names no key to reply to gets the unsigned padded "
     "refusal instead, also at the end of its interval); the bound is per call to the engine, and the published entry "
     "configures one call per request"),
    (("D7. one quote per boot", "D4. quote helper properties"),
     "the hardware quote comes from a separate helper process that the unit gives no network; it answers the fetch "
     "account once, with a fixed all-zero request, and the search account once (what it bound is checked by this "
     "record's quote rows), and refuses "
     "after that"),
    (("D7. offer served from immutable bytes",),
     "the attestation offer is written once when the service starts and served as those bytes"),
    (("D4. pin unit properties", "D4. engine unit properties"), TDX_PIN_CLAUSE),
    (("D7. no writable kernel object",),
     "no object the kernel would keep for the engine — a queue, a shared segment, a device that maps as memory, a "
     "scratch file — is writable to it, apart from per-process entries that end with it"),
    (("D7. the warm parent parses data, not code",),
     "the engine's parent is written to read exactly four paths of the fetched index (the vector index, the encoder "
     "directory, two ranking models) through the pinned libraries' own readers; its published loading step opens "
     "nothing else, refuses an encoder directory holding a file of a code-bearing kind (.bin, .pt, .pth, .pkl, .pickle, "
     ".ckpt, .py, .so) or naming a module outside sentence_transformers, and requires safetensors weights; what the "
     "ranking modules open inside the child is not checked"),
    (("D7. front imports no closed module",),
     "the published front that holds the keys, signs the statements and serves the port reaches no unpublished "
     "module by import, static or dynamic, among the published files under /opt/ir/app"),
    (("D3. no interpreter start-up hook",),
     "no interpreter start-up hook — a sitecustomize or usercustomize module, or a .pth file with an import line "
     "that is not byte-pinned — sits on the interpreters' paths to run code before any of this"),
    (("D4. search unit properties",),
     "the published front runs as an unprivileged account with no devices, a read-only system apart from scratch space "
     "of its own, and its output discarded"),
    (("D7. results reduced to the published shape",),
     "the closed code's answer is cut to a published shape before it is sealed; unknown fields are dropped"),
)
TDX_V14_TAIL = ("The operating system files were compared to nothing but the published image. This establishes the "
                "image's contents and its published code's configuration, not its behaviour while it ran.")
TDX_V14_RANKER_SEES = ("the ranking modules' source is not published; inside the per-request child they receive each "
                       "query in plain text from the published front and choose what goes into that client's own "
                       "reply, within its published shape, and what they do within that cannot be reviewed")
TDX_V14_METADATA = ("when, how often and from where requests arrive, the size class of what was sent (the client pads a "
                    "request to a power-of-two bucket, so a long disclosure lands in a bigger one; that padding is "
                    "not checked by this record), whether the machine is busy or idle inside a reply "
                    "interval, and a queue-full or unreadable refusal (which leaves at once), remain visible outside "
                    "the machine, and so does whether a request declared itself a survey, by how long its reply is "
                    "held (a request declaring itself a survey holds the machine for that longer interval whether or "
                    "not it is valid); as configured, an accepted reply has one size and is held until a fixed interval "
                    "has elapsed since the machine took it up — {survey_slot} s in this image for a declared survey, "
                    "{slot} s for any other request, never earlier, after any wait behind requests taken up before it; "
                    "the engine's whole share, including starting its helper, is bounded at {survey_budget} s for a "
                    "declared survey and {budget} s otherwise, from take-up (its process is ended at the same budget "
                    "from when it read the request, plus up to a second); how long the machine is busy inside a "
                    "survey's interval roughly follows how many sub-searches it ran; that the rest fits is a "
                    "first-boot measurement "
                    "(FIRST-BOOT items 3-4), not part of this record")
TDX_V14_TRUST_BOUNDARY = ("the libraries the front and the engine run are pinned by hash and taken as published; the engine's "
                          "parent is written to read exactly four paths of the fetched index through those libraries' own "
                          "readers, to refuse an encoder directory holding a file of a code-bearing kind (.bin, .pt, .pth, "
                          ".pkl, .pickle, .ckpt, .py, .so) or naming a module outside sentence_transformers, and to require "
                          "safetensors weights; a defect in a pinned library's parser is outside what this record establishes")
TDX_V14_TRUSTED_BASE = ("Intel's CPU and TDX module, Google's firmware and host-supplied boot configuration, the Linux "
                        "kernel in the image (trusted for what it does; only its identity is checked), and the operating "
                        "system's own network daemon (which keeps raw network access) are trusted here without being checked; "
                        "nothing from Intel or Google in this record speaks to this program: their documents vouch for the chip "
                        "and the firmware")
TDX_V14_FIRST_BOOT = ("the checks InferRoute publishes for a first start of this image (its FIRST-BOOT list, "
                      "enclave/gcp-tdx/FIRST-BOOT.md in the published source, staged into the image) are not part of "
                      "this record; ask InferRoute whether it has run them on a machine started from this image, and "
                      "for the results")

# v15 (8 Nov 2026): the same blockers, re-worded where idle=poll changes them, used ONLY when the checked command line
# carries idle=poll (facts["idle_poll"] and row "B. UKI command line" PASSED). Measured on InferRoute's release boot
# test of the signed release image (shared/qa/2026-11-08/v15-boot-test: Google's per-minute cpu/utilization 99.1-100.8 %
# idle and working, against 0.03 % / 1.26 % on v14; the earlier unsigned idle=poll test read 99.8-99.97 %). InferRoute's
# own measurement; a hostile closed ranker can still signal through physical channels the record does not close.
TDX_V15_RANKER_SEES = ("the ranking modules' source is not published; inside the per-request child they receive each "
                       "query in plain text from the published front; as published and configured (not as observed "
                       "running), their process has no network, no writable storage and a fresh start per request, and "
                       "their answer is cut to a published shape, padded to one size, held to a fixed interval and sealed "
                       "to the requesting client; configuration cannot stop code that cannot be read from signalling "
                       "through the machine's physical behaviour (interrupt bursts, virtio interrupts, memory use, power "
                       "and frequency, cache and memory-bandwidth contention), and nothing in this record closes those "
                       "channels; what the modules put in the reply cannot be reviewed")
_V14_BUSY = "whether the machine is busy or idle inside a reply interval, and a queue-full"
_V14_SURVEY_BUSY = ("how long the machine is busy inside a survey's interval roughly follows how many sub-searches it ran; "
                    "that the rest fits is a first-boot measurement")
assert _V14_BUSY in TDX_V14_METADATA and _V14_SURVEY_BUSY in TDX_V14_METADATA
TDX_V15_METADATA = TDX_V14_METADATA.replace(_V14_BUSY, "and a queue-full").replace(
    _V14_SURVEY_BUSY,
    "as configured (idle=poll, which this image check requires of v15), the guest does not halt its processors when "
    "idle; in InferRoute's own test of the v15 release image, not part of this record, Google's per-minute "
    "processor-utilisation figure read about 100 % whether the machine was idle or working; finer signals (interrupt "
    "bursts as each request's helper starts and ends, virtio interrupts, memory use, power and frequency, cache and "
    "memory contention) are not covered and may still show how long it worked, or more; that the engine's share fits "
    "its interval is a first-boot measurement")
assert "busy or idle inside a reply" not in TDX_V15_METADATA and "idle=poll" in TDX_V15_METADATA

# v16 (9 Nov 2026, design A): the ranking modules are PUBLISHED (open_rank) and the image holds no closed
# engine file. Used ONLY when the image check established both (tdx_open_engine): the D1 closed row PASSED with "no
# closed engine file" and the D7 parent row PASSED naming open_rank as the engine. What is still open is said: the
# amount of work and the parts of the index read depend on the query (the fixed-shape variant is not in this image).
TDX_V16_RANKER_SEES = ("the ranking modules are published (open_rank) and the image holds no engine "
                       "file of unpublished source; inside the per-request child they receive each query in plain "
                       "text from the published front; as published and configured (not as observed running), their "
                       "process has no network, no writable storage and a fresh start per request, and their answer is "
                       "cut to a published shape, padded to one size, held to a fixed interval and sealed to the "
                       "requesting client; how much work they do and which parts of the index they read still depend "
                       "on the query, and nothing in this record closes what that shows through the machine's physical "
                       "behaviour (interrupt bursts, virtio interrupts, memory use, power and frequency, cache and "
                       "memory-bandwidth "
                       "contention) to someone watching the hardware; what they put in the reply follows from their "
                       "published source applied to the fetched index and ranking models (InferRoute's private data, "
                       "pinned by hash, not published), and was not observed; this record does not show that anyone "
                       "outside InferRoute has read that source")

# v17 (10 Nov 2026): the published engine pads each stage to a fixed amount of work per request (open_rank/shape.py).
# Used ONLY when the image check PASSED "D7. the engine does a fixed amount of work per request" on a v17 image whose
# engine is also established as published (tdx_open_engine). What stays open is said: which rows and pages are read,
# per-item sizes, overflow above the budgets, and the survey's leg count (the client's own choice).
TDX_V17_RANKER_SEES = ("the ranking modules are published (open_rank) and the image holds no engine file of unpublished "
                       "source; inside the per-request child they receive each query in plain text from the published "
                       "front; as published and configured (not as observed running), their process has no network, no "
                       "writable storage and a fresh start per request, their answer is cut to a published shape, padded "
                       "to one size, held to a fixed interval and sealed to the requesting client, and most stages of "
                       "their work are padded to a fixed count of work units per search, whatever the query (the vectors "
                       "exactly reranked after the index scan, the stage-1 rows, graph edges up to a published budget, "
                       "citing documents' vectors gathered up to a published budget, every model evaluation, the claim "
                       "reads and the text reads); the two budgets are in the published source, the other counts are set "
                       "by the index's hash-pinned parameters, which are not published; this record's check confirms only "
                       "that the published switch is on and the two budgets are fixed in code, and that each stage uses it "
                       "rests on the published source and InferRoute's own tests; the request's own settings still change "
                       "the work: the number of results asked for, any marks, whether the Asian list is asked for, and a "
                       "survey's number of legs; still not fixed: encoding the query (its work grows with the query's "
                       "length, up to 256 tokens), the index scan that finds the candidates (it reads the 512 nearest "
                       "lists, whose lengths depend on the query), which rows and pages of the index a search reads, the "
                       "size of each item read (neighbour lists, claim and abstract lengths, the words matched), and the "
                       "work above a budget, which stays visible; the counts are fixed, the time is not: how long a search "
                       "works still varies with what was searched, and it is the fixed reply interval, not this padding, "
                       "that is meant to hide that duration from the network; nothing in this record closes what all this "
                       "shows through the machine's physical behaviour (timing, memory and cache access patterns, power and "
                       "frequency, interrupts) to someone watching the hardware; what they put in the reply follows from "
                       "their published source applied to the fetched index and ranking models (InferRoute's private data, "
                       "pinned by hash, not published), and was not observed; this record does not show that anyone "
                       "outside InferRoute has read that source")


TDX_FIXED_SHAPE_IMAGES = ("ir-sealed-search-tdx-v17", "ir-sealed-search-tdx-v18", "ir-sealed-search-tdx-v19",
                        "ir-sealed-search-tdx-v20")
_FIXED_SHAPE = "D7b. the engine's fixed-shape switch is on and its budgets are fixed in code"
TDX_OPEN_ENGINE_IMAGES = ("ir-sealed-search-tdx-v16", "ir-sealed-search-tdx-v17", "ir-sealed-search-tdx-v18",
                          "ir-sealed-search-tdx-v19",
                        "ir-sealed-search-tdx-v20")
# The images whose pin row the checker judges by the v16 rules (the pin sees the whole root). The checker marks a row
# judged by the v15-era rules with TDX_V15_RULES_PREFIX; such a row never licenses the pin clause.
TDX_PIN_SEES_ROOT_IMAGES = ("ir-sealed-search-tdx-v16", "ir-sealed-search-tdx-v17", "ir-sealed-search-tdx-v18",
                            "ir-sealed-search-tdx-v19",
                        "ir-sealed-search-tdx-v20")
TDX_V15_RULES_PREFIX = "v15 rules: "
_D4_PIN = "D4. pin unit properties"
# A clause that needs a fact as well as its rows: printed only when every row PASSED and the fact is true.
CLAUSE_FACTS: Dict[str, str] = {TDX_PIN_CLAUSE: "pin_sees_root"}


def _pin_sees_root(name: Optional[str], details: Dict[str, str]) -> bool:
    """True only when THIS image check judged the pin row by the v16 rules and it PASSED: a v16 image, the row PASSED,
    and its detail is not marked as judged by the v15-era rules."""
    return (name in TDX_PIN_SEES_ROOT_IMAGES and _D4_PIN in details
            and not details[_D4_PIN].startswith(TDX_V15_RULES_PREFIX))


def _licensed(rows: Tuple[str, ...], words: str, passed: Any, facts: Optional[Dict[str, Any]]) -> bool:
    return all(r in passed for r in rows) and all((facts or {}).get(f) for f in
                                                   ([CLAUSE_FACTS[words]] if words in CLAUSE_FACTS else []))


_D1_CLOSED, _D7_PARENT = "D1. closed engine files match their published hashes", "D7. the warm parent imports no closed module"
_D1_PUBLISHED = "D1. published files equal the source"


def _open_engine_rows(name: Optional[str], details: Dict[str, str]) -> bool:
    """True only when THIS image check established that the engine is published: a v16 image, the D1 closed row
    PASSED saying no closed engine file is in the image, and the D7 parent row PASSED naming open_rank as the engine
    (the checker names it so only for a child that reaches open_rank, no closed module and no dynamic import)."""
    return (name in TDX_OPEN_ENGINE_IMAGES and _D1_PUBLISHED in details
            and details.get(_D1_CLOSED, "").startswith("no closed engine file")
            and "open_rank, published) is imported by tdx_child" in details.get(_D7_PARENT, ""))


def tdx_open_engine(facts: Optional[Dict[str, Any]]) -> bool:
    return bool((facts or {}).get("open_engine"))


# Sentences written for a closed ranker, as they read when the image check established a published engine. Each OLD
# text must occur in this module (asserted below), so an edit to a sentence cannot leave its v16 form silently unused.
V16_OPEN_ENGINE_WORDS: Tuple[Tuple[str, str], ...] = (
    ("the files under /opt/ir/app equal the published commit, except that the ranking modules' source is not "
     "published and those files are matched by hash only",
     "the files under /opt/ir/app equal the published commit, the ranking modules included, and no engine file of "
     "unpublished source is there"),
    ("imports no unpublished code, statically or dynamically, among the published files under /opt/ir/app: the "
     "ranking modules are loaded only",
     "imports no ranking module, statically or dynamically, among the published files under /opt/ir/app: the "
     "ranking modules are loaded only"),
    ("before any closed code runs", "before any ranking code runs"),
    ("idle=poll, which this image check requires of v15", "idle=poll, which this image check requires of this image"),
    ("InferRoute reports that, on its own test,", "InferRoute reports that, on its own test of an earlier image (v15, not this one),"),
    ("reaches no unpublished module by import", "reaches no ranking module by import"),
    ("the closed code's answer is cut to a published shape", "the ranking code's answer is cut to a published shape"),
    ("what the ranking modules open inside the child is not checked",
     "what the ranking modules open inside the child is not checked by this record (their source is published and "
     "can be read for it)"),
    ("its ranking part is secret (its exact version is pinned, but you cannot read it); and",
     "its ranking part is published too (anyone can read its source; the index and the ranking models it works "
     "with are InferRoute's own data, pinned to an exact version but not published, so what it ranks first does not "
     "follow from the source alone); and"),
    ("As published, the secret ranking part is loaded only", "As published, the ranking part is loaded only"),
    ("never loads the secret part at all.", "never loads the ranking part at all."),
    ("what they showed; (b) whether your own expert may inspect the secret ranking part; (c) for a record whose "
     "program someone outside InferRoute has rebuilt. None of these changes this record; (b) and (c) are changes your "
     "provider could make for future searches",
     "what they showed; (b) for a record whose program someone outside InferRoute has rebuilt from the published "
     "source (the ranking code is published now, so reading it needs no agreement; whether the build reproduces is "
     "InferRoute's own claim, untested outside). None of these changes this record; (b) is a change your provider "
     "could make for future searches"),
    ("ask for a record whose program someone outside InferRoute has rebuilt and confirmed, and ask whether your "
     "own expert can inspect the secret ranking part (this verifier cannot show either; your provider would have to, "
     "and the other gaps stay open)",
     "ask for a record whose program someone outside InferRoute has rebuilt and confirmed (the source, ranking code "
     "included, is published; whether it rebuilds to this image is InferRoute's own claim, and this verifier cannot "
     "show that anyone has tried; your provider would have to, and the other gaps stay open)"),
)


def open_engine_words(text: str, facts: Optional[Dict[str, Any]]) -> str:
    """The text as it reads for this image: unchanged unless the image check established a published engine."""
    if not tdx_open_engine(facts):
        return text
    for old, new in V16_OPEN_ENGINE_WORDS:
        text = text.replace(old, new)
    return text


def tdx_image_facts(image_report: Any) -> Optional[Dict[str, Any]]:
    """What the posture checker established for THIS image: its version, read off the checked command line, and the
    names of the rows that PASSED. None when no image was checked. The wording functions key on this, never on a
    version number alone."""
    if image_report is None:
        return None
    cmdline = str((getattr(image_report, "values", None) or {}).get("cmdline") or "")
    m = re.search(r"inferroute\.image=(ir-sealed-search-tdx-v\d+)", cmdline)
    name = m.group(1) if m else None
    passed = {n for s, n, _d in getattr(image_report, "rows", []) if s == "PASS"}
    details = {n: str(d) for s, n, d in getattr(image_report, "rows", []) if s == "PASS"}
    skipped = {n for s, n, _d in getattr(image_report, "rows", []) if s == "SKIP"}
    rnp = getattr(image_report, "required_not_passed", None)
    required_not_passed = set(rnp()) if callable(rnp) else set()
    values = getattr(image_report, "values", None) or {}
    slot, waiting, budget = values.get("reply_slot_seconds"), values.get("max_waiting"), values.get("engine_budget_seconds")
    sslot, sbudget = values.get("survey_slot_seconds"), values.get("survey_budget_seconds")
    num = lambda v: f"{float(v):g}" if isinstance(v, (int, float)) else "the configured number of"   # noqa: E731
    return {"image": name, "v14": name in TDX_V14_FAMILY, "idle_poll": name in TDX_IDLE_POLL_IMAGES
            and "idle=poll" in cmdline.split(), "passed": passed, "skipped": skipped,
            "required_not_passed": required_not_passed,
            "open_engine": _open_engine_rows(name, details), "pin_sees_root": _pin_sees_root(name, details),
            "fixed_shape": name in TDX_FIXED_SHAPE_IMAGES and _FIXED_SHAPE in details and _open_engine_rows(name, details),
            "slot": num(slot), "budget": num(budget), "survey_slot": num(sslot), "survey_budget": num(sbudget),
            "waiting": str(waiting) if isinstance(waiting, int) else "the configured number of"}


_NUMBERS = ("slot", "budget", "waiting", "survey_slot", "survey_budget")


def _numbers(facts: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """The image's own numbers for a clause's placeholders; an unknown one reads "the configured number of"."""
    f = facts or {}
    return {k: f.get(k, "the configured number of") for k in _NUMBERS}


def tdx_root_tree_is_the_only_gap(facts: Optional[Dict[str, Any]]) -> bool:
    """True when the one required image row that did not PASS is the root-tree provenance row: the tree was supplied
    with --tdx-root-tree, so the reader has nothing to supply; a run that opens root.img itself is what is needed."""
    return bool(facts) and facts.get("required_not_passed") == {TDX_ROOT_TREE_ROW}


def format_blocker(text: str, facts: Optional[Dict[str, Any]]) -> str:
    """A gap that names the image's own numbers ({slot}, {budget}, {waiting}, {survey_slot}, {survey_budget}) formatted from the checker's facts; any
    other text returned as is (no other gap carries braces)."""
    if not any("{" + k + "}" in text for k in _NUMBERS):
        return open_engine_words(text, facts)
    return open_engine_words(text.format(**_numbers(facts)), facts)


def tdx_image_is_v14(facts: Optional[Dict[str, Any]]) -> bool:
    """Whether the checker identified THIS image as v14 (its checked command line names it). Each v14 claim then
    rests on its own row: a clause or plain sentence whose row did not pass is not printed."""
    return bool(facts) and bool(facts.get("v14"))


# The plain level-1 answer for a v14 image, sentence by sentence, each keyed to the rows that establish it.
PLAIN_ANSWER_TDX_V14_HEAD = (
    "Everything below is about which program the search machine started with. None of it is about what happened to "
    "your text: on that question this record says only that it records which machine and which program image ran "
    "your search, not whether anyone read your text. What it adds: the "
    "program the machine started is exactly the one InferRoute published. Inside it, the search program's own code "
    "matches the code InferRoute publishes; its ranking part is secret (its exact version is pinned, but you cannot "
    "read it); and the operating system was compared only with InferRoute's own published copy, not with anything "
    "independent.")
PLAIN_ANSWER_TDX_V14_PARTS: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("D7. the warm parent imports no closed module", "D7. no memory outlives a request", "D7. one engine process per request"),
     "As published, the secret ranking part is loaded only inside a short-lived helper process started for one search, "
     "which inherits the shut-off its parent installed before any search — no network, no memory it could share with "
     "another process, no place to write — drops every connection but its own, then answers that one search and ends; "
     "the long-running part of the search program never loads the secret part at all."),
    (("D7. one reply size and two reply slots",),
     "As published, every reply to a request the machine accepts is the same size and is held until a fixed interval "
     "has passed since the machine took it up: {survey_slot} seconds in this image for a request that says it is a "
     "survey, {slot} seconds for any other, so, as configured, no reply is released before then; the length of the "
     "hold shows whether a request said it was a survey, though not what it was about, while time spent queued behind "
     "earlier requests, and how long the machine is busy inside the hold (for a survey, roughly how many sub-searches "
     "it ran), can also be seen (whether a reply never takes longer is a first-start check, not part of this record); "
     "a search the "
     "machine turns away at once (one it could not read, or one arriving while {waiting} are already queued or being "
     "answered) is "
     "padded to the same size but is visibly quicker."),
    (("D7. one quote per boot", "D4. quote helper properties"),
     "The program is written to take the chip's signed measurement of what it loaded once per start (a measurement, "
     "not an endorsement)."),
    (("D7. offer served from immutable bytes",),
     "The program is written to fix its public description of itself then."),
)
PLAIN_ANSWER_TDX_V14_TAIL = ("All of this is InferRoute checking its own work against its own published list: nobody "
                             "outside InferRoute has confirmed it.")


def plain_answer_tdx_v14(facts: Optional[Dict[str, Any]]) -> str:
    passed = (facts or {}).get("passed", set())
    slot = (facts or {}).get("slot", "the configured number of")
    waiting = (facts or {}).get("waiting", "the configured number of")
    budget = (facts or {}).get("budget", "the configured number of")
    parts = [words.format(**_numbers(facts)) for rows, words in PLAIN_ANSWER_TDX_V14_PARTS if _licensed(rows, words, passed, facts)]
    return open_engine_words(" ".join([PLAIN_ANSWER_TDX_V14_HEAD] + parts + [PLAIN_ANSWER_TDX_V14_TAIL]), facts)


def tdx_image_statement(facts: Optional[Dict[str, Any]]) -> str:
    """The level-1 image sentence: v13's for a v13 image; for a v14 image, the head, then each v14 clause whose row
    PASSED (a clause whose row did not pass is not printed), then the tail."""
    if not facts or not facts.get("v14"):
        return STATEMENT_TDX_IMAGE_CHECKED
    passed = facts.get("passed", set())
    slot, waiting = facts.get("slot", "the configured number of"), facts.get("waiting", "the configured number of")
    budget = facts.get("budget", "the configured number of")
    head = [words for rows, words in TDX_V14_HEAD_CLAUSES if _licensed(rows, words, passed, facts)]
    body = [words.format(**_numbers(facts)) for rows, words in TDX_V14_CLAUSES if _licensed(rows, words, passed, facts)]
    numbered = "; ".join(f"({i}) {w}" for i, w in enumerate(body, 1))
    version = (str(facts.get("image") or "").rsplit("-", 1)[-1] or "v14") if facts else "v14"
    return open_engine_words(TDX_INTRO_TEMPLATE.format(version=version) + (" " + "; ".join(head) + "." if head else "")
                             + (" As configured: " + numbered + "." if body else "") + " " + TDX_V14_TAIL, facts)

PLAIN_BLOCKER_WORDS: Tuple[Tuple[str, str], ...] = (
    (TDX_RANKER_CLOSED,
     "the ranking part of the program is secret: its exact version is pinned, but you cannot read it, so what it "
     "does with your search cannot be checked"),
    (TDX_RUNS_PRIVILEGED,
     "the search program runs with full control inside the machine"),
    (TDX_TRUSTED_BASE,
     "the Intel and Google hardware and firmware the machine runs on, and the operating system's own network "
     "program, are taken on their makers' word"),
    (TDX_METADATA,
     "those who carry the traffic (InferRoute's relay, Google, your network provider) can still see when, how "
     "often and from where you searched, and roughly how large your searches were"),
    (TDX_KEYS_RETENTION,
     "this record does not say who holds the keys that could unseal your text or sign these statements, or "
     "whether the program kept a copy of your text"),
    (TDX_PARTIES,
     "the physical machine is Google's and the virtual machine on it is InferRoute's; this record does not show "
     "what either could see, and the reference it was checked against is InferRoute's own"),
    (TDX_PRESEAL,
     "the program shuts its network only after downloading its index and running its secret ranking part with the "
     "network open and full control of the machine, so that part was not locked in when it ran"),
    (TDX_V14_RANKER_SEES,
     "your search is decrypted by the published part of the program and handed in plain text to the secret ranking "
     "part, which decides what goes into the reply sent back to you, within a published shape that the open part "
     "trims it to; its exact version is pinned, but you cannot read it, so what it does inside that reply cannot be "
     "checked"),
    (TDX_V15_RANKER_SEES,
     "your search is decrypted by the published part of the program and handed in plain text to the secret ranking "
     "part; the program as published keeps that part's own channels shut — no network, nowhere to save, a fresh "
     "start each time, and a reply trimmed, padded and timed the same way, sealed to you — but that describes the "
     "program's settings, not a watched run; and because nobody outside can read the secret part, nothing here rules "
     "out it signalling through the machine's physical activity (power use, memory use, small bursts of work) to "
     "someone watching the hardware, such as Google; which results it puts in your reply cannot be checked"),
    (TDX_V16_RANKER_SEES,
     "your search is decrypted inside the machine and handed, in plain text, to ranking code InferRoute publishes, "
     "which anyone can read (what it ranks with — the index and the ranking models — is InferRoute's private data, "
     "not published); the program as "
     "published keeps the ranking step's own channels shut — no network, nowhere to save, a fresh start each time, "
     "and a reply trimmed, padded and timed the same way, sealed to you — but that describes the program's settings, "
     "not a watched run; how much work the ranking does and which parts of the index it reads still depend on your "
     "search, so someone watching the hardware closely, such as Google, may learn something about it from the "
     "machine's physical activity (power use, memory use, small bursts of work); this record does not close that"),
    (TDX_V17_RANKER_SEES,
     "your search is decrypted inside the machine and handed, in plain text, to ranking code InferRoute publishes, "
     "which anyone can read (what it ranks with — the index and the ranking models — is InferRoute's private data, "
     "not published); the program as published keeps the ranking step's own channels shut — no network, nowhere to "
     "save, a fresh start each time, and a reply trimmed, padded and timed the same way, sealed to you — and pads most "
     "of a search's steps to the same number of steps whatever you searched for — but not all: the first lookup in the "
     "index, reading your text, the size of what each step reads, and any work past a fixed limit still depend on your "
     "search, so a search can still take more or less time depending on what you searched for (the reply itself is "
     "held to a fixed time); asking for more results, marks, the Asian list or more survey parts also does more work; "
     "that describes the program as published, not a watched run, and someone watching the hardware very closely, such "
     "as Google, may learn something about your search from the machine's timing, memory and cache activity and power "
     "use; this record does not close that"),
    (TDX_V15_METADATA,
     "those who carry the traffic (InferRoute's relay, Google, your network provider) can still see when, how often "
     "and from where you searched, and roughly how large what you sent was (your app rounds it up to a size class, so "
     "a long disclosure is visibly larger; this record does not check that rounding); as published, every accepted "
     "reply is the same size and is held back until a fixed interval has passed since the machine took it up, after "
     "any requests ahead of it — a longer one for a request that says it is a survey than for any other, so they can "
     "tell those from the rest by the timing, though not what they were about (whether a reply ever takes longer is a "
     "first-start check, not part of this record); InferRoute reports that, on its own test, Google's minute-by-minute "
     "processor figure looked the same whether the machine was working or not; this record does not check that, and "
     "Google or anyone watching the hardware more finely may still tell roughly how long it worked; and a request "
     "turned away at once (unreadable, or arriving while the queue is full) can be seen to have been turned away"),
    (TDX_V14_METADATA,
     "those who carry the traffic (InferRoute's relay, Google, your network provider) can still see when, how often "
     "and from where you searched, and roughly how large what you sent was (your app rounds it up to a size class, so "
     "a long disclosure is visibly larger; this record does not check that rounding); as published, every accepted "
     "reply is the same size and is held back until a fixed interval has passed since the machine took it up, after "
     "any requests ahead of it — a longer one for a request that says it is a survey than for any other, so they can "
     "tell those from the rest by the timing, though not what they were about (whether a reply ever takes longer is a "
     "first-start check, not part of this record) — but whether the machine was busy inside that interval can be "
     "observed, and a request turned "
     "away at once (unreadable, or arriving while the queue is full) can be seen to have been turned away"),
    (TDX_V14_TRUST_BOUNDARY,
     "the ready-made software libraries both parts of the program use, to decrypt and to search, are pinned to exact "
     "versions; the search part is written to read exactly four index files before any search, through those "
     "libraries' own readers, and to refuse an encoder folder holding a file of a kind that can carry a program "
     "(such as .bin, .pt, .pkl or .py) or naming a module from outside the expected library; "
     "a flaw in one of those libraries is outside "
     "what this record can show"),
    (TDX_V14_TRUSTED_BASE,
     "the Intel and Google hardware and firmware the machine runs on, the Linux kernel inside the program image "
     "(trusted for what it does; only its identity is checked), "
     "and the operating system's own network program are trusted here without being checked; "
     "nothing from Intel or Google in this record speaks to this program: their documents vouch for the chip and the "
     "firmware"),
    (TDX_V14_FIRST_BOOT,
     "InferRoute publishes, with the program's source, a list of checks to make when a machine first starts from "
     "this program image (its FIRST-BOOT list); their results are not part of this record, and this record does not "
     "say whether they were run. Ask InferRoute whether it has run them on a machine started from this image, and "
     "what they showed"),
    (TDX_OWN_KEY,
     "which program counts as InferRoute's rests on InferRoute's own signature, and nobody outside InferRoute "
     "has rebuilt it"),
    (TDX_LEVEL1_NOT_ESTABLISHED,
     "this record does not cover how your computer sealed your text, or your conversation with the AI "
     "assistant"),
    (TDX_NOT_ESTABLISHED,
     "this verifier did not establish encryption before sending, who held the keys, or whether the "
     "program disclosed or retained your text"),
    (TDX_IMAGE_NOT_SUPPLIED,
     "the published program image was not given to this run, so nothing below is about what the image permits; ask "
     "InferRoute for the published image (uki.efi, root.img, verity.img) and the source commit the image names, and run "
     "this verifier again with --tdx-image and --tdx-source: the longer statement then rests on that check"),
    (TDX_IMAGE_INCOMPLETE,
     "the published program image was supplied but the check could not be completed: something it needed was missing "
     "(see the image rows above for which: the image's artefact files (uki.efi, root.img, verity.img), the source "
     "commit it names, or a tool), or a supplied file could not be read as what it should be (obtain a fresh copy; if "
     "a fresh copy reads the same way, the supplied file is not the published artefact, which is a finding); supply it "
     "and run this verifier again"),
    (TDX_IMAGE_FAILED,
     "the published image was checked and a required check found a difference (see the image rows above): the longer "
     "statement is not licensed, and this is a finding, not an omission"),
    (TDX_IMAGE_UNAUTHENTICATED,
     "the published program image was supplied and passed every required check, but the reference file that names it "
     "as the image these searches measured was not checked against a key you supplied, so the longer statement is "
     "not licensed; run this verifier again with --reference-key and the key you obtained from InferRoute"),
    (TDX_IMAGE_UNASSESSED,
     "this verifier checked which program image the machine started, but not what that image lets "
     "whoever runs the machine see (anything it wrote to the machine's console, for example) or where it "
     "can send data; this record cannot tell whether anyone looked or anything was sent, or whether your text "
     "was involved"),
    (TDX_NO_SOURCE,
     "this run was not given the program's source code, so whether the image was built from it was not checked; "
     "supply it with --tdx-source"),
    ("the policy does not satisfy: policy denies host access to the enclave's stdio",
     "the checked settings do not establish that operator access to the program's input and output "
     "streams was disabled; this does not show that anyone accessed them or that they contained your text"),
    ("the policy has unresolved external fragments/imports, so the permission rows may "
     "omit effective rules — resolve and verify every dependency",
     "this verifier could not establish the complete rules because policy dependencies remain unresolved"),
    ("a contemporaneous configured firmware floor was not established as passing for every archived operation",
     "no firmware floor shown to be active at the time of every saved search was checked and passed"),
    ("the policy references external dependencies that are identified and disclosed",
     "the platform's own dependencies are named and disclosed here, but the permission rows cover "
     "only the containers in this document, so those rows are not the whole of what was in force"),
    ("certificate revocation was not checked successfully (pass --check-revocation)",
     "a successful certificate-withdrawal check was not established for every relevant signing chain; "
     "this does not mean a certificate was withdrawn"),
    ("the reference does not name a source for the image; source-to-image verification is absent",
     "the supplied reference does not name the program's source, and this verifier did not verify "
     "a match between source code and the recorded program"),
    ("image_source is only a reference field; availability, a reproducible build and its "
     "binding to the measured image were not verified",
     "the supplied reference names source code, but this verifier did not check its availability "
     "or verify a build matching the recorded program"),
    ("platform containers supplied by the cloud provider are part of the effective policy and are "
     "not ours to constrain",
     "most of what runs on that machine is not ours: the cloud platform supplies further containers "
     "alongside the program, and they run with elevated privileges inside the same protected machine "
     "as your search. This record identifies them; it cannot constrain them, and the checks above "
     "cover only our own containers"),
    ("client-side sealing, exclusive key custody, runtime egress/retention and application "
     "non-disclosure were not established; closing the configuration gaps alone is insufficient",
     "this verifier did not establish encryption before sending, who held the keys, or whether the "
     "program disclosed or retained your text; fixing the listed settings alone does not establish privacy"),
)


def plain_blockers(blockers: List[str]) -> List[str]:
    """Translate exact known reasons; preserve unknown reasons verbatim, including their scope.

    Substring matches can swallow a new qualifier or a different failure using familiar words.
    Exact matches deliberately fall back when the technical reason changes. These are verification
    gaps, not a count of disclosure paths or a statement that a disclosure happened.
    """
    out: List[str] = []
    translations = dict(PLAIN_BLOCKER_WORDS)
    for blocker in dict.fromkeys(blockers):
        tail = re.sub(r"^policy [A-Za-z0-9]+: ", "", blocker, count=1)
        words = translations.get(tail)
        reason = words if words is not None else f"a verification gap, in its original words: {blocker}"
        if reason not in out:
            out.append(reason)
    return out


def plain_statement(reach: int) -> Optional[Tuple[str, str]]:
    """One sentence and its caveat for this reach level, or None if no sentence is written for it."""
    pair = PLAIN_BY_REACH.get(reach)
    if pair is None:
        return None
    for phrase in PLAIN_FORBIDDEN:
        if any(phrase in part.lower() for part in pair):
            raise AssertionError(f"plain statement for reach {reach} contains an overclaim: {phrase!r}")
    return pair


# The reader arrives with ONE question -- could anyone have read my text -- and five rounds of testing
# on non-technical readers said the old block never addressed it. They left less confident, could repeat
# nothing, and said they would phone the professional who ran it to ask. So the block answers it first.
#
# Every round also caught a different word borrowing warmth it had not earned: "sealed", then "honest",
# then "we would rather say so plainly", then "honest" again. Removing one grew another somewhere else.
# That pull is why this text is measured on readers rather than reviewed by me.
PLAIN_ANSWER: Dict[int, str] = {
    # NOT "this record did not check out": level -1 covers evidence that could not be ESTABLISHED as
    # well as evidence that failed, and calling an intact record corrupt is its own false statement.
    # Codex's test_unestablished_coverage_does_not_call_an_intact_record_corrupt caught this.
    -1: "This record cannot answer that question. The details above say which evidence is missing, "
        "failed, or outside what this program checks.",
    0: "This record cannot tell you whether your text stayed private: it records what was permitted, "
       "not whether anyone read your text, so on that question it says nothing.",
    1: "This record cannot tell you whether your text stayed private: it records what was permitted, "
       "not whether anyone read your text, so on that question it says nothing \u2014 though the policy "
       "document records what each of the controls on the containers your provider controls was set to.",
}

# The AMD answer says the record "records what was permitted". A TDX record does not: it records WHICH image
# and machine ran, and nothing about what that image permits (see TDX_IMAGE_UNASSESSED). Saying "permitted"
# here would describe a document this record does not hold.
PLAIN_ANSWER_TDX: Dict[int, str] = {
    -1: PLAIN_ANSWER[-1],
    0: "This record cannot tell you whether your text stayed private: it records which machine and which "
       "program image ran your search, not whether anyone read your text, so on that question it says nothing.",
    1: "Everything below is about which program the search machine started with. None of it is about what "
       "happened to your text, and on that question this record says no more than the shorter version does. What it "
       "adds: the program the machine started is exactly the one InferRoute published. Inside it, the search "
       "program's own code matches the code InferRoute publishes; its ranking part is secret (its exact version is "
       "pinned, but you cannot read it); and the operating system was compared only with InferRoute's own published "
       "copy, not with anything independent. As published, the machine shuts its network to the search program "
       "before the search engine, secret part included, is even loaded, and the search program runs with no special "
       "powers: from then on it can send nothing except replies to searches. All of this is InferRoute checking its "
       "own work against its own published list: nobody outside InferRoute has confirmed it.",
}
PLAIN_TDX_HEADLINE_1 = ("The saved search statements have valid signatures linked to hardware evidence from an Intel "
                        "TDX machine, and the image that machine started from was checked against the files "
                        "InferRoute publishes \u2014 which establishes what that image contained when it started, not "
                        "how it was made and not what happened while it ran.")

PLAIN_CANNOT_SEE = ("Any such list can only hold things this check looks at. There is no complete "
                    "list of what it cannot see; the following are examples, not all of it. It never "
                    "sees how long your search took and how large it was, which someone outside the "
                    "machine can observe; what was left in the machine's memory afterwards; what the "
                    "layer underneath the protected machine could do; or what the program did with "
                    "your text once it had it.")

# Said once, plainly, so the reader is not left to infer it from a list that happens to be short today.
PLAIN_NARROWER = ("What it does show is narrower than it may sound. The search ran on the "
                  "machine this record describes, and the record has not been altered since. That "
                  "is a fact about the record. It is not a fact about whether your text stayed private.")

# NOTE: PLAIN_ASK / PLAIN_ASK_TRIGGER / PLAIN_WHAT_IT_BUYS lived here and were referenced NOWHERE --
# each appeared exactly once, at its own definition. PLAIN_ASK was a near-duplicate of the LIVE
# PLAIN_ASKS[0] below, carrying older stdio wording: precisely the string a future editor would correct
# instead of the one a client reads. Deleted 2026-09-29 rather than left as a twin.

# A reader given only what is MISSING has nothing to say to anyone. Tested: with the stdio gap closed
# the ask disappeared and the same reader who had four actions was left with none — "it feels like
# being told after surgery which instruments weren't sterilised", and they called the shorter version
# WORSE. Two things follow, and both are theirs rather than mine.
#
# First: when a control IS closed, say so. The block only ever reported gaps, so a fixed setting showed
# up as silence. "If the setting was fixed, tell me that — it's the only good news the report could
# have carried." These are scoped deliberately: a closed control is one specific way in shut, never a
# statement that the text stayed private.
# SHORT AND PARALLEL, because this is the sentence a reader stops at. A non-technical tester read the
# previous version -- one sentence carrying three nested relative clauses -- and said "my eyes slid off
# it... I jumped ahead looking for a plain verdict", skipping the paragraph that follows and does the
# real work. Each phrase is now a clause with one subject and one verb.
PLAIN_CLOSED_WORDS: Tuple[Tuple[str, str], ...] = (
    # PERMISSION, not capability. "cannot watch" states a fact about the world; the evidence is a flag
    # in a document. The carrier sentence already frames these with "the policy document records this:"
    # and closes with "not a record of what happened", but this file's own doctrine is that the
    # neutraliser belongs AGAINST the clause, because a reader who stops midway never reaches it.
    # NOT "may not": English reads that as permission OR as "perhaps they do not", and the epistemic
    # sense is vaguer than the overclaim it replaced. "is not permitted to" is unambiguous and is
    # lexically parallel with the "lets"/"permits" verbs in the second half of the same paragraph.
    # The stdio phrase must keep naming THE PROGRAM: the nearest noun is the machine, and the flag is
    # about the container's own streams. (Audit + adversarial review, 2026-09-29.)
    ("allow_stdio_access",
     "whoever runs the machine is not permitted to watch the program's input or output"),
    ("allow_elevated",
     "the program is not permitted to run with raised powers"),
    ("allow_runtime_logging",
     "whoever runs the machine is not permitted to log what happened"),
    # At reach 1 all five CONFIDENTIALITY_POSTURE controls are required true. These two were verified
    # and printed in the technical rows but never said in plain words, leaving the reader less
    # confident than the evidence warrants and unable to repeat two facts this record establishes.
    ("allow_dump_stacks",
     "whoever runs the machine is not permitted to take a dump of the program's memory"),
    # allow_unencrypted_scratch is DELIBERATELY absent, and must stay absent. SEV-SNP encrypts
    # against the HOST, but the platform's own containers share the key domain -- so telling a reader
    # that scratch is encrypted reassures them about precisely the vector that is open. Pinned by
    # test_no_reassurance_about_encryption_of_working_storage. An independent audit on 2026-09-29
    # proposed adding it; it could not see that test, and the omission is a ruling, not an oversight.
)

# Second: always leave the reader a next step, even when it is "nothing, this time". Ordered by what a
# provider can actually act on, so the ask moves to the next open gap instead of vanishing with the
# first one closed.
PLAIN_ASKS: Tuple[Tuple[str, str], ...] = (
    # Level 0, by the state of the image check (first: at level 0 the standing gaps below are also listed, and
    # their level-1 asks must not take precedence over the one thing the reader can do about the image).
    (TDX_IMAGE_NOT_SUPPLIED,
     "ask InferRoute for the published image (uki.efi, root.img, verity.img) and the source commit it names, and run "
     "this verifier again with --tdx-image and --tdx-source"),
    (TDX_IMAGE_INCOMPLETE,
     "supply what the image rows above name as missing (the image's artefact files (uki.efi, root.img, verity.img), the "
     "source commit it names, or a tool) — or, for a supplied file that could not be read as what it should be, obtain "
     "a fresh copy (if a fresh copy reads the same way, the supplied file is not the published artefact, which is a "
     "finding) — and run this verifier again with --tdx-image and --tdx-source"),
    (TDX_IMAGE_FAILED,
     "read the image rows above for the row that found a difference and put it to InferRoute; a record from a machine "
     "started from an image that passes every required row is what would license the longer statement"),
    (TDX_IMAGE_UNAUTHENTICATED,
     "run this verifier again with --reference-key and the key you obtained from InferRoute (the same --tdx-image and "
     "--tdx-source; the image check itself needs nothing more)"),
    # Level 1, image v14: what a reader can ask for that this record does not hold.
    (TDX_V14_FIRST_BOOT,
     "ask (a) whether InferRoute has run its published FIRST-BOOT checks on a machine started from this image, and "
     "what they showed; (b) whether your own expert may inspect the secret ranking part; (c) for a record whose "
     "program someone outside InferRoute has rebuilt. None of these changes this record; (b) and (c) are changes your "
     "provider could make for future searches"),
    # Level 1 (image checked). Naive reader, 2 Nov: level 1 had lost the one thing a reader can act on.
    (TDX_OWN_KEY,
     "ask for a record whose program someone outside InferRoute has rebuilt and confirmed, and ask whether your "
     "own expert can inspect the secret ranking part (this verifier cannot show either; your provider would have to, "
     "and the other gaps stay open)"),
    ("the Intel TDX image's own permissions were not assessed",
     "ask for a record made with a program image that sends nothing from your search anywhere except the "
     "results back to you, and writes nothing where whoever runs the machine can read it, such as the "
     "machine's console (this verifier does not itself check that, so your provider would have to show "
     "it another way, and the other gaps stay open)"),
    ("policy denies host access to the enclave's stdio",
     "of the gaps listed above, the one your provider can most readily change is the setting "
     "that lets whoever runs the machine watch what goes into the program and what comes out; "
     "ask for a record made with that setting switched off, which will not by itself remove "
     "the other gaps"),
    ("does not name a source for the image",
     "ask your provider to publish the program's source and tie it to the exact version that ran, so "
     "someone you trust can read what it does with your text"),
    # LEFT ALONE DELIBERATELY, after an adversarial review said the "improvement" was a regression.
    # The build is now reproducible and the recipe is published, so I rewrote this to name the two
    # inputs still missing — the application sources and the deployment template. The review called
    # it BLOCKING: "with both you can rebuild and recompute the identifying value yourself" implies
    # those two items SUFFICE, when the reader would still need the Azure policy tooling and the
    # skill to drive it. It also put "deployment template" and "identifying value" in front of
    # someone who has just been told their invention's privacy cannot be confirmed, and read as
    # though the provider were withholding rather than making an IP decision. Its verdict on the
    # substance: "For this reader, the old sentence is better... adds detail without making the
    # request easier to understand."
    # The specifics belong where a technical adviser looks. inferroute.ai/build/ names both missing
    # inputs exactly. This line stays simple, because its reader is not that adviser.
    ("image_source is only a reference field",
     "ask your provider to show that the published source was built into the exact program that ran, "
     "not merely that a source exists"),
)
def _join_plain(items: List[str]) -> str:
    """Join as prose, never as a numbered or bulleted list: a list invites a reader to count it."""
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]


def report_plain(reach: int, blockers: Optional[List[str]] = None,
                 closed: Optional[Dict[str, Optional[bool]]] = None, tee: str = "amd-sev-snp",
                 image_facts: Optional[Dict[str, Any]] = None) -> None:
    print()
    print("  In plain words, for a reader who will not read the table above")
    pair = plain_statement(reach)
    if pair is None:
        print(f"    No plain statement is written for reach level {reach}, so none is given. This is "
              "deliberate: the nearest available sentence would be a stronger claim than this level "
              "licenses.")
        return
    headline, caveat = pair           # pair is still the LEVEL GUARD: an unwritten level prints nothing
    reasons = [format_blocker(r, image_facts) for r in plain_blockers(blockers or [])]
    tdx = tee == "intel-tdx"
    answer = (PLAIN_ANSWER_TDX if tdx else PLAIN_ANSWER).get(reach)
    if tdx and reach == 1 and tdx_image_is_v14(image_facts):
        answer = plain_answer_tdx_v14(image_facts)
    if answer is None:
        print(f"    No plain statement is written for reach level {reach}, so none is given. This is "
              "deliberate: the nearest available sentence would be a stronger claim than this level "
              "licenses.")
        return
    print(f"    {answer}")
    if reach >= 0:
        print()
        # Level-1 TDX already says what it adds; a second "What it does show" read as a retraction (review, 2 Nov).
        print("    " + ("Even that is narrower than it may sound: it is a fact about the image and about the record, "
                        "which has not been altered since. It is not a fact about whether your text stayed private."
                        if (tdx and reach == 1) else PLAIN_NARROWER))
        # A TDX record has no container policy: no "document", no closed controls, no platform containers.
        # Left ungated, closed={} reads as "not self-contained, unidentified" and the paragraph below
        # describes dependencies of a document this record does not hold.
        shut = [] if tdx else [w for k, w in PLAIN_CLOSED_WORDS if (closed or {}).get(k) is True]
        # Three states, not two. Every specific in the census prose -- a CLOUD PLATFORM, containers
        # permitted to attach to stdio, most running elevated -- is imported from PLATFORM_DEPENDENCIES.
        # Asserting it merely because the policy is not self-contained states those specifics about a
        # dependency this run may have been unable to read. A missing key falls to the cautious branch.
        _c = closed or {}
        platform_known = (_c.get("self_contained") is not True
                          and _c.get("dependencies_identified") is True)
        platform_unknown = not tdx and _c.get("self_contained") is not True and not platform_known
        platform_known = platform_known and not tdx
        # THE PLATFORM WARNING IS NOT CONDITIONAL ON A CONTROL BEING CLOSED. It used to live inside
        # `if shut:`, so a policy with external dependencies and NOT ONE control closed printed no
        # plain mention of the platform's containers at all -- the warning vanished exactly when the
        # posture was worst, and reappeared as soon as any single control was closed. Found by the
        # independent mac-papa round on 2026-09-29 and reproduced before fixing.
        if shut:
            print()
            print("    For the containers your provider controls, the policy document records this: "
                  + _join_plain(shut) + ".")
        if platform_unknown:
            print()
            # "these settings" / "the settings above" only mean something when a list was PRINTED,
            # and `shut` is empty whenever no control is closed. Moving this paragraph out of
            # `if shut:` (so the warning stops vanishing in the worst posture) left both phrases
            # dangling in exactly that case. Found by the independent round 2026-09-29.
            covers = ("that the settings above do not cover" if shut else
                      "and this record does not show what limits, if any, apply to them")
            print(f"    The same document carries dependencies this check could not fully verify, so it "
                  f"may put further containers inside the same protected machine {covers}. That is what "
                  "the document allows, not a record of what happened: nothing here establishes what "
                  "passed through those streams, or that your text reached them.")
        elif platform_known:
            print()
            print("    The same document lets the cloud platform run further containers inside the same "
                  "protected machine, permits whoever operates the machine to attach to those "
                  "containers' own input and output, and permits most of them to run with raised "
                  # The neutraliser sits AGAINST the alarming clause, not after it: a reader who stops
                  # midway must still get the correction.
                  "powers. That is what the document allows, not a record of what happened: nothing "
                  "here establishes what passed through those streams, or that your text reached them, "
                  "and this record does not show whether anyone used those powers. Your provider does "
                  "not control those containers and this record does not constrain them. "
                  + ("It means the settings above describe one part of the machine, not the whole of "
                     "it. " if shut else
                     "No settings for our own containers are listed above, so this record does not "
                     "show what limits, if any, apply to either part of the machine. ")
                  + "What we say "
                  "those platform containers allow comes from a dated census of published versions, "
                  "not from this record: the policy pins a MINIMUM version, so the version actually "
                  "in force may be newer than any version measured.")
        elif shut:
            # Say self-containment POSITIVELY. The round-12 auditor's stated reason was wrong -- a
            # self-contained policy does not HIDE platform containers, it has none, and on ACI that
            # state cannot run at all (see "A policy on ACI can never be self-contained"). The remedy
            # is right for this file's OWN reason: silence about a closed control is its own defect,
            # and a reader comparing two records cannot otherwise tell why the paragraph vanished.
            print("    The policy declares no dependencies outside itself: the containers it lists are "
                  "all the containers it permits. That is what the document allows, not a record of "
                  "what happened: nothing here establishes what passed through those streams, or that "
                  "your text reached them.")
        raw = blockers or []
        ask = next((a for trigger, a in PLAIN_ASKS if any(trigger in r for r in raw)), None)
        if ask and TDX_IMAGE_INCOMPLETE in raw and tdx_root_tree_is_the_only_gap(image_facts):
            ask = TDX_ROOT_TREE_ASK                      # nothing is missing; the generic "supply it" would mislead
        ask = open_engine_words(ask, image_facts) if ask else ask
        print()
        # NOT "assume it was disclosed": that instructs a legal posture the evidence does not support,
        # and the downside (panic filing, abandonment) is real. State the uncertainty; let counsel weigh it.
        # A tested reader rejected "ask someone qualified" as the only step: "that costs money, and
        # I'd be paying someone to tell me the same can't-know". Lead with something free and real.
        # The AMD clause is about AMD's certificates fetched on the day of the check. A TDX record fetches
        # nothing: Intel's and Google's documents travel inside it and are judged as of the search's own
        # time, so the only thing that can move the answer later is a newer reference (a withdrawn entry).
        recheck = ("re-checking it later against a newer reference from InferRoute can give a different "
                   "answer, if that reference withdraws an entry this record relied on" if tdx else
                   "re-checking it later can give a different answer — the check asks the chip maker "
                   "about certificates as they stand on the day you run it")
        print("    What you can do: keep this record with your filing papers. It sets down what was and "
              "was not established on the day it was made, and it costs nothing to keep. It is not a "
              f"clean bill of health, and {recheck}. If the "
              "uncertainty bears on what you are filing, that part is a question for someone qualified; "
              "this record cannot settle it either way.")
        if ask and tdx and any(t in raw for t in (TDX_IMAGE_NOT_SUPPLIED, TDX_IMAGE_INCOMPLETE, TDX_IMAGE_UNAUTHENTICATED)):
            # A re-run with the image supplied can change what THIS record licenses: it is not a deployment change,
            # so the generic frame ("for future searches ... cannot change this record") would contradict the gap.
            print(f"    What you can do now: {ask}. That re-run can change what this record licenses; it is not a "
                  "change to the deployment.")
        elif ask and tdx and (tdx_image_is_v14(image_facts) or TDX_IMAGE_FAILED in raw):
            # The v14 ask carries its own frame: (a) is a question, not a provider change, so the generic
            # "that is a change your provider can make" would misdescribe it.
            print(f"    What to ask: {ask}.")
        elif ask:
            # "It cannot change this one" -- a naive-reader test on 2026-09-29 read "this one" as
            # pointing at a GAP and found no antecedent, in the single actionable instruction the
            # statement gives. The intended referent was this RECORD. Say which.
            print(f"    For future searches: {ask}. That is a change your provider can make, and it "
                  "would not by itself make the answer yes. It cannot change this record, which is "
                  "already made.")
    print()
    # The licensed technical sentence still reaches this reader. It restates the answer above in the
    # verifier's own terms, which is mild redundancy -- and the alternative was editing another
    # session's failing tests to fit my change, which is how a gate gets weakened.
    if tdx:   # "a protected computer" primes "protected" before the negation; a TDX reader gets the machine named
        headline = headline.replace("for a protected computer", "from an Intel TDX machine")
        if reach == 1:   # the AMD level-1 headline names a container policy's controls, which a TDX record has none of
            headline = PLAIN_TDX_HEADLINE_1
            # The AMD caveat says "the program's publication ... were not verified": here publication IS what passed.
            caveat = ("This does not show who could read your text, who holds the keys, whether the program kept your "
                      "text, or anything about your own computer or the AI conversation. The program's behaviour while "
                      "it ran was not observed.")
    print(f"    {headline}")
    print(f"    {caveat}")
    # "These are gaps" cited a list that reach -1 never prints: report_plain(-1) is called from four
    # sites with blockers defaulting to None, so `reasons` is empty and no bullets follow. And "what
    # was enforced for these saved operations" presupposes the record HOLDS authenticated operations
    # and that something was enforced for them -- at reach -1 the verifier has just refused and
    # established nothing. Both found by the independent round 2026-09-29; both are the same shape as
    # the "settings above" defect, in the one rendering a FAILED record actually produces.
    # The non-exhaustiveness caution must survive an EMPTY list -- an empty list is the strongest
    # invitation to over-read, and a test pins that. Only the ungrounded demonstrative changes:
    # "These are gaps" pointed at bullets that reach -1 never prints.
    print("    " + ("These are gaps identified by this verifier, not" if reasons else
                    "Any gaps this verifier identifies are not")
          + " a complete list of risks or ways text could be disclosed.")
    print("    A shorter or empty list does not establish privacy.")
    if reach >= 0 and tdx:
        # Nothing on the TDX ladder grades a control as enforced; "what was enforced" would presuppose it.
        print("    Fixes to a future deployment do not change what this record established about these saved operations.")
    elif reach >= 0:
        print("    Fixes to a future deployment do not change what was enforced for these saved operations.")
    else:
        print("    Fixes to a future deployment do not change what this record established, and this "
              "record does not establish that any operation was enforced.")
    if reasons:
        print("    Gaps identified in this record:")
        for reason in reasons:
            print(f"      - {reason}")
        # An auditor called the preamble "honest but fragile": a reader who skims it and dives into the
        # bullets treats them as a census. Naming the CATEGORIES the instrument cannot see turns an
        # abstract disclaimer into something a reader can actually picture.
    if True:  # printed whether or not there are blockers: an EMPTY list is the strongest invitation
              # to read it as a census, so the warning must not disappear with it.
        # D5's reason applies here too: "protected" primes before the reader reaches what is not established.
        # TDX images pad and slot every accepted reply, so "how long your search took" is what the image is built to
        # hide; what stays observable is the size class of what was sent (v14 wording audit 4).
        print("    " + (PLAIN_CANNOT_SEE.replace("the layer underneath the protected machine", "the layer underneath the machine")
                        .replace("how long your search took and how large it was", "roughly how large what you sent was")
                        if tdx else PLAIN_CANNOT_SEE))


def confidentiality_reach(posture: Dict[str, Optional[bool]], *, floor_pinned: bool,
                          revocation_checked: bool, image_published: bool,
                          authenticated: bool, record_ok: bool,
                          policy_committed: bool) -> Tuple[int, List[str]]:
    """Return -1 for invalid evidence, 0 for hardware bindings, 1 for specified controls.

    Level 2 (confidentiality throughout) is deliberately unreachable: even authentic, reproducible
    code and a fully passing policy can intentionally disclose plaintext. Source availability is not
    source-to-image verification or a proof about its behavior. Keep missing evidence visible.
    """
    if record_ok is not True:
        return -1, ["this record did not verify — no sentence is licensed"]
    if policy_committed is not True:
        return -1, ["the archived policy is not established as the hardware-committed policy (HOST_DATA)"]
    blockers: List[str] = []
    for key, _per, _want, name, _bears in CONFIDENTIALITY_POSTURE:
        if posture.get(key) is not True:
            blockers.append(f"the policy does not satisfy: {name}")
    if posture.get("image_pinned") is not True:
        blockers.append("the policy does not pin the image that ran")
    if posture.get("no_exec") is not True:
        blockers.append("the policy does not establish an empty additional-exec allowlist")
    # NOT dependencies_identified. Identification is a BOOKKEEPING property -- we wrote the foreign
    # code down -- and this gate exists for a SECURITY property: no foreign code inside the trust
    # boundary. Substituting one for the other moves the rung without moving the boundary. SEV-SNP's
    # boundary is the VM, not the container: the platform's 9 elevated containers share the UVM with the
    # workload. Knowing their names does not stop them. An earlier version of this file made that
    # substitution; an adversarial review called it an overclaim by redefinition and was right.
    #
    # It also could not fail. On ACI the only external dependency is Microsoft's fragment, which is
    # always pinnable and always disclosable, so the branch was satisfied by construction -- a pin that
    # cannot fail the gate grades nothing.
    if posture.get("self_contained") is not True:
        # The ROW detail was fixed on 2026-09-29 so a recognised fragment is not called "unresolved".
        # This blocker was its twin and kept saying it, so one run told the reader the same dependency
        # was both identified-and-disclosed and unresolved. Found by the independent mac-papa round
        # after two reviews missed it. Fixing one site and leaving the other is the night's pattern.
        if posture.get("dependencies_identified") is not True:
            blockers.append("the policy has unresolved external fragments/imports, so the permission rows may "
                            "omit effective rules — resolve and verify every dependency")
        else:
            blockers.append("the policy references external dependencies that are identified and disclosed "
                            "but are NOT constrained by the permission rows, which cover only the "
                            "containers in this document")
    if not floor_pinned:
        # floor_pinned is False for a SKIP as well as a FAIL. "did not PASS" is literally true and
        # reads to a non-technical reader as "the firmware was below the required level".
        blockers.append("a contemporaneous configured firmware floor was not established as passing "
                        "for every archived operation")
    if not revocation_checked:
        blockers.append("certificate revocation was not checked successfully (pass --check-revocation)")
    if not authenticated:
        blockers.append("the reference signature was not verified under a supplied key; independently "
                        "establishing who owns that key remains the reader's responsibility")
    controls_checked = not blockers
    blockers.append("image_source is only a reference field; availability, a reproducible build and its "
                    "binding to the measured image were not verified" if image_published else
                    "the reference does not name a source for the image; source-to-image verification is absent")
    blockers.append("client-side sealing, exclusive key custody, runtime egress/retention and application "
                    "non-disclosure were not established; closing the configuration gaps alone is insufficient")
    return (1 if controls_checked else 0), blockers


def tdx_confidentiality_reach(*, record_ok: bool, authenticated: bool,
                              image_checked: bool = False, image_facts: Optional[Dict[str, Any]] = None,
                              image_state: Optional[str] = None) -> Tuple[int, List[str]]:
    """The TDX ladder: -1 when the record did not verify; 1 only when every search's image passed every required
    image row (verify_record --tdx-image) AND the reference naming it is authenticated; otherwise 0.

    Level 1 grades a container policy's controls, and a TDX image has none to read; reaching it would need an
    assessment of the image's own permissions that this program does not make. record_ok already carries
    every TDX row (quote, Intel and Google documents, replay, boot entries, image / RTMR0 / index / encoders
    against the reference at the search's time), so it is the whole of level 0's gate."""
    if record_ok is not True:
        return -1, ["this record did not verify — no sentence is licensed"]
    if image_checked is True and authenticated is True:
        if tdx_image_is_v14(image_facts):
            # v14: the ranking modules run only in a sealed per-request child; what remains is what they do inside
            # that child's own reply, the traffic's shape, the trust boundary of data and pinned libraries, the
            # trusted base, and the first-boot measurements this record does not hold.
            # TDX_V14_METADATA carries {slot}/{budget}: it stays the exact template here (plain_blockers matches it
            # exactly) and is formatted where it is printed (format_blocker).
            v15 = bool(image_facts.get("idle_poll")) and "B. UKI command line" in (image_facts.get("passed") or set())
            ranker = (TDX_V17_RANKER_SEES if (image_facts or {}).get("fixed_shape") else
                      TDX_V16_RANKER_SEES if tdx_open_engine(image_facts) else TDX_V15_RANKER_SEES if v15
                      else TDX_V14_RANKER_SEES)
            return 1, [ranker, TDX_PARTIES, TDX_KEYS_RETENTION,
                       TDX_V14_TRUSTED_BASE, TDX_V14_TRUST_BOUNDARY, TDX_V15_METADATA if v15 else TDX_V14_METADATA,
                       TDX_OWN_KEY, TDX_V14_FIRST_BOOT, TDX_LEVEL1_NOT_ESTABLISHED]
        # v13+: the engine loads after the seal and runs unprivileged (the image check pins v13), so neither the
        # pre-seal window nor full privileges is a gap any more.
        return 1, [TDX_RANKER_CLOSED, TDX_PARTIES, TDX_KEYS_RETENTION, TDX_TRUSTED_BASE, TDX_METADATA, TDX_OWN_KEY,
                   TDX_LEVEL1_NOT_ESTABLISHED]
    # image_state: None = the image was not supplied to this run; "incomplete" = supplied but a required row was
    # skipped or failed only for something missing or a tool; "differs" = a real comparison found a difference.
    if (image_checked is True or image_state == "verified") and not authenticated:
        # The image is not the gap: the key is. Said as its own gap, with its own ask; the source gap is D1's and
        # D1 passed, so it is not repeated here.
        return 0, [TDX_IMAGE_UNAUTHENTICATED, TDX_NOT_ESTABLISHED, TDX_PARTIES, TDX_OWN_KEY, TDX_KEYS_RETENTION]
    blockers = [TDX_IMAGE_FAILED if image_state == "differs" else TDX_IMAGE_INCOMPLETE if image_state == "incomplete"
                else TDX_IMAGE_NOT_SUPPLIED]
    if not authenticated:
        blockers.append("the reference signature was not verified under a supplied key; independently "
                        "establishing who owns that key remains the reader's responsibility")
    # The source gap is the D1 row's: SKIP when no --tdx-source was given (whatever else the run found), absent when
    # the row compared something, and said once when no image was supplied at all.
    if image_state is None or "D1. published files equal the source" in (image_facts or {}).get("skipped", set()):
        blockers.append(TDX_NO_SOURCE)
    blockers.append(TDX_NOT_ESTABLISHED)
    blockers += [TDX_PARTIES, TDX_OWN_KEY, TDX_KEYS_RETENTION]        # the standing gaps, at level 0 as at level 1
    return 0, blockers


def report_confidentiality(policies: List[Tuple[str, str]], *, reference: Optional[Dict[str, Any]],
                           floor_pinned: bool, revocation_checked: bool, authenticated: bool,
                           record_ok: bool, committed: Optional[set] = None,
                           production_roots: bool = False, tdx_searches: int = 0,
                           searches_total: Optional[int] = None, tdx_image_checked: bool = False,
                           tdx_image_facts: Optional[Dict[str, Any]] = None, tdx_image_state: Optional[str] = None) -> None:
    """Describe the archived SEARCH evidence only; never lift it to a session-wide claim."""
    print()
    print("What this evidence licenses you to say about confidentiality")
    print("  SCOPE — archived SEARCH operations only. " + (
          "AI session receipts: see their own section above; " if _AI_LANE_VERIFIED else
          # A leg whose receipt is not in the record is a gap, never a pass and never a failure.
          ("AI session receipts are NOT VERIFIED as a whole: " + "; ".join(_AI_LANE_MISSING_LEGS)
           + "; the receipts that are here: see their own section above; ") if _AI_LANE_MISSING_LEGS else
          "AI session receipts are NOT VERIFIED here; ") + 
          "no statement below covers the conversation, omitted operations, or future requests.")
    print("  Reference signatures are relative to the supplied key; its independent provenance is not established here.")
    print("  (these rows do NOT affect the exit code above, which is about the record's integrity)")
    if not record_ok:
        print("  REFUSED — this record did not verify; no sentence is licensed.")
        report_plain(-1)
        return
    if not production_roots:
        print("  REFUSED — test or unestablished trust roots cannot license production claims.")
        report_plain(-1)
        return
    if tdx_searches and (policies or searches_total is None or tdx_searches != searches_total):
        # A record mixing AMD and Intel TDX searches: two ladders, and this program does not combine them.
        # searches_total unknown counts as mixed -- an AMD search with no archived policy would otherwise
        # be graded by the TDX rules.
        if searches_total is None and not policies:
            print(f"  NOT GRADED — {tdx_searches} search(es) in this record ran on Intel TDX, and this program was "
                  "not told how many searches the record holds, so it cannot rule out others that ran on AMD "
                  "machines, which are graded by different rules. It licenses no confidentiality sentence for "
                  "this record.")
            report_plain(-1)
            return
        cause = ("an AMD container policy is archived with it" if policies else
                 f"{searches_total - tdx_searches} of its {searches_total} searches did not run on Intel TDX")
        print(f"  NOT GRADED — {tdx_searches} search(es) in this record ran on Intel TDX, and {cause}. Intel TDX "
              "and AMD searches are graded by different rules and this program does not combine them, so it "
              "licenses no confidentiality sentence for this record.")
        report_plain(-1)
        return
    if tdx_searches:
        reach, blockers = tdx_confidentiality_reach(record_ok=record_ok, authenticated=authenticated,
                                                    image_checked=tdx_image_checked, image_facts=tdx_image_facts,
                                                    image_state=tdx_image_state)
        print(f"  Intel TDX — {tdx_searches} search(es) ran on a boot image the supplied reference names as "
              "InferRoute's. There is no container "
              "policy to read, so this record has none of the policy rows an AMD record shows and cannot earn the "
              "sentence those rows can license. That is a difference in what this program can read, not a finding "
              "that either kind of machine keeps text more private.")
        print()
        print("  You may write:")
        print(f"    1. {STATEMENT_SEALED_TDX}")
        if reach >= 1:
            print(f"    2. {tdx_image_statement(tdx_image_facts)}")
        print("  You may NOT write that the text was never exposed, could not have been read, or remained "
              "confidential. What is missing:")
        for blocker in dict.fromkeys(blockers):
            print(f"    - {format_blocker(blocker, tdx_image_facts)}")
        print(f"  {STATEMENT_CONFIDENTIAL}")
        print("  AI receipts require a separate verification and privacy argument. The following are necessary "
              "binding checks, NOT a sufficient privacy checklist:")
        for cond in AI_LANE_CONDITIONS:
            print(f"    - {cond}")
        report_plain(reach, blockers, None, tee="intel-tdx", image_facts=tdx_image_facts)
        return
    if not policies or committed is None or set(hd for hd, _ in policies) != committed:
        print("  REFUSED — archived policies do not cover every hardware policy commitment in this record.")
        report_plain(-1)
        return
    try:
        matched = all(sha256_hex(base64.b64decode(pol, validate=True)) == hd for hd, pol in policies)
    except (ValueError, TypeError):
        matched = False
    if not matched:
        print("  REFUSED — archived policy bytes do not match their supplied commitments.")
        report_plain(-1)
        return
    reach, blockers = 1, []
    closed_controls: Dict[str, Optional[bool]] = {}
    for hd, pol in policies:
        print(f"  policy {hd[:16]}…")
        c = Checks()
        posture = check_policy_posture(c, pol)
        # Keep the WEAKEST result per control across policies: a control closed in one policy and open
        # in another is not closed. Silence about a closed control is its own defect -- a reader told us
        # "if the setting was fixed, tell me that; it is the only good news the report could carry".
        for _k, _v in posture.items():
            closed_controls[_k] = _v if _k not in closed_controls else (
                _v if _v is not True else closed_controls[_k])
        c.dump(indent="    ")
        r, b = confidentiality_reach(posture, floor_pinned=floor_pinned,
                                     revocation_checked=revocation_checked,
                                     image_published=bool(isinstance(reference, dict) and reference.get("image_source")),
                                     authenticated=authenticated, record_ok=True, policy_committed=True)
        reach = min(reach, r)
        blockers.extend(f"policy {hd[:16]}: {item}" for item in b)
        # Name what the platform adds. This SOFTENS NOTHING -- the dependency still blocks, and the
        # blocker below is added, not removed. It stops the report implying nobody looked, and stops
        # the permission rows above reading as though they covered the whole effective policy.
        # `pol` here is BASE64, not policy text. Passing it straight in silently disclosed nothing:
        # no fragments are found in base64, so it returned None and read exactly like a policy with no
        # platform dependency at all. Decode first, and fail closed if it will not decode.
        try:
            _pol_text = base64.b64decode(pol).decode("utf-8", "replace") if pol else ""
        except Exception:                                    # noqa: BLE001
            _pol_text = ""
        disclosure = platform_dependency_disclosure(_pol_text)
        if disclosure:
            for dep in disclosure["dependencies"]:
                print(f"    DISCLOSED platform dependency {dep['feed']} — supplied by {dep['who']}, "
                      f"pinned to its signing identity and minimum_svn {dep['min_svn']}. Measured "
                      f"{dep['measured_utc']}: {dep['says']}. The permission rows above cover OUR "
                      f"containers only; fetch the fragment by digest and count for yourself. "
                      f"{dep['floor_caveat']}.")
                blockers.append(f"policy {hd[:16]}: platform containers supplied by the cloud provider "
                                "are part of the effective policy and are not ours to constrain")
    print()
    print("  You may write:")
    print(f"    1. {STATEMENT_SEALED}")
    if reach >= 1:
        print(f"    2. {STATEMENT_ENCLOSED}")
    print("  You may NOT write that the text was never exposed, could not have been read, or remained "
          "confidential. What is missing:")
    for blocker in dict.fromkeys(blockers):
        print(f"    - {blocker}")
    print(f"  {STATEMENT_CONFIDENTIAL}")
    print("  AI receipts require a separate verification and privacy argument. The following are necessary "
          "binding checks, NOT a sufficient privacy checklist:")
    for cond in AI_LANE_CONDITIONS:
        print(f"    - {cond}")
    report_plain(reach, blockers, closed_controls)


# --- Revocation ---------------------------------------------------------------------------------------
#
# Listed as a NON-check since this program was written, and every auditor has correctly written it down as
# a limitation: a revoked VCEK passes every other check here. It stays OFF by default, because this
# verifier's value is that it runs offline and deterministically on a folder, and a check that silently
# needs the network would make an air-gapped run look worse than it is. --check-revocation opts in.
#
# A fetch that fails is a SKIP, never a FAIL. "I could not reach AMD" and "this certificate is revoked"
# must not produce the same row -- that is the failure this codebase has been bitten by before.

AMD_CRL_URL = "https://kdsintf.amd.com/vcek/v1/{product}/crl"


def check_revocation(c: Checks, chains: List[Tuple[str, Any, Any]], *, timeout: float = 20.0) -> bool:
    """`chains` is [(product, ask, ark)] deduplicated by the caller. Returns True only if every chain was
    actually CHECKED against a CRL we verified, and none was revoked.

    Read what this can and cannot reach, because a first attempt here got it wrong in the direction that
    flatters us. AMD's CRL for a product line is issued by the ARK and lists ASK-level serials -- the
    Genoa CRL carried exactly one entry when this was written. **VCEKs are not individually revocable
    this way: every VCEK AMD issues carries serial number 0**, so a per-chip CRL lookup is not merely
    unavailable, it silently matches nothing and passes. The first version of this function did exactly
    that and reported "none on AMD's CRL" for 70 certificates it had never really looked up.

    So the honest decomposition is: this checks the ASK, and the control against a chip running
    outdated or broken firmware is NOT a CRL at all -- it is the TCB floor (min_tcb). That is why the
    confidentiality posture treats an unpinned floor as the serious gap and this row as secondary."""
    import urllib.request
    from cryptography import x509
    if not chains:
        c.add(None, "certificate revocation", "no certificate chain to check")
        return False
    all_checked = True
    for product, ask, ark in sorted(chains, key=lambda t: t[0]):
        url = AMD_CRL_URL.format(product=product)
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:      # noqa: S310 — fixed AMD host
                raw = r.read()
            crl = x509.load_der_x509_crl(raw)
        except Exception as exc:                            # noqa: BLE001
            all_checked = False
            c.add(None, "certificate revocation",
                  f"could not obtain AMD's CRL for {product} ({type(exc).__name__}) — NOT a statement that "
                  "the certificates are good, only that this run did not find out")
            continue
        # A CRL nobody authenticated is an attacker's list. It must be signed by the same ARK this record
        # already pinned, or it tells us nothing and must not be allowed to produce a pass.
        if not crl.is_signature_valid(ark.public_key()):
            all_checked = False
            c.add(False, "certificate revocation",
                  f"AMD's CRL for {product} is NOT signed by the ARK this record pins — disregarded")
            continue
        hit = crl.get_revoked_certificate_by_serial_number(ask.serial_number)
        if hit is not None:
            all_checked = False
            c.add(False, "certificate revocation",
                  f"the {product} ASK (serial {ask.serial_number:#x}) is REVOKED in AMD's CRL as of "
                  f"{hit.revocation_date_utc.isoformat()}")
        else:
            c.add(True, "certificate revocation",
                  f"{product} ASK (serial {ask.serial_number:#x}) is not on AMD's ARK-signed CRL "
                  f"({len(list(crl))} entr(y/ies), issued {crl.last_update_utc.isoformat()})")
        c.add(None, "per-chip revocation",
              f"AMD issues every {product} VCEK with serial number 0, so there is no per-chip CRL lookup "
              "to do — a run that reports one is reporting nothing. The control against a chip on outdated "
              "firmware is the TCB floor (min_tcb), not this list.")
    return all_checked


# --- Who says this key is theirs -----------------------------------------------------------------------
#
# Every auditor from 24 Sep on reached the same objection and none of them could get past it: the
# publication key reaches the reader from the audited party, so a reference agreeing with it proves only
# that the party agrees with itself. The row above can name that honestly and no more.
#
# An attestation changes what the row can say. If the pack carries a Sigstore bundle over a document
# naming the key, then a verified identity committed to that key, certified by Fulcio, and the commitment
# sits in Rekor -- an append-only log operated by neither party. That kills SUBSTITUTION and BACK-DATING,
# which is what the objection is actually about. It does NOT make the key independent of the party whose
# key it is, and this program must not imply otherwise.
#
# Deliberately NOT verified here. Checking a Sigstore bundle means Fulcio and Rekor roots, certificate
# transparency and an inclusion proof — a second trust root system inside a program whose whole value is
# that a stranger can read all of it. So this reports the attestation's PRESENCE and prints the exact
# command that checks it, and never claims the check was done. A row that said "attested" on the strength
# of a file in the same folder would be the circularity it exists to break, wearing a better word.

def check_key_attestation(c: Checks, bundle_path: Optional[str], attestation_path: Optional[str],
                          key_hex: Optional[str]) -> None:
    if not bundle_path or not attestation_path:
        c.add(None, "publication key attested out of band",
              "no attestation in this folder — the key rests on however you obtained it, and if that was "
              "from the audited party then agreement with it is self-consistency. See "
              "https://inferroute.ai/trust/ for the published attestation and check it yourself.")
        return
    try:
        att = json.load(open(attestation_path))
        named = str(att.get("publication_key") or "").strip().lower()
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "publication key attested out of band",
              f"attestation present but unreadable ({type(exc).__name__})")
        return
    if key_hex and named != key_hex.strip().lower():
        c.add(False, "publication key attested out of band",
              f"the attestation names {named[:16]}… but the key in use is {key_hex[:16]}… — they are "
              "different keys, and that is a finding, not a formatting difference")
        return
    c.add(None, "publication key attested out of band",
          f"an attestation naming {named[:16]}… and a signature bundle are present, but THIS PROGRAM HAS "
          "NOT VERIFIED THE BUNDLE. Coverage WITHHELD: no authenticated log time, operation count, "
          "or historical coverage is reported. "
          "Verifying it needs Fulcio and Rekor roots this verifier "
          "deliberately does not carry. Run it yourself; it asks the audited party for nothing:\n"
          "         cosign verify-blob --bundle <bundle> --certificate-identity <the identity> \\\n"
          "             --certificate-oidc-issuer https://accounts.google.com <attestation.json>\n"
          "         If it passes, a verified identity committed to this key in a public append-only log, "
          "at the verified log time. It does NOT authenticate earlier records retroactively or make the key "
          "independent of its owner. See VERIFY.md section 4b for the complete command and limits.")


def _ref_windowed(reference: Dict[str, Any]) -> bool:
    """True when ANY reference entry carries a validity window or a retired flag. With none, the whole
    windowing apparatus is inert for this reference and no row may imply a time was checked."""
    if isinstance(reference.get("min_tcb"), list):
        return True          # a windowed floor is a list of entries, not the _ref_entries shape
    for field in ("policy_sha256", "index_manifest_sha256", "model_manifest_sha256"):
        for e in _ref_entries(reference, field):
            if e.get("valid_from") or e.get("valid_to") or e.get("retired"):
                return True
    return False


def _ref_match(entries: List[Dict[str, Any]], value: Any, at_iso: Optional[str],
               live: bool = False) -> Tuple[bool, str]:
    """(current_match, why). EVERY entry whose value matches is evaluated: the match is current if ANY of
    them is current at the statement's time (that entry is reported); it is refused only when no matching
    entry is current, with every reason listed. So a retired entry listed before a current one for the same
    hash — two releases sharing a manifest, a reinstated policy — cannot decide the verdict by list order.
    A windowed entry can only be called current against a PARSABLE statement time: a missing or unreadable
    started_utc FAILS rather than making the window vacuous.

    `live` picks what the prose CALLS the moment. On the offer path there is no search yet -- this check is
    what decides whether one may happen -- so saying "the search (T) is after its valid_to" describes an
    event that has not occurred, to a reader whose disclosure has not left their machine. Same family as the
    decorative "at the search\'s time" an auditor flagged on 25 Sep; the suffix below carries its fix."""
    moment = "now" if live else "the search"
    stamp = "checked at" if live else "search at"
    v = str(value or "").lower()
    at = _parse_time(at_iso)
    refusals: List[str] = []
    for e in entries:
        if e["value"] != v:
            continue
        if e["retired"]:
            refusals.append("matches a RETIRED entry")
            continue
        if not (e["valid_from"] or e["valid_to"]):
            return True, "current (entry carries no validity window)"
        vf = _parse_time(e["valid_from"]) if e["valid_from"] else None
        vt = _parse_time(e["valid_to"]) if e["valid_to"] else None
        if (e["valid_from"] and vf is None) or (e["valid_to"] and vt is None):
            refusals.append("matches an entry whose validity window does not parse as ISO-8601")
            continue
        if at is None:
            refusals.append(f"matches a windowed entry, but the statement carries no parsable time "
                            f"(started_utc {at_iso!r}) — cannot say it was current")
            continue
        if vf is not None and at < vf:
            refusals.append(f"matches, but {moment} ({at_iso}) predates its valid_from {e['valid_from']}")
            continue
        if vt is not None and at > vt:
            refusals.append(f"matches, but {moment} ({at_iso}) is after its valid_to {e['valid_to']}")
            continue
        return True, f"current (valid {e['valid_from'] or '…'} → {e['valid_to'] or '…'}, {stamp} {at_iso})"
    if refusals:
        return False, "; ".join(dict.fromkeys(refusals)) + (f" ({len(refusals)} matching entries, none current)" if len(refusals) > 1 else "")
    return False, "no entry matches"


SEARCH_TIME_LABEL = "the search's time"

REFERENCE_SCHEMA = "inferroute.enclave-reference/1"

# ── Index entries added under a DELEGATED key (8 Nov 2026) ──────────────────────────────────────────────────────
#
# Henry: refresh the US/EP/WO index weekly, without a trip to the offline publication key each time. So the reference
# HE signs may name, in `index_delegates`, keys allowed to add ONE kind of entry, index_manifest_sha256, and nothing
# else: never an image, a machine shape, an encoder or a policy, and (since 8 Nov) only for the boot images the
# delegation names. Not "nothing else matters": an index chooses which bytes the engine's native parsers (faiss,
# LightGBM features) read inside the machine, so a crafted index could try a parser bug there, and it decides what is
# found. The image, its network and no-write rules still come only from his key. Their additions travel in a separate file, `<reference>.index-extension.json`, because the signature
# covers every field of the reference: a new field there would break every client already installed. The extension
# is bound to the exact reference it extends (base_sig = that reference's sig), so a re-signed reference voids it.
#
# In memory only: the loaded extension rides on the reference dict under INDEX_EXTENSION_KEY; once the base signature
# PASSES under the publication key, check_reference_signature validates it and puts the accepted entries under
# INDEX_ADDED_KEY, which _ref_entries reads for the index field. Both keys are excluded from the signed body, and the
# signed fields themselves are never changed, so checking the same reference twice gives the same answer.
INDEX_EXTENSION_SCHEMA = "inferroute.reference-index-extension/2"   # /2: entries bound to named images (8 Nov)
INDEX_EXTENSION_SUFFIX = ".index-extension.json"
class _MemoryOnlyKey:
    """A dict key no JSON document can produce (JSON object keys are always strings), so neither a reference file
    nor a record bundle can plant delegated additions: they exist only as this module's own output (review 8 Nov:
    a planted string key was honoured on the pre-seal path, where identity is judged before the signature)."""
    __slots__ = ("name",)

    def __init__(self, name: str):
        self.name = name

    def __repr__(self) -> str:
        return f"<{self.name}>"


INDEX_EXTENSION_KEY = _MemoryOnlyKey("index extension")
INDEX_ADDED_KEY = _MemoryOnlyKey("index entries added under a delegated key")
INDEX_EXTENSION_MAX_ENTRIES = 1000     # weekly for ~19 years; closed entries may be pruned, never live ones
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX96 = re.compile(r"[0-9a-f]{96}")


def load_reference(path: str) -> Dict[str, Any]:
    """The reference at `path`, with the delegated index extension beside it (`path` + INDEX_EXTENSION_SUFFIX)
    attached for check_reference_signature to judge. A missing extension is the ordinary case; an unreadable one
    is attached as such, so the check says it was ignored rather than silently using less."""
    ref = json.load(open(path))
    ext_path = path + INDEX_EXTENSION_SUFFIX
    if isinstance(ref, dict) and os.path.isfile(ext_path):
        try:
            ref[INDEX_EXTENSION_KEY] = json.load(open(ext_path))
        except Exception as exc:                            # noqa: BLE001
            ref[INDEX_EXTENSION_KEY] = {"_unreadable": type(exc).__name__}
    return ref


def _apply_index_extension(c: "Checks", reference: Dict[str, Any]) -> None:
    """Judge the attached extension (the base signature has already passed). Accepted entries go to
    INDEX_ADDED_KEY; anything wrong ignores the WHOLE extension with a SKIP row: an extension can only add, so
    ignoring it can only make a machine fail identity, never pass one it should not."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    reference.pop(INDEX_ADDED_KEY, None)
    ext = reference.get(INDEX_EXTENSION_KEY)
    if ext is None:
        return
    name = "index additions (delegated key)"

    def ignore(why: str) -> None:
        c.add(None, name, f"the index extension beside this reference was IGNORED: {why}")

    if not isinstance(ext, dict) or ext.get("_unreadable"):
        return ignore("it could not be read as JSON")
    if ext.get("schema") != INDEX_EXTENSION_SCHEMA:
        return ignore(f"it is not a {INDEX_EXTENSION_SCHEMA} document")
    if str(ext.get("base_sig") or "") != str(reference.get("sig") or "") or not reference.get("sig"):
        return ignore("it extends a different reference (its base_sig is not this reference's signature)")
    key = str(ext.get("key") or "").lower()
    # Every delegation of this key, as windows. A delegation retired WITH a retired_at keeps what it added before
    # then (records made under it stay verifiable); one retired without a time keeps nothing.
    windows = []
    for d in reference.get("index_delegates") or []:
        if not (isinstance(d, dict) and str(d.get("key") or "").lower() == key
                and d.get("scope", "index_manifest_sha256") == "index_manifest_sha256"):
            continue
        d_from = _parse_time(d.get("valid_from"))
        d_to = _parse_time(d.get("valid_to")) if d.get("valid_to") else None
        if d.get("retired"):
            r_at = _parse_time(d.get("retired_at")) if d.get("retired_at") else None
            if r_at is None:
                continue
            d_to = r_at if d_to is None else min(d_to, r_at)
        images = d.get("images")
        if not (isinstance(images, list) and images and all(isinstance(i, str) and _HEX96.fullmatch(i.lower()) for i in images)):
            continue                                        # a delegation naming no image delegates nothing
        # Only images whose own entry, signed by the publication key, says their model fingerprint covers all of
        # models/ (v15+): on any other image a delegated "index" could carry other ranking models (review 8 Nov).
        covered = {str(e.get("value") or "").lower() for e in (reference.get("tdx_image_sha384") or [])
                   if isinstance(e, dict) and e.get("models_tree") is True}
        images = [i for i in images if i.lower() in covered]
        if not images:
            continue
        if d_from is not None and (d_to is None or d_to > d_from):
            windows.append((d_from, d_to, frozenset(i.lower() for i in images)))
    if not _HEX64.fullmatch(key) or not windows:
        return ignore("its key is not one the signed reference names, for named images and not retired, in index_delegates")
    body = {k: v for k, v in ext.items() if k != "sig"}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(str(ext.get("sig") or "")), canonical(body))
    except Exception:                                       # noqa: BLE001
        return ignore(f"its signature does not verify under the delegated key {key[:16]}…")
    entries = ext.get("entries")
    if not isinstance(entries, list) or not entries or len(entries) > INDEX_EXTENSION_MAX_ENTRIES:
        return ignore(f"it must carry 1 to {INDEX_EXTENSION_MAX_ENTRIES} entries")
    base_values = {e["value"] for e in _ref_entries({"index_manifest_sha256": reference.get("index_manifest_sha256")},
                                                     "index_manifest_sha256")}
    accepted: List[Dict[str, Any]] = []
    for e in entries:
        if not isinstance(e, dict) or set(e) - {"value", "valid_from", "valid_to"}:
            return ignore("an entry carries fields other than value, valid_from and valid_to")
        v = str(e.get("value") or "")
        f, t = _parse_time(e.get("valid_from")), (_parse_time(e.get("valid_to")) if e.get("valid_to") else None)
        if not _HEX64.fullmatch(v):
            return ignore("an entry's value is not a lowercase sha256")
        if f is None or (e.get("valid_to") and t is None) or (t is not None and t <= f):
            return ignore(f"entry {v[:16]}… has no usable validity window")
        inside = [(w_from, w_to, imgs) for w_from, w_to, imgs in windows
                  if f >= w_from and (w_to is None or (f < w_to and (t is None or t <= w_to)))]
        if not inside:
            return ignore(f"entry {v[:16]}… reaches outside every window the reference delegates to this key")
        if v in base_values:
            continue                                        # already named by the publication key itself
        # One record PER WINDOW, each with that window's end and images: an open entry under a delegation that ends,
        # ends with it, and never borrows another window's images or end (review 8 Nov).
        for _w_from, w_to, imgs in inside:
            to = e.get("valid_to") or (w_to.strftime("%Y-%m-%dT%H:%M:%SZ") if w_to is not None else None)
            accepted.append({"value": v, "valid_from": e["valid_from"], "valid_to": to, "images": imgs})
    reference[INDEX_ADDED_KEY] = accepted
    n_values = len({a["value"] for a in accepted})
    c.add(True, name, f"{n_values} index entr{'y' if n_values == 1 else 'ies'} added under the delegated key "
          f"{key[:16]}…, which the signed reference names as allowed to add index entries ONLY (no image, machine "
          "shape, encoder or policy), and only for the boot images that delegation names")


def check_reference_signature(c: Checks, reference: Dict[str, Any], key_hex: Optional[str]) -> None:
    """The reference file may be signed (Ed25519 over its canonical JSON minus `sig`) by InferRoute's
    long-lived publication key. Record that key ONCE at first use (engagement letter / signed release note)
    and pass it with --reference-key: later reference updates are then accepted without re-establishing
    trust. Trust-on-first-use, anchored in the firm's own file."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    # Delegated index additions exist only as the OUTPUT of this check on an authenticated reference. Whatever a file
    # or an earlier caller left under that key is discarded first, on every path (no key, unsigned, failed, passed).
    reference.pop(INDEX_ADDED_KEY, None)
    # WHAT KIND OF DOCUMENT IS THIS. A signature says "InferRoute wrote this", never "InferRoute meant it
    # as a reference". The moment that key signs anything else — a release note, a benchmark result — a
    # document carrying the right field names could stand in for a reference unless the kind is checked
    # first. So the kind is checked first, and an unexpected one FAILS rather than being read anyway.
    schema, sig_present = str(reference.get("schema") or ""), bool(reference.get("sig"))
    if schema and schema != REFERENCE_SCHEMA:
        c.add(False, "reference document kind",
              f"expected {REFERENCE_SCHEMA}, this file says {schema} — a document of another kind is not a "
              "reference, even signed by the right key")
        return
    if sig_present and not schema:
        # Every reference the issuer produces stamps its kind. A SIGNED document without one is either not
        # ours or not meant as a reference; an UNSIGNED one may simply be three hashes someone typed
        # out of an engagement letter, and that case is honest — it just carries no authority to confuse.
        c.add(False, "reference document kind",
              f"this file is signed but carries no schema; a reference issued by InferRoute says "
              f"{REFERENCE_SCHEMA}")
        return
    sig = reference.get("sig")
    if key_hex is None:
        c.add(None, "reference signature", "reference carries a signature but no --reference-key was given (record InferRoute's publication key at first use and pass it)"
              if sig else "reference is unsigned; its trust rests entirely on how you obtained it")
        return
    if not sig:
        c.add(False, "reference signature", "a --reference-key was given but this reference is unsigned")
        return
    body = {k: v for k, v in reference.items() if isinstance(k, str) and k != "sig"}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(bytes.fromhex(str(sig)), canonical(body))
        # An auditor on 25 Sep read this program and found what the row did not say: the key you pass is
        # never compared against anything outside the reference, and the command VERIFY.md recommends takes
        # it from a file beside the reference that holds the reference's OWN publication_key. The signature
        # then verifies under a key the signed file names about itself — self-consistency, which is a real
        # property and not the one the word "verifies" suggests. The program cannot fix that; it can refuse
        # to let it pass unremarked, so the row now says which of the two it is.
        self_named = str(reference.get("publication_key") or "").strip().lower() == key_hex.strip().lower()
        c.add(True, "reference signature", f"verifies under the publication key {key_hex[:16]}… that you supplied "
              + ("— but that key is the one THIS REFERENCE NAMES ABOUT ITSELF (its publication_key field), so "
                 "this is self-consistency, NOT authentication: a substituted reference carrying its own key "
                 "would pass this row identically. Compare the fingerprint against your engagement letter."
                 if self_named else
                 "(whether it was recorded at first use is yours to attest, not this program's)"))
    except Exception:                                       # noqa: BLE001
        reference.pop(INDEX_ADDED_KEY, None)
        c.add(False, "reference signature", "does NOT verify under the given publication key")
        return
    _apply_index_extension(c, reference)


def check_completeness(c: Checks, searches: List[Dict[str, Any]], unanswered: Optional[List[Dict[str, Any]]] = None) -> None:
    """The signed sequence numbers must run 1..N with no gaps or duplicates, so the record can claim "every
    operation of this session, in order" — except one dropped from the very END, which no counter can reveal.

    An enclave serves many clients, so a counter per enclave lifetime made every record after the first look
    incomplete, and told each reader how much other people had used it. A statement that carries a session_id
    is therefore counted within its session (session_seq); one that does not falls back to the per-enclave
    seq, so records made before session numbering still verify exactly as they did.

    Both kinds of operation count: a sealed search and a document read each take a number, so a record that
    shows only its searches would show a gap wherever a document was read."""
    groups: Dict[Tuple[str, Optional[str]], List[Tuple[Any, str]]] = {}
    ungrouped, per_session = 0, False
    for row in searches:
        st = row.get("statement") if isinstance(row, dict) else None
        if not isinstance(st, dict):
            continue
        if not st.get("lifetime_id"):
            ungrouped += 1
            continue
        sid = str(st["session_id"]) if st.get("session_id") else None
        per_session = per_session or sid is not None
        seq = st.get("session_seq") if sid is not None else st.get("seq")
        groups.setdefault((str(st["lifetime_id"]), sid), []).append((seq, str(st.get("kind") or "search")))
    name = f"completeness (per-{'session' if per_session else 'enclave'} sequence)"
    if not groups:
        c.add(None, name, f"cannot group: {ungrouped} statement(s) carry no lifetime_id, so sequence gaps cannot be checked")
        return
    if not any(isinstance(seq, int) for rows in groups.values() for seq, _ in rows):
        c.add(None, name, "these statements carry no sequence numbers; a dropped search is undetectable")
        return
    problems, summary = [], []
    for (lid, sid), rows in groups.items():
        tag = f"session {sid[:8]}… of enclave {lid[:8]}…" if sid else f"enclave {lid[:8]}…"
        ints = sorted(seq for seq, _ in rows if isinstance(seq, int))
        if len(ints) != len(rows):
            problems.append(f"{tag}: a statement without a sequence number")
            continue
        present = set(ints)
        gaps = [n for n in range(ints[0], ints[-1] + 1) if n not in present]
        dups = len(ints) != len(present)
        if ints[0] != 1:
            problems.append(f"{tag}: starts at seq {ints[0]} — operations 1..{ints[0] - 1} are not in the record")
        if gaps or dups:
            problems.append(f"{tag}: seq {ints[0]}..{ints[-1]}" + (f" missing {gaps}" if gaps else "") + (" with duplicates" if dups else ""))
        if ints[0] == 1 and not gaps and not dups:
            summary.append(f"{tag}: seq 1..{ints[-1]} contiguous ({_counted(rows)})")
    if ungrouped:
        problems.append(f"{ungrouped} statement(s) carry no lifetime_id and could not be checked")
    # THE DEVICE'S OWN ACCOUNT OF A GAP. The enclave takes its sequence number before it answers, so a
    # request that timed out or dropped leaves a hole for ever. Where the record notes such an attempt, say
    # so — an unexplained gap reads as a deleted search, and those are very different things. It does NOT
    # soften the verdict: this is still a failure, the note is the device's word and not proof, and the
    # missing statement stays missing. Attributed to the same enclave lifetime, or it is not relevant.
    if problems and unanswered:
        for lid, _sid in groups:
            notes = [u for u in unanswered if isinstance(u, dict)
                     and (not u.get("lifetime_id") or u.get("lifetime_id") == lid)]
            for u in notes:
                problems.append(f"enclave {lid[:8]}…: this device recorded a search it sealed at {u.get('at')} "
                                f"whose answer never arrived ({u.get('reason')}) — consistent with a gap here, "
                                "but the device's own account, not proof of what the missing search was")
    shown = ("every operation of each session SHOWN, in order; one dropped from the END, or an entire session "
             "dropped from the record, remains undetectable") if per_session else \
            ("every search of each enclave SHOWN, in order; a search dropped from the END of a lifetime, or an "
             "entire lifetime dropped from the record, remains undetectable")
    c.add(not problems, name, ("; ".join(summary) + f" — covers {shown}") if not problems else "; ".join(problems))
    # ENCLAVE-WIDE COUNTER OBSERVATION (informational, never fatal): when session numbering is in use, the
    # per-enclave `seq` values this record happens to carry can still reveal operations that exist on the
    # enclave but are ABSENT from this record. On 2026-09-24 exactly such a gap was a corrupt/omitted
    # session of THIS record's own matter, and only a human auditor noticed. State the gap where the reader
    # meets it; let the reader judge whose it is. From sealed-research, with two changes:
    #
    #   * The BENIGN case named first, because on real data it is the common one. An enclave serves every
    #     matter on the professional's installation, so a record of one matter is missing the searches of
    #     all the others by construction — measured on a real installation, most of the range was absent
    #     and every absent number belonged to another matter. (The counts were written out here until
    #     25 Sep; the brief sends auditors to read this file before computing anything, so printing the
    #     answer to the one claim whose whole content is a count made recall and arithmetic
    #     indistinguishable.) Leading with "another client" invites a solo practitioner
    #     to report a breach where there is a second matter.
    #   * The list is BOUNDED. `f"{missing}"` on a long-lived enclave prints thousands of numbers into a
    #     verifier's output; the count is the fact, the numbers are the illustration.
    if per_session:
        eseq: Dict[str, set] = {}
        for row in searches:
            st = row.get("statement") if isinstance(row, dict) else None
            if isinstance(st, dict) and st.get("lifetime_id") and isinstance(st.get("seq"), int):
                eseq.setdefault(str(st["lifetime_id"]), set()).add(int(st["seq"]))
        for lid, seen in sorted(eseq.items()):
            lo, hi = min(seen), max(seen)
            missing = [n for n in range(lo, hi + 1) if n not in seen]
            if missing:
                shown_missing = ", ".join(str(n) for n in missing[:12]) + ("…" if len(missing) > 12 else "")
                c.add(None, "enclave-wide counter (observation)",
                      f"enclave {lid[:8]}…: this record carries enclave seq {lo}..{hi} but not {len(missing)} "
                      f"of them ({shown_missing}) — operations that ran on the enclave and are not in this "
                      f"record. Usually another MATTER on the same installation, or another client where the "
                      f"enclave is shared; but a session of this matter missing from the export looks "
                      f"identical here. The record cannot say which; ask the exporter to account for them.")


def _counted(rows: List[Tuple[Any, str]]) -> str:
    """"3 searches, 1 document read" — a reader should not have to infer what was counted."""
    docs = sum(1 for _, kind in rows if kind == "document")
    searches = len(rows) - docs
    parts = []
    if searches:
        parts.append(f"{searches} search{'es' if searches != 1 else ''}")
    if docs:
        parts.append(f"{docs} document read{'s' if docs != 1 else ''}")
    return ", ".join(parts) or "0 operations"


# ── shared by BOTH entry points ───────────────────────────────────────────────────────────────────
# verify_search() checks a record after the fact; verify_offer() checks an enclave BEFORE anything is
# sealed to it. The hardware and identity questions are the same question in both, so they are asked by
# the same code. Two copies would drift, and the drift would be invisible: the live client would accept
# an enclave the bundled verifier later rejects, or the reverse, and each would look right on its own.

# ───────────────────────────── Intel TDX: a Google Confidential VM running InferRoute's own image ─────────────────────────────
#
# The second platform. Here there is no cloud provider's container layer: the confidential VM boots ONE file
# InferRoute builds (a unified kernel image whose command line pins the root filesystem by dm-verity hash), so
# what identifies the enclave is that file's hash, measured by the firmware into the TD's runtime registers.
#
#   intel     the TD quote's ECDSA P-256 signature verifies under the attestation key; that key is bound by the
#             Quoting Enclave's report, which verifies under the PCK certificate; PCK ← Intel SGX PCK CA ←
#             Intel SGX Root CA, whose public key is PINNED. Intel's signed TCB info and QE identity (carried in
#             the evidence, signed under the same root) say this platform, TDX module and QE are UpToDate; the
#             PCK and intermediate certificates are not on Intel's signed CRLs. All judged at the search's time.
#   google    Google's signed launch endorsement (chained to the PINNED GCE-cc-tcb-root) lists the TD's MRTD:
#             the firmware that booted is a build Google published (binary only; its source is not public).
#   boot log  the in-TD event log (CCEL) replays to RTMR0..3 exactly; the first boot application measured is the
#             image the reference names; nothing was measured into RTMR2 or RTMR3; RTMR0 (what the HOST supplies:
#             ACPI tables, boot variables) is a value the reference pins for this machine shape.
#   binding   REPORTDATA == SHA-256(runtime data) ‖ 32 zero bytes, as on the AMD path; TD debug is off.
#
# Nothing here fetches anything. The Intel and Google documents travel in the evidence as UNTRUSTED bytes; every
# one is checked against the two pins below, so substituting any of them produces a FAIL.

INTEL_SGX_ROOT_SPKI_SHA256 = "a0af031289f5d5d4132f9186068a7fc13628633ba235777472e29b6b6c67a49e"
# SHA-256 over the SubjectPublicKeyInfo of "Intel SGX Root CA", as served at
# https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem (read 2026-10-31,
# identical to the copy google/go-tdx-guest embeds).
GCE_TCB_ROOT_SPKI_SHA256 = "910dcbe4b31f3d98d5179dca3b988611bb4b0cf9bc9e0ae8f23e411719544f1c"
# SHA-256 over the SubjectPublicKeyInfo of Google's GCE-cc-tcb-root, https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt
# (read 2026-10-31). It signs the launch endorsements in gs://gce_tcb_integrity.
TDX_PINS = {"intel_root": INTEL_SGX_ROOT_SPKI_SHA256, "gce_root": GCE_TCB_ROOT_SPKI_SHA256}

TDX_QUOTE_BODY = (("tee_tcb_svn", 16), ("mrseam", 48), ("mrsignerseam", 48), ("seam_attributes", 8),
                  ("td_attributes", 8), ("xfam", 8), ("mrtd", 48), ("mrconfigid", 48), ("mrowner", 48),
                  ("mrownerconfig", 48), ("rtmr0", 48), ("rtmr1", 48), ("rtmr2", 48), ("rtmr3", 48),
                  ("report_data", 64))
TDX_TD_ATTRIBUTES = bytes.fromhex("0000001000000000")   # little-endian: bit 28 SEPT_VE_DISABLE only
TDX_XFAM = bytes.fromhex("e702060000000000")
OID_SGX = "1.2.840.113741.1.13.1"
INTEL_QE_VENDOR_ID = bytes.fromhex("939a7233f79c4ca9940a0db3957f0607")
EV_EFI_BOOT_SERVICES_APPLICATION = 0x80000003
EV_NO_ACTION = 0x00000003
EV_EFI_VARIABLE_BOOT = 0x80000002
_TCG_DIGEST_LEN = {0x0004: 20, 0x000B: 32, 0x000C: 48, 0x000D: 64, 0x0012: 32}
ZERO48 = bytes(48)


def is_tdx_offer(offer: Any) -> bool:
    ev = (offer or {}).get("evidence") if isinstance(offer, dict) else None
    return isinstance(ev, dict) and ev.get("tee") == "intel-tdx"


def parse_tdx_quote(q: bytes) -> Dict[str, Any]:
    """TDX quote v4 (Intel TDX DCAP Quote Generation Library, ECDSA-256-with-P-256, certification data type 6)."""
    if len(q) < 636:
        raise ValueError("quote shorter than a v4 header + body")
    version, key_type, tee_type = struct.unpack_from("<HHI", q, 0)
    if version != 4 or key_type != 2 or tee_type != 0x81:
        raise ValueError(f"not a TDX v4 ECDSA-P256 quote (version {version}, key type {key_type}, tee {tee_type:#x})")
    if q[12:28] != INTEL_QE_VENDOR_ID:
        raise ValueError(f"quote names QE vendor {q[12:28].hex()}, not Intel's")
    body, o = {}, 48
    for name, n in TDX_QUOTE_BODY:
        body[name] = q[o:o + n]
        o += n
    (sig_len,) = struct.unpack_from("<I", q, 632)
    sd = q[636:636 + sig_len]
    if len(sd) != sig_len or sig_len < 134:
        raise ValueError("signature data truncated")
    sig, att_key = sd[0:64], sd[64:128]
    ctype, csize = struct.unpack_from("<HI", sd, 128)
    cd = sd[134:134 + csize]
    if ctype != 6 or len(cd) != csize:
        raise ValueError(f"certification data type {ctype} (expected 6, QE report certification data)")
    qe_report, qe_sig = cd[0:384], cd[384:448]
    (auth_len,) = struct.unpack_from("<H", cd, 448)
    qe_auth = cd[450:450 + auth_len]
    p = 450 + auth_len
    itype, isize = struct.unpack_from("<HI", cd, p)
    chain = cd[p + 6:p + 6 + isize]
    if itype != 5 or len(chain) != isize:
        raise ValueError(f"inner certification data type {itype} (expected 5, PCK certificate chain)")
    qe = {"cpusvn": qe_report[0:16], "miscselect": struct.unpack_from("<I", qe_report, 16)[0],
          "attributes": qe_report[48:64], "mrenclave": qe_report[64:96], "mrsigner": qe_report[128:160],
          "isvprodid": struct.unpack_from("<H", qe_report, 256)[0],
          "isvsvn": struct.unpack_from("<H", qe_report, 258)[0], "report_data": qe_report[320:384]}
    return {"header": q[0:48], "body": body, "signed": q[0:632], "signature": sig, "attestation_key": att_key,
            "qe_report_raw": qe_report, "qe_report": qe, "qe_signature": qe_sig, "qe_auth_data": qe_auth,
            "pck_chain_pem": chain}


def _x509_quiet():
    import warnings
    from cryptography import x509
    # Google's GCE-cc-tcb-root names its country "USA". cryptography warns about that (wording varies by
    # version); the warning says nothing about trust, and printed to a reader it reads like a defect.
    warnings.filterwarnings("ignore", message=".*Attribute's length.*")
    warnings.filterwarnings("ignore", message=".*Country names should be two characters.*")
    return x509


def tdx_pck_chain(q: Dict[str, Any]) -> list:
    x509 = _x509_quiet()
    certs = x509.load_pem_x509_certificates(q["pck_chain_pem"].rstrip(b"\x00"))
    if len(certs) != 3:
        raise ValueError(f"PCK chain carries {len(certs)} certificates, expected leaf, intermediate, root")
    return certs


def _cn_issuer(cert) -> str:
    from cryptography.x509.oid import NameOID
    a = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(a[0].value) if a else ""


def _der_tlv(data: bytes, i: int) -> Tuple[int, bytes, int]:
    tag, ln = data[i], data[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + ln], i + ln


def _der_seq(value: bytes) -> List[Tuple[int, bytes]]:
    out, i = [], 0
    while i < len(value):
        t, v, i = _der_tlv(value, i)
        out.append((t, v))
    return out


def _der_oid(v: bytes) -> str:
    parts = [v[0] // 40, v[0] % 40]
    n = 0
    for b in v[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def tdx_pck_extensions(cert) -> Dict[str, Any]:
    """FMSPC, PCE-ID, PCESVN and the 16 CPUSVN components from Intel's SGX extension in the PCK certificate."""
    from cryptography.x509 import ObjectIdentifier
    raw = cert.extensions.get_extension_for_oid(ObjectIdentifier(OID_SGX)).value.value
    _, top, _ = _der_tlv(raw, 0)
    out: Dict[str, Any] = {}
    for _t, item in _der_seq(top):
        (_, oid), (vt, val) = _der_seq(item)[:2]
        oid_s = _der_oid(oid)
        if oid_s == OID_SGX + ".2":
            comps: Dict[int, int] = {}
            for _t2, sub in _der_seq(val):
                (_, soid), (_, sval) = _der_seq(sub)[:2]
                k = int(_der_oid(soid).rsplit(".", 1)[1])
                if k <= 17:
                    comps[k] = int.from_bytes(sval, "big")
            out["sgx_tcb"] = [comps[k] for k in range(1, 17)]
            out["pcesvn"] = comps[17]
        elif oid_s == OID_SGX + ".3":
            out["pceid"] = val.hex()
        elif oid_s == OID_SGX + ".4":
            out["fmspc"] = val.hex()
    for k in ("sgx_tcb", "pcesvn", "pceid", "fmspc"):
        if k not in out:
            raise ValueError(f"PCK certificate SGX extension lacks {k}")
    return out


def _ecdsa_p256_raw_ok(public_key, sig64: bytes, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    if len(sig64) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big"))
    try:
        public_key.verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def _cert_ok_at(cert, at) -> bool:
    return cert.not_valid_before_utc <= at <= cert.not_valid_after_utc


def _issued_by(child, parent) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:                                   # noqa: BLE001 — any reason is "not issued by"
        return False


def _intel_signed_json(text: str, key: str) -> Tuple[Dict[str, Any], bytes, str]:
    """Intel PCS signs the exact bytes of the `tcbInfo` / `enclaveIdentity` value as it appears in the response.
    Re-serialising would change them, so the value is cut out of the document as written."""
    # SIGNED == PARSED, by construction. The object checked is parsed from the very bytes the signature covers,
    # and a duplicated key anywhere is refused: json.loads keeps the LAST of two equal keys, so a document
    # carrying Intel's signed tcbInfo followed by a forged one once verified the first and evaluated the second
    # (found by the adversarial review of 2026-10-31, demonstrated against the real fixture).
    def _no_dupes(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key in an Intel document")
        return dict(pairs)
    doc = json.loads(text, object_pairs_hook=_no_dupes)
    prefix = '{"' + key + '":'
    if (not text.startswith(prefix) or set(doc) != {key, "signature"} or not isinstance(doc.get(key), dict)
            or not isinstance(doc.get("signature"), str)):
        raise ValueError(f"not an Intel {key} document")
    _, end = json.JSONDecoder().raw_decode(text, len(prefix))
    raw = text[len(prefix):end]
    return json.loads(raw, object_pairs_hook=_no_dupes), raw.encode(), doc["signature"]


def _tdx_tcb_status(tcb_info: Dict[str, Any], body: Dict[str, bytes], ext: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """Intel's matching rule (as google/go-tdx-guest implements it): the first TCB level whose SGX components,
    PCESVN and TDX components are all ≤ this platform's; then the TDX module identity for the module's major
    version. Returns (platform status or None, module status or a note)."""
    svn = body["tee_tcb_svn"]
    level = None
    for lv in tcb_info.get("tcbLevels") or []:
        t = lv.get("tcb") or {}
        sgx = [int(c.get("svn", 0)) for c in t.get("sgxtcbcomponents") or []]
        tdx = [int(c.get("svn", 0)) for c in t.get("tdxtcbcomponents") or []]
        if len(sgx) != 16 or len(tdx) != 16:
            continue
        start = 2 if svn[1] > 0 else 0
        if (all(a >= b for a, b in zip(ext["sgx_tcb"], sgx)) and ext["pcesvn"] >= int(t.get("pcesvn", 1 << 30))
                and all(svn[i] >= tdx[i] for i in range(start, 16))):
            level = lv
            break
    if level is None:
        return None, "no TCB level of Intel's TCB info matches this platform"
    module = "no TDX module identity applies (module major version 0)"
    if svn[1] > 0:
        want = "TDX_" + bytes([svn[1]]).hex().upper()
        ident = next((m for m in tcb_info.get("tdxModuleIdentities") or [] if str(m.get("id", "")).upper() == want), None)
        if ident is None:
            module = f"Intel's TCB info carries no identity {want} for this TDX module"
        else:
            ml = next((x for x in ident.get("tcbLevels") or [] if svn[0] >= int((x.get("tcb") or {}).get("isvsvn", 1 << 30))), None)
            module = str(ml.get("tcbStatus")) if ml else f"no {want} TCB level matches module SVN {svn[0]}"
    return str(level.get("tcbStatus")), module


def check_tdx_intel(c: "Checks", q: Dict[str, Any], intel: Dict[str, Any], at, root_pin: str) -> bool:
    """Intel's half. Returns True only when every Intel row passed."""
    from cryptography.hazmat.primitives import serialization
    x509 = _x509_quiet()
    start = len(c.failed)
    try:
        leaf, inter, root = tdx_pck_chain(q)
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "Intel PCK certificate chain", f"missing or unparsable ({type(exc).__name__}: {str(exc)[:80]})")
        return False
    root_spki = hashlib.sha256(root.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    names_ok = (_cn(root) == "Intel SGX Root CA" and _cn(inter) in ("Intel SGX PCK Platform CA", "Intel SGX PCK Processor CA")
                and _cn(leaf) == "Intel SGX PCK Certificate")
    chain_ok = (names_ok and root_spki == root_pin and _issued_by(root, root) and _issued_by(inter, root) and _issued_by(leaf, inter)
                and all(_cert_ok_at(x, at) for x in (leaf, inter, root)))
    c.add(chain_ok, "Intel PCK certificate chain",
          f"PCK ← {_cn(inter)} ← {_cn(root)}; root public key SHA-256 {root_spki[:16]}… "
          + ("is the pinned Intel SGX Root CA; all three valid at the time checked" if chain_ok else
             ("is NOT the pinned Intel root" if root_spki != root_pin else
              "a certificate does not carry the name Intel gives that role" if not names_ok else
              "a link does not verify or a certificate is outside its validity")))
    qe = q["qe_report"]
    c.add(_ecdsa_p256_raw_ok(leaf.public_key(), q["qe_signature"], q["qe_report_raw"]), "Quoting Enclave report signed by the PCK key",
          "ECDSA P-256 over the 384-byte QE report verifies under the PCK certificate")
    bound = qe["report_data"] == hashlib.sha256(q["attestation_key"] + q["qe_auth_data"]).digest() + bytes(32)
    c.add(bound, "attestation key bound by the Quoting Enclave",
          "QE REPORTDATA == SHA-256(attestation key ‖ QE auth data) ‖ zeros" if bound else "the QE report does NOT bind this attestation key")
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        ak = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + q["attestation_key"])
        qs = _ecdsa_p256_raw_ok(ak, q["signature"], q["signed"])
    except Exception:                                       # noqa: BLE001
        qs = False
    c.add(qs, "TD quote signature", "ECDSA P-256 over the quote header and TD report verifies under the bound attestation key"
          if qs else "the quote's signature does NOT verify under its attestation key")
    # Intel's collateral: TCB info, QE identity, CRLs — untrusted transport, Intel-signed content.
    try:
        ext = tdx_pck_extensions(leaf)
        tcb_info, tcb_raw, tcb_sig = _intel_signed_json(intel["tcb_info"], "tcbInfo")
        qe_id, qe_raw, qe_sig = _intel_signed_json(intel["qe_identity"], "enclaveIdentity")
        signers = []
        for chain_pem in (intel["tcb_info_issuer_chain"], intel["qe_identity_issuer_chain"]):
            s = x509.load_pem_x509_certificates(chain_pem.encode())
            signers.append(s)
        root_crl = x509.load_der_x509_crl(base64.b64decode(intel["root_ca_crl"], validate=True))
        pck_crl = x509.load_der_x509_crl(base64.b64decode(intel["pck_crl"], validate=True))
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "Intel collateral (TCB info, QE identity, CRLs)", f"missing or unparsable ({type(exc).__name__}: {str(exc)[:80]})")
        return False

    def _signer_ok(chain: list) -> Optional[Any]:
        sgn = next((x for x in chain if _cn(x) == "Intel SGX TCB Signing"), None)
        if sgn is None or not _issued_by(sgn, root) or not _cert_ok_at(sgn, at):
            return None
        if root_crl.get_revoked_certificate_by_serial_number(sgn.serial_number) is not None:
            return None
        return sgn

    def _window(doc: Dict[str, Any]) -> bool:
        a, b = _parse_time(doc.get("issueDate")), _parse_time(doc.get("nextUpdate"))
        return a is not None and b is not None and a <= at <= b

    s1 = _signer_ok(signers[0])
    ok1 = (s1 is not None and _ecdsa_p256_raw_ok(s1.public_key(), bytes.fromhex(tcb_sig), tcb_raw)
           and tcb_info.get("id") == "TDX" and int(tcb_info.get("version", 0)) == 3 and _window(tcb_info))
    c.add(ok1, "Intel TCB info", f"signed by Intel SGX TCB Signing under the pinned root, TDX v3, issued {tcb_info.get('issueDate')}, "
          f"next update {tcb_info.get('nextUpdate')}" + ("" if ok1 else " — signature, signer, kind or validity window does NOT hold at the time checked"))
    s2 = _signer_ok(signers[1])
    ok2 = (s2 is not None and _ecdsa_p256_raw_ok(s2.public_key(), bytes.fromhex(qe_sig), qe_raw)
           and qe_id.get("id") == "TD_QE" and int(qe_id.get("version", 0)) == 2 and _window(qe_id))
    c.add(ok2, "Intel QE identity", f"signed by Intel SGX TCB Signing under the pinned root, TD_QE v2, next update {qe_id.get('nextUpdate')}"
          + ("" if ok2 else " — signature, signer, kind or validity window does NOT hold at the time checked"))
    crl_ok = (root_crl.issuer == root.subject and root_crl.is_signature_valid(root.public_key())
              and pck_crl.issuer == inter.subject and pck_crl.is_signature_valid(inter.public_key())
              and all(x.last_update_utc <= at <= (x.next_update_utc or at) for x in (root_crl, pck_crl)))
    revoked = [n for n, crl, cert in (("intermediate", root_crl, inter), ("PCK", pck_crl, leaf))
               if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None]
    c.add(crl_ok and not revoked, "Intel revocation lists",
          "Intel's root and PCK CRLs verify, were current at the time checked, and list neither the intermediate nor the PCK certificate"
          if crl_ok and not revoked else ("REVOKED: " + ", ".join(revoked) if revoked else "a CRL does not verify, is not Intel's, or was not current at the time checked"))
    body = q["body"]
    plat = (ext["fmspc"].lower() == str(tcb_info.get("fmspc", "")).lower() and ext["pceid"].lower() == str(tcb_info.get("pceId", "")).lower())
    tm = tcb_info.get("tdxModule") or {}
    try:
        seam_ok = (bytes.fromhex(tm.get("mrsigner", "")) == body["mrsignerseam"]
                   and bytes(a & b for a, b in zip(bytes.fromhex(tm.get("attributesMask", "")), body["seam_attributes"]))
                   == bytes.fromhex(tm.get("attributes", "")))
    except ValueError:
        seam_ok = False
    status, module = _tdx_tcb_status(tcb_info, body, ext)
    up = plat and seam_ok and status == "UpToDate" and module in ("UpToDate", "no TDX module identity applies (module major version 0)")
    c.add(up, "Intel TCB status (platform, TDX module)",
          f"FMSPC {ext['fmspc']}, platform {status or 'unmatched'}, TDX module {module}" + ("" if plat else "; the TCB info is for a DIFFERENT platform")
          + ("" if seam_ok else "; the TDX module's signer or attributes are NOT Intel's"))
    try:
        mask = int.from_bytes(bytes.fromhex(qe_id["miscselectMask"]), "little")
        qe_match = ((qe["miscselect"] & mask) == int.from_bytes(bytes.fromhex(qe_id["miscselect"]), "little")
                    and bytes(a & b for a, b in zip(bytes.fromhex(qe_id["attributesMask"]), qe["attributes"])) == bytes.fromhex(qe_id["attributes"])
                    and bytes.fromhex(qe_id["mrsigner"]) == qe["mrsigner"] and int(qe_id["isvprodid"]) == qe["isvprodid"])
    except (KeyError, ValueError):
        qe_match = False
    qlv = next((x for x in qe_id.get("tcbLevels") or [] if int((x.get("tcb") or {}).get("isvsvn", 1 << 30)) <= qe["isvsvn"]), None)
    qe_up = qe_match and qlv is not None and qlv.get("tcbStatus") == "UpToDate"
    c.add(qe_up, "Intel Quoting Enclave identity and status",
          f"QE is Intel's (MRSIGNER, product, attributes), ISVSVN {qe['isvsvn']}: {qlv.get('tcbStatus') if qlv else 'no matching level'}"
          if qe_match else "the Quoting Enclave is NOT the one Intel's signed identity describes")
    return len(c.failed) == start


def _pb_fields(data: bytes) -> List[Tuple[int, int, Any]]:
    """Minimal protobuf reader: (field, wire type, value) for varint (0) and length-delimited (2) fields."""
    out, i = [], 0
    def varint(j: int) -> Tuple[int, int]:
        n = s = 0
        while True:
            b = data[j]
            n |= (b & 0x7F) << s
            j += 1
            s += 7
            if not b & 0x80:
                return n, j
    while i < len(data):
        key, i = varint(i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(i)
        elif wt == 2:
            ln, i = varint(i)
            v, i = data[i:i + ln], i + ln
            if len(v) != ln:
                raise ValueError("truncated protobuf")
        elif wt == 5:
            v, i = data[i:i + 4], i + 4
        elif wt == 1:
            v, i = data[i:i + 8], i + 8
        else:
            raise ValueError(f"protobuf wire type {wt} not expected here")
        out.append((f, wt, v))
    return out


def check_tdx_google(c: "Checks", mrtd: bytes, blob: bytes, at, root_pin: str) -> Optional[Dict[str, Any]]:
    """Google's launch endorsement (gce-tcb-verifier's VMLaunchEndorsement): RSA-PSS SHA-256 over the serialized
    golden measurement, under a certificate issued by the pinned GCE-cc-tcb-root; the TD's MRTD must be listed."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    x509 = _x509_quiet()
    try:
        top = {f: v for f, _wt, v in _pb_fields(blob)}
        golden_raw, sig = top[1], top[2]
        golden = _pb_fields(golden_raw)
        g = {f: v for f, _wt, v in golden}
        cert = x509.load_der_x509_certificate(g[4])
        roots = x509.load_der_x509_certificates(g[6]) if hasattr(x509, "load_der_x509_certificates") else []
        if not roots:
            roots = x509.load_pem_x509_certificates(g[6]) if g.get(6, b"").startswith(b"-----") else [x509.load_der_x509_certificate(g[6])]
        tdx = {f: v for f, _wt, v in _pb_fields(g[8])} if 8 in g else {}
        listed = []
        for f, _wt, v in _pb_fields(g[8]) if 8 in g else []:
            if f == 2:
                m = {ff: vv for ff, _w, vv in _pb_fields(v)}
                listed.append((m.get(1), m.get(3)))
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "Google launch endorsement", f"missing or unparsable ({type(exc).__name__}: {str(exc)[:80]})")
        return None
    root = next((r for r in roots if hashlib.sha256(r.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest() == root_pin), None)
    try:
        cert.public_key().verify(sig, golden_raw, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        sig_ok = True
    except (InvalidSignature, Exception):                   # noqa: BLE001
        sig_ok = False
    chain_ok = root is not None and _issued_by(cert, root) and _cert_ok_at(cert, at)
    c.add(sig_ok and chain_ok, "Google launch endorsement",
          f"RSA-PSS signature by {_cn(cert)}, issued by the pinned GCE-cc-tcb-root" if sig_ok and chain_ok else
          ("the endorsement's signature does NOT verify" if not sig_ok else
           "the signing certificate does NOT chain to the pinned GCE-cc-tcb-root, or was not valid at the time checked"))
    found = [ram for ram, m in listed if m == mrtd]
    c.add(bool(found) and sig_ok and chain_ok, "firmware (MRTD) is a build Google endorsed",
          f"MRTD {mrtd.hex()[:16]}… is listed" + (f" (for {found[0]} GiB RAM)" if found[0] else "") + f", firmware SVN {tdx.get(1)}, firmware SHA-384 "
          f"{(g.get(5) or b'').hex()[:16]}… — a binary Google published; its source is not public" if found else
          f"MRTD {mrtd.hex()[:16]}… is NOT among the {len(listed)} measurements this endorsement lists")
    return {"firmware_sha384": (g.get(5) or b"").hex(), "firmware_svn": tdx.get(1)} if found else None


def tdx_replay_ccel(ccel: bytes) -> Tuple[List[bytes], List[Tuple[int, int, bytes]]]:
    """Replay the TCG2 crypto-agile event log the firmware leaves in the CCEL table. MR index 1..4 = RTMR0..3."""
    p = 0
    def u32() -> int:
        nonlocal p
        (v,) = struct.unpack_from("<I", ccel, p)
        p += 4
        return v
    u32(); u32(); p += 20
    # `n = u32(); p += n`, never `p += u32()`: Python reads p BEFORE the call advances it, which silently
    # desynchronises the parse (this exact slip cost a debugging round on 2026-10-31).
    n = u32(); p += n                                       # the Spec ID event, in the old SHA-1 format
    rt, events = [ZERO48] * 4, []
    while p + 8 <= len(ccel):
        mr, et = u32(), u32()
        if mr == 0xFFFFFFFF or (mr == 0 and et == 0):
            break
        dg = None
        for _ in range(u32()):
            (alg,) = struct.unpack_from("<H", ccel, p)
            p += 2
            ln = _TCG_DIGEST_LEN.get(alg)
            if ln is None:
                raise ValueError(f"event log digest algorithm {alg:#x} not known")
            if alg == 0x000C:
                dg = ccel[p:p + ln]
            p += ln
        n = u32(); data = ccel[p:p + n]; p += n
        if et == EV_NO_ACTION:
            continue                                        # informational (SP800-155 events): never extended
        if not 1 <= mr <= 4 or dg is None:
            raise ValueError(f"event for MR index {mr} without a SHA-384 digest")
        rt[mr - 1] = hashlib.sha384(rt[mr - 1] + dg).digest()
        events.append((mr - 1, et, dg, data))
    return rt, events


# edk2's marker for a boot option it created itself (EFI_BOOT_MANAGER_AUTO_CREATED_GUID): the only optional data
# a boot entry may carry here. Anything else would be handed to the image as its command line.
EDK2_AUTO_CREATED_BOOT_OPTION = bytes.fromhex("4eac0881119f594d850ee21a522c59b2")


def tdx_boot_options(events: List[Tuple[int, int, bytes, bytes]]) -> Tuple[bool, List[str]]:
    """Every Boot#### variable the firmware measured: its logged bytes hash to the measured digest, and it carries
    no load options beyond edk2's auto-created marker. Returns (ok, one line per entry)."""
    lines, ok = [], True
    for _i, et, dg, data in events:
        if et != EV_EFI_VARIABLE_BOOT:
            continue
        try:
            nl, dl = struct.unpack_from("<QQ", data, 16)
            name = data[32:32 + 2 * nl].decode("utf-16-le")
            vd = data[32 + 2 * nl:32 + 2 * nl + dl]
        except Exception:                                   # noqa: BLE001
            return False, ["a boot variable event is malformed"]
        if hashlib.sha384(vd).digest() != dg:
            ok = False
            lines.append(f"{name}: logged bytes do NOT hash to the measured digest")
            continue
        if not re.fullmatch(r"Boot[0-9A-Fa-f]{4}", name):
            continue
        try:
            fpl = struct.unpack_from("<H", vd, 4)[0]
            j = 6
            while vd[j:j + 2] != b"\0\0":
                j += 2
            desc = vd[6:j].decode("utf-16-le", "replace")
            opt = vd[j + 2 + fpl:]
        except Exception:                                   # noqa: BLE001
            return False, [f"{name}: unparsable load option"]
        clean = opt in (b"", EDK2_AUTO_CREATED_BOOT_OPTION)
        ok = ok and clean
        lines.append(f"{name} {desc!r}: " + ("no command line" if clean else f"CARRIES {len(opt)} bytes of load options"))
    return ok and bool(lines), lines


def check_tdx(c: "Checks", offer: Dict[str, Any], rd_bytes: bytes, *, at_iso: Optional[str],
              pins: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
    """Every hardware and firmware check of a TDX offer. Returns what identity needs (image hash, RTMR0) or None."""
    pins = pins or TDX_PINS
    ev = offer.get("evidence") or {}
    at = _parse_time(at_iso)
    if at is None:
        c.add(False, "time of the check", f"no parsable time ({at_iso!r}); Intel's and Google's documents cannot be judged current")
        return None
    try:
        raw = base64.b64decode(ev["quote"], validate=True)
        q = parse_tdx_quote(raw)
        ccel = base64.b64decode(ev["ccel"], validate=True)
        ends = offer.get("endorsements") if isinstance(offer.get("endorsements"), dict) else {}
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "TDX quote", f"missing or unparsable ({type(exc).__name__}: {str(exc)[:80]})")
        return None
    b = q["body"]
    want = hashlib.sha256(rd_bytes).digest() + bytes(32)
    bound = bool(rd_bytes) and b["report_data"] == want
    c.add(bound, "REPORTDATA binds runtime data", "REPORTDATA == SHA-256(runtime data) ‖ zeros: the TD's quote covers this runtime data"
          if bound else "REPORTDATA does NOT equal SHA-256(runtime data) ‖ zeros (or no runtime data)")
    debug = b["td_attributes"][0] & 1
    c.add(not debug, "TD debug disabled", f"TD attributes {b['td_attributes'].hex()}: DEBUG bit " + ("clear" if not debug else "SET — the host can read this TD's memory"))
    # v18 (machine review F6): the DEBUG bit alone left the rest of the host-chosen TD configuration unchecked. Every
    # Google Cloud TDX boot we have recorded (v8 to v17, 10 quotes) carries exactly these values; anything else fails
    # closed rather than being accepted. MROWNER is set per VM by the host and is not pinned: nothing in the TD reads it.
    attrs_ok = b["td_attributes"] == TDX_TD_ATTRIBUTES
    c.add(attrs_ok, "TD attributes as measured", f"TD attributes {b['td_attributes'].hex()}"
          + (" == the configuration we measured (only SEPT_VE_DISABLE set: not migratable, no PKS/KL/PERFMON)" if attrs_ok
             else f" differ from {TDX_TD_ATTRIBUTES.hex()}: the host started the TD in a configuration we have not measured"))
    xfam_ok = b["xfam"] == TDX_XFAM
    c.add(xfam_ok, "TD XFAM as measured", f"XFAM {b['xfam'].hex()}" + (" == the CPU-feature set we measured" if xfam_ok
          else f" differs from {TDX_XFAM.hex()}: a CPU-feature set we have not measured"))
    cfg_ok = b["mrconfigid"] == bytes(48) and b["mrownerconfig"] == bytes(48)
    c.add(cfg_ok, "TD config IDs empty", "MRCONFIGID and MROWNERCONFIG are zero: no host-supplied configuration is bound"
          if cfg_ok else "MRCONFIGID or MROWNERCONFIG is non-zero: the host bound a configuration we do not check")
    # A malformed document must read as a refusal, never as a traceback the caller might treat as "no answer".
    try:
        check_tdx_intel(c, q, ends.get("intel") or {}, at, pins["intel_root"])
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "Intel collateral (TCB info, QE identity, CRLs)", f"malformed ({type(exc).__name__}: {str(exc)[:80]})")
    fw = None
    try:
        gle = base64.b64decode(ends.get("google_launch_endorsement") or "", validate=True)
        fw = check_tdx_google(c, b["mrtd"], gle, at, pins["gce_root"])
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "Google launch endorsement", f"malformed ({type(exc).__name__}: {str(exc)[:80]})")
    try:
        rt, events = tdx_replay_ccel(ccel)
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "boot event log replays to the quote", f"unparsable event log ({type(exc).__name__}: {str(exc)[:80]})")
        return None
    replay = all(rt[i] == b[f"rtmr{i}"] for i in range(4))
    c.add(replay, "boot event log replays to the quote", f"{len(events)} events replay to RTMR0-3 exactly" if replay else
          "replaying the event log does NOT give the quote's RTMRs: " + ", ".join(f"RTMR{i}" for i in range(4) if rt[i] != b[f"rtmr{i}"]))
    apps = [dg.hex() for i, et, dg, _d in events if et == EV_EFI_BOOT_SERVICES_APPLICATION]
    late = [i for i, _et, _dg, _d in events if i in (2, 3)]
    quiet = not late and b["rtmr2"] == ZERO48 and b["rtmr3"] == ZERO48
    c.add(quiet, "nothing measured after the image", "RTMR2 and RTMR3 are empty: nothing extended them after the firmware handed over"
          if quiet else f"{len(late)} event(s) in RTMR2/RTMR3, or a non-zero register: something beyond the image was measured")
    opts_ok, opts = tdx_boot_options(events)
    # The image's command line pins its root filesystem. A boot entry carrying load options could hand the image a
    # different one; the entries are measured into RTMR0, and this reads what they say rather than trusting a pin.
    c.add(opts_ok, "firmware boot entries pass no command line", "; ".join(opts) if opts else "no boot entry was measured")
    c.add(len(apps) >= 1, "boot application measured", f"first EFI application {apps[0][:16]}… ({len(apps)} measured in total)"
          if apps else "the firmware measured NO boot application")
    return {"tee": "intel-tdx", "image_sha384": apps[0] if apps else None, "boot_apps": apps, "rtmr0": b["rtmr0"].hex(),
            "mrtd": b["mrtd"].hex(), "mrowner": b["mrowner"].hex(), "firmware": fw,
            "replayed": replay, "runtime_data_sha256": hashlib.sha256(rd_bytes).hexdigest()}


def check_tdx_identity(c: "Checks", rd: Dict[str, Any], info: Optional[Dict[str, Any]],
                       reference: Optional[Dict[str, Any]], at: Optional[str], live: bool = False) -> None:
    """The TDX twin of check_identity: the image that booted, the host-supplied configuration (RTMR0) and the
    index / encoder manifests, against the signed reference. Same refusals for no / development references."""
    name = "enclave identity (InferRoute's image, host configuration, index, encoders)"
    if isinstance(reference, dict) and reference.get("development"):
        c.add(False, name, "this reference is marked DEVELOPMENT — it was signed by a key that is not the production "
              "publication key, so it cannot establish that the enclave was InferRoute's.")
        return
    if reference is None:
        c.add(False, name, "NO REFERENCE SUPPLIED — this proves a genuine Intel TDX machine booted SOME image, NOT "
              "InferRoute's; obtain InferRoute's published reference out of band and rerun with --reference")
        return
    for field in ("tdx_image_sha384", "tdx_rtmr0", "index_manifest_sha256", "model_manifest_sha256"):
        if not isinstance(reference.get(field) or [], list):
            c.add(False, name, f"the reference's {field} is not a list of entries; it cannot identify anything")
            return
    img = (info or {}).get("image_sha384")
    # Only the FIRST application identifies the image. Any later one would be code the image chose to load,
    # which the image's own hash already decides; a reference cannot be satisfied by a second app.
    img_ok, img_why = (_ref_match(_ref_entries(reference, "tdx_image_sha384"), img, at, live) if img else (False, "no image measured"))
    # What the image may load after itself (its embedded kernel) is named by the same entry. A further EFI
    # application -- an add-on picked up from the boot disk, say -- is code the reference never vouched for.
    later = list((info or {}).get("boot_apps") or [])[1:]
    allowed = [[str(x).lower() for x in (e.get("loads") or [])] for e in reference.get("tdx_image_sha384") or []
               if isinstance(e, dict) and isinstance(e.get("loads") or [], list)
               and str(e.get("value", "")).lower() == str(img).lower()]
    if img_ok and later not in allowed:
        img_ok, img_why = False, (f"{img_why}, but it then loaded {len(later)} EFI application(s) "
                                  f"({', '.join(x[:12] + '…' for x in later) or 'none'}) that the reference entry does not name")
    elif img_ok and later:
        img_why += f", loading only what the reference names ({len(later)} application(s))"
    host = (info or {}).get("rtmr0")
    shapes = {str(e.get("value", "")).lower(): e.get("shape") for e in reference.get("tdx_rtmr0") or [] if isinstance(e, dict)}
    h_ok, h_why = (_ref_match(_ref_entries(reference, "tdx_rtmr0"), host, at, live) if host else (False, "no RTMR0"))
    if h_ok and shapes.get(str(host)):
        h_why += f", machine shape {shapes[str(host)]}"
    idx_ok, idx_why = _ref_match(_ref_entries(reference, "index_manifest_sha256", image=img), rd.get("index_manifest_sha256"), at, live) if rd else (False, "no runtime data")
    mdl_ok, mdl_why = _ref_match(_ref_entries(reference, "model_manifest_sha256"), rd.get("model_manifest_sha256"), at, live) if rd else (False, "no runtime data")
    c.add(img_ok and h_ok and idx_ok and mdl_ok, name,
          f"image: {img_why}; host configuration (RTMR0): {h_why}; index manifest: {idx_why}; encoder manifest: {mdl_why} — "
          f"against reference {reference.get('source') or '(unnamed)'} published {reference.get('published_at') or '?'}")


def load_tdx_image_module() -> Any:
    """tdx_image.py, loaded from beside this file: a vendored copy of this verifier needs no package,
    only that file next to it. Raises ImportError when it is absent."""
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tdx_image.py")
    spec = importlib.util.spec_from_file_location("ir_tdx_image", path) if os.path.isfile(path) else None
    if spec is None or spec.loader is None:
        raise ImportError(f"{path} is not beside this verifier")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_tdx_image(c: "Checks", info: Optional[Dict[str, Any]], image_report: Any) -> bool:
    """The PUBLISHED image behind this search (--tdx-image): the rows of tdx_image.py, re-anchored to the
    image this search's quote measured. Prefixed "image:" so a reader can tell them from the record's own rows.
    Returns the posture verdict: True only if every required image row PASSED and none FAILED."""
    make = getattr(image_report, "rows_for_measured_report", None)
    if make is not None:
        anchored = make(info)
        rows, verified, reasons = anchored.rows, anchored.posture_verified, dict(getattr(anchored, "reasons", {}))
        c.tdx_posture_state = anchored.state()
    else:
        rows, verified = image_report.rows_for_measured((info or {}).get("image_sha384"), (info or {}).get("boot_apps"))
        reasons, c.tdx_posture_state = {}, ("verified" if verified else "incomplete")
    for status, name, detail in rows:
        # A row that is not PASS says why, machine-readably: missing (an input the reader supplies), tool, malformed
        # (a supplied file that could not be read as what it should be), or differs. The checker names its own flags;
        # this program's are --tdx-source and --tdx-root-tree.
        detail = re.sub(r"(?<![\w-])--source\b", "--tdx-source", re.sub(r"(?<![\w-])--root-tree\b", "--tdx-root-tree", detail))
        why = f" [{reasons[name]}]" if status != "PASS" and name in reasons else ""
        c.add(None if status == "SKIP" else status == "PASS", f"image: {name}", detail + why)
    c.tdx_posture_verified = verified
    return verified


def check_hardware(c: "Checks", offer: Dict[str, Any], rd: Dict[str, Any], rd_bytes: bytes, *, pins: Dict[str, str],
                   uvm_root: str, uvm_min_svn: int, policy_b64: Optional[str] = None,
                   min_tcb: Optional[Dict[str, Dict[str, int]]] = None,
                   floor_skip: Optional[str] = None,
                   floor_source: str = "configured") -> Optional[Dict[str, Any]]:
    """The AMD and Microsoft half: REPORT_DATA binds this runtime data, the report verifies under a VCEK
    that chains to a PINNED AMD root, the utility VM is endorsed by Microsoft and its measurement is the
    one in the report, and any policy shipped alongside hashes to HOST_DATA. Returns the parsed report."""
    p = None
    try:
        report = base64.b64decode(offer["evidence"], validate=True)
        p = parse_report(report)
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "SNP report", f"missing or unparsable ({type(exc).__name__})")
    if p is not None:
        want = hashlib.sha256(rd_bytes).digest() + b"\x00" * 32
        bound = bool(rd) and p["report_data"] == want
        c.add(bound, "REPORT_DATA binds runtime data",
              "REPORT_DATA == SHA-256(runtime data) ‖ zeros: the chip signed over this runtime data" if bound
              else "REPORT_DATA does NOT equal SHA-256(runtime data) ‖ zeros (or no runtime data)")
        try:
            certs = load_certs(base64.b64decode(offer["endorsements"], validate=True))
            from cryptography.hazmat.primitives import serialization
            pem = lambda cs: b"".join(x.public_bytes(serialization.Encoding.PEM) for x in cs)  # noqa: E731
            check_amd(c, p, pem(certs[:1]), pem(certs[1:]), pins, min_tcb,
                      floor_source=floor_source, floor_skip=floor_skip)
        except Exception as exc:                            # noqa: BLE001
            c.add(False, "AMD endorsements", f"missing or unparsable ({type(exc).__name__})")
        try:
            meas = check_uvm(c, base64.b64decode(offer["uvm_endorsements"], validate=True), uvm_root, uvm_min_svn)
        except Exception as exc:                            # noqa: BLE001
            meas = None
            c.add(False, "UVM endorsement", f"missing or unparsable ({type(exc).__name__})")
        if meas is not None:
            c.add(p["measurement"] == meas, "MEASUREMENT is the endorsed utility VM",
                  f"report MEASUREMENT {p['measurement'].hex()[:16]}… {'==' if p['measurement'] == meas else '!='} endorsed launch measurement "
                  "(this endorses Microsoft's utility VM, not InferRoute's container)")
        pol = policy_b64
        if pol:
            try:
                hd = sha256_hex(base64.b64decode(pol))
                c.add(hd == p["host_data"].hex(), "archived policy matches the report (consistency)",
                      f"SHA-256(archived policy) {hd[:16]}… {'==' if hd == p['host_data'].hex() else '!='} HOST_DATA — agreement within the bundle, not identity")
            except Exception:                               # noqa: BLE001
                c.add(False, "archived policy matches the report (consistency)", "policy in bundle is not valid base64")
        else:
            c.add(None, "archived policy matches the report (consistency)", "no policy archived in the bundle")
    return p


def check_identity(c: "Checks", rd: Dict[str, Any], p: Optional[Dict[str, Any]],
                   reference: Optional[Dict[str, Any]], at: Optional[str], live: bool = False) -> None:
    """The only check that separates InferRoute's enclave from anyone else's Azure confidential container:
    HOST_DATA and the manifest hashes against values obtained OUT OF BAND. `at` is the moment the claim is
    about — a statement's own time when checking a record, and now when checking a live enclave.

    Mirrors the live verifier's ruling (aci_evidence: an unpinned policy is a FAILING step). Each reference
    entry may carry a validity window or be retired; a match that is not CURRENT at `at` fails, and the row
    says which entry matched and why."""
    if isinstance(reference, dict) and reference.get("development"):
        c.add(False, "enclave identity (InferRoute's policy, index, encoders)",
              "this reference is marked DEVELOPMENT — it was signed by a key that is not the production "
              "publication key, so it cannot establish that the enclave was InferRoute's. Obtain the "
              "production reference from your engagement letter.")
    elif reference is None:
        c.add(False, "enclave identity (InferRoute's policy, index, encoders)",
              "NO REFERENCE SUPPLIED — this bundle proves a genuine Azure confidential container, NOT InferRoute's; "
              "obtain InferRoute's published reference out of band and rerun with --reference")
    else:
        # the manifest hashes come from the runtime data the hardware bound, never from the statement:
        # the question is what the ENCLAVE committed to, not what a record says about it
        idx, mdl = rd.get("index_manifest_sha256"), rd.get("model_manifest_sha256")
        pol_ok, pol_why = (_ref_match(_ref_entries(reference, "policy_sha256"), p["host_data"].hex(), at, live) if p is not None
                           else (False, "no report"))
        idx_ok, idx_why = _ref_match(_ref_entries(reference, "index_manifest_sha256"), idx, at, live) if rd else (False, "no runtime data")
        mdl_ok, mdl_why = _ref_match(_ref_entries(reference, "model_manifest_sha256"), mdl, at, live) if rd else (False, "no runtime data")
        c.add(pol_ok and idx_ok and mdl_ok, "enclave identity (InferRoute's policy, index, encoders)",
              f"policy: {pol_why}; index manifest: {idx_why}; encoder manifest: {mdl_why} — against reference "
              f"{reference.get('source') or '(unnamed)'} published {reference.get('published_at') or '?'}"
              # Only claim a time was tested when some entry actually carries a window. With none, every
              # match is current by default and "at the search's time X" reads as a check that did not
              # happen — flagged by an auditor on 25 Sep as decorative, which on this record it was.
              + (f", at {'the time of this check' if live else SEARCH_TIME_LABEL} {at}"
                 if at and _ref_windowed(reference) else ""))



def reference_firmware_floors(reference: Optional[Dict[str, Any]]) -> Optional[Dict[str, Dict[str, int]]]:
    """Read declared firmware requirements without silently dropping malformed values.

    Absence is not a floor. A present but unusable declaration is an error, not permission to continue
    without the requested check. This validates the requirement's shape, not its security adequacy.
    """
    if reference is None or "min_tcb" not in reference:
        return None
    floors = reference["min_tcb"]
    # Windowed declarations are kept as entries so their validity is evaluated against each
    # statement's signed started_utc, just like policy and manifest identities.
    if isinstance(floors, list):
        if not floors:
            raise ValueError("min_tcb entries must be a non-empty list")
        combined: Dict[str, Dict[str, int]] = {}
        for entry in floors:
            if not isinstance(entry, dict) or not isinstance(entry.get("value"), dict):
                raise ValueError("windowed min_tcb entries need a product mapping in value")
            vf = _parse_time(entry.get("valid_from"))
            vt_raw = entry.get("valid_to")
            vt = _parse_time(vt_raw) if vt_raw else None
            if vf is None or (vt_raw is not None and vt is None):
                raise ValueError("windowed min_tcb entries need parseable valid_from and optional valid_to")
            if vt is not None and vt < vf:
                raise ValueError("min_tcb valid_to must not precede valid_from")
            if "retired" in entry and type(entry["retired"]) is not bool:
                raise ValueError("min_tcb retired must be a boolean when present")
            parsed = _validate_firmware_floor_mapping(entry["value"])
            for product, levels in parsed.items():
                dst = combined.setdefault(product, {})
                for key, value in levels.items():
                    dst[key] = max(dst.get(key, 0), value)
        return combined
    return _validate_firmware_floor_mapping(floors)


def _validate_firmware_floor_mapping(floors: Any) -> Dict[str, Dict[str, int]]:
    if not isinstance(floors, dict) or not floors:
        raise ValueError("min_tcb must be a non-empty product-to-level mapping")
    out: Dict[str, Dict[str, int]] = {}
    for product, levels in floors.items():
        if not isinstance(product, str) or not product.strip() or not isinstance(levels, dict) or not levels:
            raise ValueError("min_tcb needs a named product and non-empty levels")
        if any(key not in OID_TCB or type(value) is not int or not 0 <= value <= 255
               for key, value in levels.items()):
            raise ValueError("min_tcb levels must be known SPL names with integer values from 0 to 255")
        if not any(levels.values()):
            raise ValueError("an all-zero min_tcb floor cannot constrain firmware")
        out[product] = dict(levels)
    return out


def reference_firmware_floor_at(reference: Optional[Dict[str, Any]], at_iso: Optional[str]
                                ) -> Tuple[Optional[Dict[str, Dict[str, int]]], Optional[str]]:
    """Return only the authenticated firmware floor active when this operation ran.

    Flat legacy values lack a validity start and cannot establish a historical threshold. valid_from
    and valid_to are inclusive UTC instants; absent/null valid_to is open-ended. A normal end preserves
    applicability within the old window. retired=true is an explicit retroactive revocation and removes
    that entry from every window.
    """
    if reference is None or "min_tcb" not in reference:
        return None, None
    raw = reference["min_tcb"]
    if isinstance(raw, dict):
        _validate_firmware_floor_mapping(raw)
        return None, "reference firmware floor has no validity window; historical applicability is unproven"
    if not isinstance(raw, list) or not raw:
        raise ValueError("min_tcb must be a product mapping or a non-empty list of windowed entries")
    at = _parse_time(at_iso)
    if at is None:
        return None, f"reference firmware floor cannot be time-scoped because started_utc {at_iso!r} is not parseable"
    active: List[Dict[str, Dict[str, int]]] = []
    reasons: List[str] = []
    for entry in raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("value"), dict):
            raise ValueError("windowed min_tcb entries need a product mapping in value")
        _validate_firmware_floor_mapping(entry["value"])
        if "retired" in entry and type(entry["retired"]) is not bool:
            raise ValueError("min_tcb retired must be a boolean when present")
        if entry.get("retired", False):
            reasons.append("floor entry is retired")
            continue
        vf_raw, vt_raw = entry.get("valid_from"), entry.get("valid_to")
        vf = _parse_time(vf_raw) if vf_raw else None
        vt = _parse_time(vt_raw) if vt_raw else None
        if not vf_raw or vf is None or (vt_raw is not None and vt is None):
            reasons.append("floor entry has a missing or invalid validity window")
        elif vt is not None and vt < vf:
            reasons.append("floor entry valid_to precedes valid_from")
        elif at < vf:
            reasons.append(f"search predates floor valid_from {vf_raw}")
        elif vt is not None and at > vt:
            reasons.append(f"search is after floor valid_to {vt_raw}")
        else:
            active.append(_validate_firmware_floor_mapping(entry["value"]))
    if not active:
        return None, "no authenticated firmware floor was active at this search time" + (
            ": " + "; ".join(reasons) if reasons else "")
    merged: Dict[str, Dict[str, int]] = {}
    for floors in active:
        for product, levels in floors.items():
            dst = merged.setdefault(product, {})
            for key, value in levels.items():
                dst[key] = max(dst.get(key, 0), value)
    return merged, None

def effective_firmware_floors(reference_floors: Optional[Dict[str, Dict[str, int]]],
                              explicit_floors: Optional[Dict[str, Dict[str, int]]]) -> Dict[str, Dict[str, int]]:
    """Combine reference and CLI floors without allowing a CLI value to weaken the signed reference.

    TCB levels are compared componentwise, so the effective requirement for each product/level is
    the maximum of the supplied minima. A CLI floor may add a product or tighten a requirement.
    """
    out = {product: dict(levels) for product, levels in (reference_floors or {}).items()}
    for product, levels in (explicit_floors or {}).items():
        target = out.setdefault(product, {})
        for level, value in levels.items():
            target[level] = max(target.get(level, value), value)
    return out


def check_reference_firmware_before_sealing(c: Checks, offer: Dict[str, Any],
                                            reference: Optional[Dict[str, Any]], *,
                                            pins: Optional[Dict[str, str]] = None) -> None:
    """Enforce a declared reference floor against authenticated AMD evidence before disclosure.

    The caller authenticates the reference and verifies the full offer separately. This check does
    not replace identity, runtime-data/key binding, Microsoft endorsements, or revocation checks.
    An explicit check for a DIFFERENT product is not a successful check for the offered machine.
    """
    name = "reference firmware floor before sealing"
    try:
        if reference is None or "min_tcb" not in reference:
            return  # No new success row for a reference that requested no firmware check.
        # AT OFFER TIME, not flattened: sealing to a live enclave must compare against the floor in
        # force right now. The flattened maximum could refuse a current offer over a window that has
        # not opened, or accept one under a window that has closed.
        import datetime
        floors, floor_skip = reference_firmware_floor_at(
            reference, datetime.datetime.now(datetime.timezone.utc).isoformat())
        if floor_skip or floors is None:
            c.add(False, name, "refusing to seal: " + (floor_skip or "no active firmware floor"))
            return
        from cryptography.hazmat.primitives import serialization
        report = parse_report(base64.b64decode(offer["evidence"], validate=True))
        certs = load_certs(base64.b64decode(offer["endorsements"], validate=True))
        pem = lambda cs: b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in cs)
        checked = Checks()
        check_amd(checked, report, pem(certs[:1]), pem(certs[1:]),
                  pins if pins is not None else AMD_ARK_SPKI_SHA256, floors)
        floor_rows = [(status, detail) for status, step, detail in checked.rows
                      if step == "configured firmware TCB floor"]
        ok = not checked.failed and len(floor_rows) == 1 and floor_rows[0][0] == "PASS"
        c.add(ok, name, "the authenticated report meets the reference's declared minimum for this product"
              if ok else "refusing to seal: the declared firmware requirement was not verified for this "
              "machine; " + "; ".join(checked.failed + [detail for _, detail in floor_rows]))
    except Exception as exc:  # noqa: BLE001 — missing/unreadable/malformed evidence must refuse before send
        c.add(False, name, f"refusing to seal: firmware requirement or evidence is invalid ({type(exc).__name__})")


def _load_ai_receipt_verifier():
    """verify_ai_receipt.py, when it sits beside this program (in a record) or in this package. None otherwise."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import verify_ai_receipt                          # type: ignore
        return verify_ai_receipt
    except Exception:                                   # noqa: BLE001 — absent or unimportable: say so, never guess
        return None


# The plain paragraph for ONE AI conversation (one receipt). Fixed sentences are the lane's permanent limits; every
# sentence about THIS session (its numbers, its build rows, a refusal, Intel's status) is generated from that receipt
# and its rows, so a sentence that is false for this receipt is not printed. Reviewed 2 Nov: Kimi K2.6 rounds 1-8 on
# mac-papa and two independent code-reading reviews (fable).
_FINGERPRINT_NAMES = {"MRTD": "the firmware measurement", "RTMR1": "measurement two", "RTMR2": "measurement three",
                      "RTMR3": "measurement four"}

PLAIN_AI_OPEN = (
    "About your conversation with the AI assistant (that this receipt is the one for this conversation is the app's "
    "own index, which nothing signs): the Anteriora app on your computer says {claim}. That is only the app's own "
    "claim. Before any message leaves your computer, the app can read it in plain text, and the app is software "
    "InferRoute publishes and updates; if the app or an update of it were faulty or malicious, none of these checks "
    "would show it, because they look only at the remote machines.")
PLAIN_AI_OPEN_EMPTY = (
    "About this AI conversation (that this receipt is the one for this conversation is the app's own index, which "
    "nothing signs): the Anteriora app recorded no request sent in it. Had you sent messages, the app could have read"
    " them in plain text before encrypting them, and the app is software InferRoute publishes and updates; if the app"
    " or an update of it were faulty or malicious, none of these checks would show it, because they look only at the "
    "remote machines. What follows describes the machine(s) it had checked and was prepared to use; no text of yours "
    "reached any of them in this conversation, by the app's own record, which is only the app's own claim.")
PLAIN_AI_SESSION = (
    "By the app's own count, this conversation began sending {requests} request(s) {window}; InferRoute states that "
    "each request carries the whole conversation so far, and that a request the relay or gateway then refused is "
    "still counted; the app selected {machines} distinct machine(s) for it{credit}. This receipt is designed to "
    "contain no message text, but it does show when the conversation ran, which machine(s) the app selected for it, "
    "the identities of their graphics chips, any machines the receipt records as examined and rejected, how much was "
    "sent (byte and token counts), a cost estimate, error counts and a self-reported, timestamped log of the app's "
    "own checks, switches and retries (not signed by anyone, though this check confirmed it is consistent with the "
    "evidence files and counts above), though not the words; these times and identifiers could be matched against the"
    " relay's or the operator's own logs. The app writes the end time when it last touched the record, which can be "
    "after the last message or, if the app was closed while a reply was arriving, before that reply.")
PLAIN_AI_SESSION_EMPTY = (
    "By the app's own count it sent no request in this conversation, which ran {window}; the app selected {machines} "
    "distinct machine(s) for it. This receipt is designed to contain no message text, but it does show when the "
    "conversation ran, which machine(s) the app selected, the identities of their graphics chips, any machines the "
    "receipt records as examined and rejected, and a self-reported, timestamped log of the app's own checks (not "
    "signed by anyone); these times and identifiers could be matched against the relay's or the operator's own logs.")
PLAIN_AI_SESSION_NOCOUNT = (
    "The app's record of this conversation carries no count of requests; it ran {window}, with {machines} distinct "
    "machine(s) selected for it.")
PLAIN_AI_REFUSED = (
    "In this conversation the app itself stopped trusting a machine, or found none it could trust, at {refused_at} by"
    " its own record; this record checks only that the event lies inside the conversation's time window. This record "
    "does not check whether the app sent further requests after that moment; by the app's own record it re-checks a "
    "machine's evidence before the first request that comes more than half an hour after the last check, and on a "
    "timer when the app is idle; if that re-check fails, by InferRoute's account the app still sends that request and"
    " the next on the older evidence, and stops only at the third failure in a row. For a machine the app kept after "
    "a re-check, the record carries only the first check's evidence; a machine selected after a re-check has its own "
    "row and its own check above. By InferRoute's account, requests sent after that moment carry none of the app's "
    "notes to the program; this record does not check what they carry.")
PLAIN_AI_KEY = (
    "What this record can check is each machine, meaning a protected virtual machine rather than a whole server. Each"
    " machine's signed report contains a fingerprint (a short code computed from the key, not a biometric) of the "
    "public key that messages to it are encrypted to, combined with the app's challenge for this conversation (a "
    "random number the app sent so the machine had to answer freshly), and this record checks that fingerprint "
    "against the key the app recorded when it selected that machine ({rotation}); the report contains a fingerprint "
    "that fixes that public key, but does not show where the matching private key was made or kept. Each report also "
    "answered a challenge the app says it drew for this conversation, so it is not a report made before that "
    "challenge existed. Whether the app really encrypted your messages to that key is again only the app's claim, and"
    " no machine signs anything per message, so nothing from the machines that this record can re-check shows that "
    "they received yours; the app's own counts of replies it could decrypt are its word that the holder of that key "
    "answered.")
PLAIN_AI_WHO_CHECKS = (
    "The check itself was written and published by InferRoute, the company behind the Anteriora app; anyone can run "
    "it again on this record, but it is not an independent audit. Intel's and NVIDIA's certificate chains and "
    "signatures in the rows above are checked against fingerprints of keys that InferRoute built into this check: "
    "Intel's root key, NVIDIA's device-identity root key for the graphics chips, and, for NVIDIA's attestation "
    "service, an intermediate key to which the certificates the app kept are tied (anyone can compare them with the "
    "ones Intel and NVIDIA publish), and the expected software measurements the machines are compared with were "
    "supplied by InferRoute, which also makes the app{relay}; so for most of what follows you rely on InferRoute's "
    "own records and code.")
PLAIN_AI_MACHINE = (
    "For each machine, this record shows that it was a genuine Intel TDX machine with its debug mode off, and does "
    "not show that {text} was protected by the memory encryption such machines provide; debug mode, by Intel's "
    "design, which this record relies on rather than checks, cannot be switched on later for the life of that virtual"
    " machine. That kind of machine has its memory encrypted by Intel's hardware against the company running the "
    "physical machine, and debug mode is a way that company could otherwise read it; the limits are described below. "
    "It shows that the software the machine started from matched four measurements (fingerprints of its start-up "
    "software) {provenance} Intel's own published status for this hardware was '{tcb_word}' {tcb_scope} at the time, "
    "and for the Intel component that signs such reports '{qe_word}', and Intel's lists of revoked certificates were "
    "checked.")
PLAIN_AI_BUILD_REPRODUCED = (
    "For {n_repro} of the four measurements InferRoute states that it recalculated {it} itself from files published "
    "by the AI operator; the record carries that statement, not the recalculation{rtmr3_note}.")
PLAIN_AI_BUILD_RECORDED = (
    "The matched entry does not say how InferRoute obtained {rest_lower}; for {that} you rely on InferRoute's record.")
PLAIN_AI_BUILD_RUNTIME = (
    "These measurements come from a record signed by InferRoute's publication key, which says nothing about how "
    "InferRoute obtained them.")
PLAIN_AI_BOOTCONF = (
    "The part of the start-up record that the company running the physical machine supplies itself (its boot "
    "configuration) was not compared by this record (see the 'not recomputed' rows above, which list what this check "
    "did not or could not verify); by the app's record, it compared it only against the AI operator's own published "
    "list. The AI operator is, by InferRoute's account, the company that operates these machines and from which "
    "InferRoute buys access to them; the rows above show a name in the certificate that signed each machine's "
    "evidence, a name this check reads but does not verify. The machine's report commits to the key behind that "
    "certificate, as it does to the encryption key; where its private half was kept is, again, not shown.")
PLAIN_AI_TCB_HARDENING = (
    "For at least one machine, Intel's status for its hardware was 'software hardening needed': Intel accepts the "
    "hardware as genuine but relies on software protections against known weaknesses, which this record does not check.")
PLAIN_AI_GPU = (
    "NVIDIA's certificates identify the graphics chips as genuine (nothing checked shows that they are attached to "
    "that machine: the machine's own software put their reports into its signed evidence), and NVIDIA's automated "
    "attestation service reported, about these chips only, that their driver and firmware matched NVIDIA's published "
    "reference for their versions and were running with secure boot on and debug off. That service's report says "
    "nothing about whether the chips were in their confidential-computing mode, the setting meant to stop those who "
    "run the physical machine from reading what the chips work on; if it was off, they might have been able to read "
    "{text} while the chips processed it, and this record cannot tell you whether it was on.")
PLAIN_AI_PROGRAM = (
    "The AI program your messages {were} addressed to, and that holds the key to decrypt them, is chosen by the AI "
    "operator and is not among the software the machine's report measures (by InferRoute's account the operator "
    "fetches it from its own servers and loads it only after the machine's start-up measurements were taken), so the "
    "report does not say which program it was, and the operator can change it at any time without anything in this "
    "kind of record showing the change. That program necessarily reads every message in plain text in order to answer"
    " it; by InferRoute's account of how the app works, which no row here checks, with every request sent while the "
    "app still rated this conversation confidential, the app {sends} it a note of its own, naming the machine, the AI"
    " model and {record_file}, together with the list of checks that passed, the receipt's stated limitations, and "
    "instructions on how to answer questions about privacy, and because the AI operator chooses it, the operator "
    "could make it keep or send on that text; this record cannot tell you what it {did} or whether it kept it.")
PLAIN_AI_VERDICT_ONLY = (
    "The app's record gives this conversation a verdict other than 'confidential' but records no event or time for it; "
    "this record checks nothing about that verdict.")
PLAIN_AI_PATH_RELAY = (
    "InferRoute operates a relay and, by InferRoute's account, the AI operator a gateway that the app says {carried} "
    "your encrypted messages. By InferRoute's account of how the app and relay work, which no row here checks, the "
    "relay could see which InferRoute account sent them, from which network address, and this conversation's id, and "
    "both could see when, how much, which AI model and which machine; after each reply the relay also receives from "
    "the app a billing report (the conversation's id, the model, the machine, counts of the word-pieces sent and "
    "received, and the reply time), and this record checks none of that, nor whether either logs it, or for how long,"
    " nor where the relay and gateway are.")
PLAIN_AI_PATH_OTHER = (
    "The app's record names the carrier of the encrypted messages as '{carrier}'; this record checks nothing about who "
    "carried them or what they could see.")
PLAIN_AI_PATH_DIRECT = (
    "By the app's record it {sent} your encrypted messages straight to the AI operator's gateway using your own "
    "account key with that operator (a key for access, not the one your messages were encrypted to), not through "
    "InferRoute's relay. By InferRoute's account of how the app works, which no row here checks, the gateway could "
    "see which account sent them, from which network address (the app contacts the gateway directly from your "
    "computer to find machines, fetch their evidence and send requests, and checks that evidence with Intel's and "
    "NVIDIA's services itself, so the gateway sees the address even when no request is sent), when, how much, which "
    "AI model and which machine, and this record checks none of that, nor whether it logs it, or for how long, nor "
    "where it is.")
PLAIN_AI_PROVENANCE_LIST = (
    "InferRoute supplied ({status}), as InferRoute's list stood when this record was exported; a flaw InferRoute "
    "finds in that software later will not show here.")
PLAIN_AI_PROVENANCE_RUNTIME = (
    "carried in a row InferRoute signed and the app kept at the time; that build is not on the list InferRoute "
    "shipped inside this check, so this check can compare it only against InferRoute's run-time signature, not "
    "against a list you can read; a flaw InferRoute finds in that software later will not show here.")
PLAIN_AI_STOPPED = (
    "The app stopped trusting a machine in this conversation at {ts} because, by its own record, {why}; this record "
    "checks only that the stop and the failures recorded before it lie inside the conversation's time window. This "
    "record does not check whether the app sent further requests after that moment; by the app's own record it "
    "re-checks a machine's evidence before the first request that comes more than half an hour after the last check, "
    "and on a timer when the app is idle; if that re-check fails, by InferRoute's account the app still sends that "
    "request and the next on the older evidence, and stops only at the third failure in a row. For a machine the app "
    "kept after a re-check, the record carries only the first check's evidence; a machine selected after a re-check "
    "has its own row and its own check above. By InferRoute's account, requests sent after that moment carry none of "
    "the app's notes to the program; this record does not check what they carry.")
PLAIN_AI_LOOKUPS = (
    "To check the machines, the app itself asked NVIDIA's online service, and Intel's unless it had asked Intel about"
    " the same hardware family within the previous ten minutes, from your computer (this check requires, by the app's"
    " own timestamps, both answers to have been fetched within a quarter-hour of the moment the machine was "
    "selected), so each saw your computer's address, the time and that the request came from InferRoute's app, Intel "
    "also received the identity of each machine's hardware family, and NVIDIA also received the identities of the "
    "chips in each machine the app had found genuine and might use, which could let it tell which machines you might "
    "use; neither received any message text.")
PLAIN_AI_OPENED_EMPTY = (
    "By InferRoute's account, even with no request sent the relay saw this conversation being opened from your "
    "InferRoute account.")
PLAIN_AI_PROVENANCE_MIXED = (
    "InferRoute supplied, from the list it shipped inside this check or, for some machines, from a row it signed and the "
    "app kept at the time; a flaw InferRoute finds in that software later will not show here.")
PLAIN_AI_OLD_LIMITATIONS = (
    "This receipt's own limitation texts, written by the version of the app that ran this conversation and sent to the "
    "program with every request, say the hardware proves your words were readable nowhere else in transit and that "
    "relays cannot see the words; that is the app's claim about its own encryption, which this check does not "
    "establish, and later versions of the app no longer say it.")
PLAIN_AI_FAILED_RECHECK = (
    "By the app's own record, a machine it had used failed a later re-check at {ts} and the app switched; the record "
    "carries only that machine's first evidence.")
PLAIN_AI_HOSTS = (
    "The machines themselves belong to other companies or individuals (by InferRoute's account, hardware rented to "
    "the AI operator's decentralised network, which calls them miners) who host the physical hardware for the AI "
    "operator. Intel's hardware protection, which this record shows the machines had, closes one way those hosts "
    "could read a machine's memory, but does not rule out others, such as measuring the chips' behaviour from outside"
    " or physically tampering with the hardware, and this record does not say which country the machines were in. "
    "Whoever runs a physical machine could see when and how much encrypted traffic reached it; by InferRoute's "
    "account that traffic arrives from the AI operator's gateway, not from your computer, so the host would not see "
    "your network address unless the gateway passes it on, which this record does not check.")
PLAIN_AI_SUMMARY = (
    "In short: this record does not establish whether {text} was exposed or protected; nothing in it shows that "
    "{text} was exposed, and nothing in it shows that it was not. What it establishes is about the machines, not "
    "about {text}: they were genuine Intel TDX machines with debug mode off, their starting software matched "
    "measurements {supplied}, and each machine's report, made in answer to the app's challenge, carried the "
    "fingerprint of a public key that matched the key the app says it used; NVIDIA's report on the graphics chips "
    "carried a value derived from that challenge and that key, which this record checks. NVIDIA's report said nothing"
    " about the chips' confidential-computing mode. Intel's debug mode being off for each machine (for its whole "
    "life, by Intel's design), and the chips' debug mode being off when NVIDIA reported, rule out reading memory "
    "through those modes, not by other means.")
PLAIN_AI_ASK = (
    "Because it checks only the machines, not what {happened} to text sent to them afterwards, this record does not "
    "say, and InferRoute has not stated in it, the following, so ask the AI operator and InferRoute directly: how "
    "long they keep any copy of your messages or of their timing, whether messages are used to train AI models, "
    "whether backups are kept and where, in which country {places} were, who hosted the physical machines, whether a "
    "data-processing agreement or standard contractual clauses cover the transfer of your messages to the countries "
    "where the machines, relay or gateway are, and whether the hosts are treated as sub-processors under it, and "
    "which of them is legally responsible for your messages under data-protection law and what rights you have to "
    "copies or erasure, {agreement}, and whether you will be told if any of them finds that your messages or their "
    "timing were accessed without authority. If the answer to any of these is that they do not know or will not say, "
    "this record offers nothing against that answer. Intel and NVIDIA may keep a log of the lookups the app made; ask"
    " them if that matters to you. By InferRoute's account, the app also keeps the conversation on your own computer,"
    " in plain text, where other programs on that computer and any backup or sync service you use could read it; ask "
    "InferRoute where, and how to delete it.")
PLAIN_AI_SEARCHES_NONE = (
    "This record does not link any patent search to this conversation, so it does not show which searches, if any, the "
    "AI assistant ran during it.")
PLAIN_AI_LEG_INDEX = (
    "this receipt covers one leg of a conversation that moved between machines; the other legs have their own receipts,"
    " and that this receipt belongs to this conversation is the app's own index, which nothing signs")
PLAIN_AI_SEARCHES_LINKED_LEG = (
    "The app's own list links patent searches in this record to this conversation, and this check gave {n} of them to "
    "this leg by their times, as the app recorded them, against the moments the app records switching machines; it "
    "checks only that each falls between the time this leg's machine began serving and {until}{refusal_bound}, not that "
    "it came from the conversation: the link rests on timing and on the app's "
    "list, not on anything the machines signed.")
PLAIN_AI_SEARCHES_LINKED = (
    "The app's own list links {n} of the patent searches in this record to this conversation; the record checks only "
    "that their times, as the app recorded them, fall between the time the app selected its first checked machine and"
    " five minutes after the conversation's last activity{refusal_bound}, not that they came from the conversation: "
    "the link rests on timing and on the app's list, not on anything the machines signed.")


# ONE LEG of a conversation that moved between machines (verify_ai_receipt.leg_facts says which receipts are legs). The
# counts, windows and stops in a leg's receipt are that leg's own, so the sentences that state them say "this leg"; the
# sentences about the conversation as a whole (its id, the note the app sends, what it keeps) keep saying so. Written as
# their own templates, each from its single-conversation twin by named phrases, so no sentence is turned by accident
# (review of 24f5c42: a global substitution produced "this leg of the conversation's id").
def _leg_of(text: str, *pairs) -> str:
    for old, new in pairs:
        if old not in text:
            raise ValueError(f"leg template: {old!r} is not in its single-conversation twin")
        text = text.replace(old, new)
    return text


_ONE_FOR = "that this receipt is the one for this conversation is the app's own index, which nothing signs"
PLAIN_AI_OPEN_LEG = _leg_of(PLAIN_AI_OPEN, ("About your conversation with the AI assistant (" + _ONE_FOR + ")",
                                            "About one leg of your conversation with the AI assistant (" + PLAIN_AI_LEG_INDEX + ")"))
PLAIN_AI_OPEN_EMPTY_LEG = _leg_of(PLAIN_AI_OPEN_EMPTY,
                                  ("About this AI conversation (" + _ONE_FOR + "): the Anteriora app recorded no request sent in it.",
                                   "About one leg of this AI conversation (" + PLAIN_AI_LEG_INDEX + "): the Anteriora app recorded "
                                   "no request sent in this leg."),
                                  ("reached any of them in this conversation", "reached any of them in this leg"))
PLAIN_AI_SESSION_LEG = _leg_of(PLAIN_AI_SESSION, ("this conversation began sending", "this leg of the conversation began sending"),
                               ("it does show when the conversation ran", "it does show when this leg ran"))
PLAIN_AI_SESSION_EMPTY_LEG = _leg_of(PLAIN_AI_SESSION_EMPTY,
                                     ("it sent no request in this conversation, which ran", "it sent no request in this leg of the "
                                      "conversation, which ran"),
                                     ("show when the conversation ran", "show when this leg ran"))
PLAIN_AI_SESSION_NOCOUNT_LEG = _leg_of(PLAIN_AI_SESSION_NOCOUNT, ("The app's record of this conversation", "The app's record of this leg"))
# What the record checks of a leg's stop: that it lies between the leg's receipt being opened and its last recorded
# activity (the timeline row), which is not the serving window the paragraph prints, so the sentence says which it is.
_LEG_TIMELINE = "between the time this leg's receipt was opened and its last recorded activity"
PLAIN_AI_REFUSED_LEG = _leg_of(PLAIN_AI_REFUSED, ("In this conversation the app", "In this leg of the conversation the app"),
                               ("inside the conversation's time window", _LEG_TIMELINE))
PLAIN_AI_STOPPED_LEG = _leg_of(PLAIN_AI_STOPPED, ("in this conversation at {ts}", "in this leg of the conversation at {ts}"),
                               ("inside the conversation's time window", _LEG_TIMELINE))
_STOPPED_TAIL = _leg_of(PLAIN_AI_STOPPED.split("time window. ", 1)[1],
                        ("further requests after that moment", "further requests after the last of those stops"),
                        ("requests sent after that moment", "requests sent after the last of those stops"))
PLAIN_AI_STOPPED_MANY = (
    "By its own record the app stopped trusting a machine {where} more than once: {stops}; this record checks only that "
    "each stop and the failures recorded before it lie {window}. " + _STOPPED_TAIL)
# A leg the conversation was moved OFF: its end is that move, not the app's last save.
PLAIN_AI_SESSION_LEG_MOVED = _leg_of(PLAIN_AI_SESSION_LEG, (
    "The app writes the end time when it last touched the record, which can be after the last message or, if the app was "
    "closed while a reply was arriving, before that reply.",
    "This leg's end is the moment the app recorded moving the conversation off it."))
# A leg of the same conversation whose receipt is not in the record. Stated as a fact about the record, nothing more:
# receipts are not signed, so whether it was never exported or was removed is not something the record can show.
PLAIN_AI_LEG_MISSING = (
    "This record does not carry the receipt of leg {leg} of this conversation{searches}{moved}; receipts are not signed, "
    "so this record cannot show whether that receipt was never exported or was removed.")


def _plain_missing(g: Dict[str, Any]) -> str:
    n = int(g.get("searches") or 0)
    moved = ("" if not g.get("after_move") else
             f" (this receipt records that the conversation moved from its own leg to leg {g['leg']})" if g.get("own_move")
             else f" (a receipt here records that the conversation moved to leg {g['leg']})")
    return PLAIN_AI_LEG_MISSING.format(leg=g["leg"], moved=moved, searches=(
        f", so the {n} search(es) this check placed in that leg were not re-checked" if n else ""))


PLAIN_AI_SEARCHES_NONE_LEG = (
    "This check gave none of the patent searches this record links to this conversation to this leg, so it does not show "
    "which searches, if any, the AI assistant ran during it.")


def ai_session_facts(receipt: Dict[str, Any], rows, leg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """What the plain paragraph says about ONE conversation (or one LEG of it), read from its receipt and its rows.
    `leg` is verify_ai_receipt's view of where this receipt sits in its conversation (leg_facts): whether it is one leg
    of several, and when the conversation moved off it. None = not recorded."""
    counters = receipt.get("counters") if isinstance(receipt.get("counters"), dict) else {}
    reqs = counters.get("requests") if isinstance(counters.get("requests"), int) else None
    all_served = receipt.get("served_by") if isinstance(receipt.get("served_by"), list) else []
    all_events = receipt.get("events") if isinstance(receipt.get("events"), list) else []
    # One LEG of a conversation that moved between machines: this receipt's own rows and events only. Rows and events
    # tagged `from_previous_session` describe earlier legs, which have their own receipts (review of a14e349).
    served = [s for s in all_served if isinstance(s, dict) and not s.get("from_previous_session")]
    events = [e for e in all_events if isinstance(e, dict) and not e.get("from_previous_session")]
    legmeta = leg or {}
    leg = (bool(legmeta.get("leg"))
           or len(served) != len([s for s in all_served if isinstance(s, dict)])
           or len(events) != len([e for e in all_events if isinstance(e, dict)])
           or (isinstance(counters.get("continuity_switches"), int) and counters["continuity_switches"] > 0))
    distinct = {str((s.get("instance") or {}).get("id") or s.get("attestation_sha256") or i)
                for i, s in enumerate(served) if isinstance(s, dict)}           # the key the evidence row counts by
    stop = [e for e in events if isinstance(e, dict) and e.get("kind") in ("refused", "no-eligible-instance")]
    rever = [e for e in events if isinstance(e, dict) and e.get("kind") == "reverify-failed"]
    why = str(receipt.get("refusal") or "").strip()
    # Every stop with ITS OWN time and reason, as the verifier counts them (verify_ai_receipt.leg_stops): a run of
    # failed re-checks that reaches the limit is a stop too, and the receipt's single `refusal` text belongs to its last
    # stop only. Pairing the first stop's time with the last stop's reason told a reader something that never happened
    # (review of 24f5c42).
    v = _load_ai_receipt_verifier()
    stops = ([(t.strftime("%Y-%m-%dT%H:%M:%SZ"), w.strip()) for t, w in v.leg_stops(receipt)]
             if v is not None and hasattr(v, "leg_stops") else [])
    credited = len({str((s.get("instance") or {}).get("id") or s.get("attestation_sha256") or i)
                    for i, s in enumerate(served) if isinstance(s, dict) and int(s.get("requests") or 0) > 0})
    refused = str(receipt.get("verdict") or "") not in ("", "confidential") or bool(stop) or bool(stops)
    refused_at = (stops[0][0] if stops else str(stop[0].get("ts") or "") if stop else "")
    builds, statuses, build_status, qe_statuses = [], set(), set(), set()
    for st, name, detail in rows:
        if name.endswith("recorded build") and st == "PASS":
            ms = re.match(r"build \S+ \((\w+)\)", detail)
            if ms:
                build_status.add(ms.group(1))
            m = re.search(r"; ([A-Z0-9+]+) recomputed by InferRoute", detail)
            builds.append(("runtime", ()) if "run-time row signed" in detail
                          else ("bundled", tuple(m.group(1).split("+")) if m else ()))
        if name.endswith("Intel TCB status (platform)"):
            m = re.search(r"status (\w+)", detail)
            if m:
                statuses.add(m.group(1))
        # Only the platform status feeds 'statuses' (review 5); the QE status is a different property, kept apart.
        if name.endswith("Intel Quoting Enclave identity and status"):
            mq = re.match(r"(\w+):", detail)
            if mq:
                qe_statuses.add(mq.group(1))
    stopped_at = str((stop[0] if stop else (rever[-1] if rever else {})).get("ts") or "")
    if stops:
        stopped_at, why = stops[-1] if len(stops) == 1 else stops[0]   # one stop: its own pair; several: listed below
    pins = [e for e in events if isinstance(e, dict) and e.get("kind") == "pinned"]
    pfr = [e for e in events if isinstance(e, dict) and e.get("kind") == "pinned-failed-reverify"]
    lims = " ".join(str(x.get("text") or "") for x in (receipt.get("limitations") or []) if isinstance(x, dict))
    old_lims = "readable nowhere else" in lims or "the words are not." in lims
    first_pin = str(pins[0].get("ts") or "") if pins else ""   # as the verifier's window
    return {"leg": leg, "moved_off": legmeta.get("ends") is not None, "missing": list(legmeta.get("missing") or []),
            "requests": reqs, "machines": len(distinct) or 1, "credited": credited, "refused": refused, "refused_at": refused_at,
            "why": why[:240], "stopped_at": stopped_at, "first_pin": first_pin, "rever_n": len(rever), "old_lims": old_lims,
            "failed_recheck_at": str(pfr[0].get("ts") or "") if pfr else "", "build_status": sorted(build_status),
            "transport": str(receipt.get("transport") or ""), "tcb_uniform": len(statuses) <= 1,
            "writer": str(receipt.get("written_by") or ""), "qe": sorted(qe_statuses),
            "preamble_path": str(receipt.get("preamble_path") or ""),
            "stops": stops,
            # A leg the conversation was switched INTO served from that switch, not from when it was opened as a
            # standby; a leg the conversation moved OFF served until that move, not until its last save.
            "start": max([x for x in (str(receipt.get("started_at") or ""), next(
                (str(e.get("ts") or "") for e in events if e.get("kind") == "switched"), "")) if x] or ["?"]),
            "end": (legmeta["ends"].strftime("%Y-%m-%dT%H:%M:%SZ") if legmeta.get("ends") is not None
                    else str(receipt.get("last_activity_at") or receipt.get("ended_at") or "?")),
            "builds": sorted(set(builds)), "tcb": sorted(statuses)}


def _plain_build(builds) -> str:
    out = []
    for kind, repro in builds:
        if kind == "runtime":
            out.append(PLAIN_AI_BUILD_RUNTIME)
            continue
        repro = [r for r in repro if r in _FINGERPRINT_NAMES]
        rest = [k for k in _FINGERPRINT_NAMES if k not in repro]
        s = PLAIN_AI_BUILD_REPRODUCED.format(n_repro=["none", "one", "two", "three", "all four"][len(repro)],
                                            it="it" if len(repro) == 1 else "them",
                                            rtmr3_note=("; by InferRoute's account, for the operating-system measurement "
                                                        "the recalculation was of a list of files the operator itself "
                                                        "produced, not of the files behind it" if "RTMR3" in repro else "")) if repro else ""
        if rest:
            names = [_FINGERPRINT_NAMES[k] for k in rest]
            label = (names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1])
            r = PLAIN_AI_BUILD_RECORDED.format(rest=label[0].upper() + label[1:], rest_lower=label, that="that part" if len(rest) == 1
                                               else "those", it="it" if len(rest) == 1 else "them")
            s = (s + " " + r).strip()
        out.append(s)
    if len(out) > 1:
        out = [f"In one of the software versions used: {x}" for x in out]
    return " ".join(out)


def _record_file_words(preamble_path: str) -> str:
    """The receipt says how its app named the record file in the note every request carries (field 'preamble_path',
    written since the code-reading audit 9 fix). Absent: an earlier client, which sent the full path (audit 11: the
    version number cannot tell, the fix landed before the number moved)."""
    if preamble_path == "home-relative":
        return "the name of the file where this conversation's record is kept (with your home folder written as '~')"
    return ("the full path of the file where this conversation's record is kept on your computer, which normally "
            "includes your computer's account name")


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _plain_time(ts: str) -> str:
    """'2026-11-02T09:31:42Z' → '2 Nov 2026, 09:31:42 UTC'; anything else is returned as written."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})", ts or "")
    if not m or not 1 <= int(m.group(2)) <= 12:
        return ts or "an unrecorded time"
    return f"{int(m.group(3))} {_MONTHS[int(m.group(2)) - 1]} {m.group(1)}, {m.group(4)} UTC"


def _plain_window(start: str, end: str) -> str:
    a, b = _plain_time(start), _plain_time(end)
    if a[:11] == b[:11] and a.endswith(" UTC") and b.endswith(" UTC"):
        return f"on {a.split(',')[0]}, from {a.split(', ')[1][:-4]} to {b.split(', ')[1]}"
    return f"from {a} to {b}"


def plain_ai_lane(linked_searches: int, facts: Optional[Dict[str, Any]] = None) -> str:
    """The paragraph for one conversation, in parts separated by blank lines."""
    f = dict({"requests": None, "machines": 1, "credited": None, "why": "", "stopped_at": "", "first_pin": "", "rever_n": 0, "old_lims": False, "failed_recheck_at": "", "build_status": [], "writer": "", "preamble_path": "", "qe": [],
              "refused": False, "refused_at": "", "transport": "relay", "tcb_uniform": True, "start": "?", "end": "?",
              "builds": [("bundled", ("RTMR1", "RTMR2", "RTMR3"))], "tcb": []}, **(facts or {}))
    empty = f["requests"] == 0
    new_client = f["preamble_path"] == "home-relative"
    rotation = ("a machine that later offered a new key got a new entry, with its own check" if new_client else
                "as a 'not recomputed' row above states, the older version of the app that wrote this record did not "
                "record a machine's later change of key, so messages sent after such a change would have been encrypted "
                "to a key this record does not show")
    path_words = ("the AI operator's gateway" if "direct" in str(f.get("transport") or "").lower()
                  else "InferRoute's relay and the AI operator's gateway")
    leg = bool(f.get("leg"))
    opening = (PLAIN_AI_OPEN_EMPTY_LEG if leg else PLAIN_AI_OPEN_EMPTY) if empty else (PLAIN_AI_OPEN_LEG if leg else PLAIN_AI_OPEN).format(
        claim=("it encrypted each of your messages so that only the machines named here could read them, and addressed "
               f"them only to those machines (on the way they pass through {path_words}, described below)") if f["requests"] is not None else
              (f"any message it sent in {'this leg' if leg else 'this conversation'} was encrypted so that only the machines named here could read "
               f"it, and was addressed only to those machines (on the way it passes through {path_words}, described below)"))
    moved_off = bool(f.get("moved_off"))
    session = (((PLAIN_AI_SESSION_LEG_MOVED if moved_off else PLAIN_AI_SESSION_LEG) if leg else PLAIN_AI_SESSION)
               if f["requests"] is not None
               else (PLAIN_AI_SESSION_NOCOUNT_LEG if leg else PLAIN_AI_SESSION_NOCOUNT)).format(
        window=_plain_window(f["start"], f["end"]),
        credit=("" if not f["requests"] else
                (", and addressed its requests to that machine" if f["machines"] == 1 and f["credited"] == 1 else
                 f" and records {f['credited']} of them as the machine(s) it addressed those requests to")), **f)
    if empty:
        session = (PLAIN_AI_SESSION_EMPTY_LEG if leg else PLAIN_AI_SESSION_EMPTY).format(window=_plain_window(f["start"], f["end"]), **f)
    if f["first_pin"] and f["requests"]:
        session += (f" By the app's own record, its first machine was selected at {_plain_time(f['first_pin'])}, and the "
                    "app sends no request before it has selected one.")
    if f["failed_recheck_at"] and not f["refused"]:
        session += " " + PLAIN_AI_FAILED_RECHECK.format(ts=_plain_time(f["failed_recheck_at"]))
    if f["rever_n"] and not f["refused"]:
        session += (f" By the app's own record, a later re-check of a machine failed {f['rever_n']} time(s) during "
                    f"{'this leg' if leg else 'this conversation'} without stopping it, so some requests may have gone on "
                    "evidence checked earlier.")
    if not new_client and f["requests"] is not None:
        session += (" As the 'not recomputed' rows above state, the older version of the app that wrote this record "
                    "saved the request count only with a later save, so a conversation cut off mid-reply, or ending on a "
                    "refused request, can show fewer requests than were sent" + (", including none" if empty else "") + ".")
    direct = "direct" in str(f.get("transport") or "").lower()
    runtime_only = bool(f["builds"]) and all(k == "runtime" for k, _ in f["builds"])
    mixed = any(k == "runtime" for k, _ in f["builds"]) and not runtime_only
    status = "; ".join(f"marked '{x}' on that list" + ("; 'observed' means InferRoute has seen this software run and "
                                                         "recorded its measurements, not that it has examined the software"
                                                         if x == "observed" else "") for x in f["build_status"]) or "as listed"
    tcb = f["tcb"] or []
    tcb_word = ("up to date" if tcb and all(t == "UpToDate" for t in tcb)
                else "software hardening needed" if "SWHardeningNeeded" in tcb else "not stated in these rows")
    stops = [(ts, w) for ts, w in (f.get("stops") or []) if ts]
    refusal = ("" if not f["refused"] else " " + (
        PLAIN_AI_STOPPED_MANY.format(
            where="in this leg of the conversation" if leg else "in this conversation",
            window=_LEG_TIMELINE if leg else "inside the conversation's time window",
            stops="; ".join(f"at {_plain_time(ts)}" + (f", because {w.rstrip('.')}" if w else "") for ts, w in stops))
        if len(stops) > 1 else
        (PLAIN_AI_STOPPED_LEG if leg else PLAIN_AI_STOPPED).format(ts=_plain_time(f["stopped_at"]), why=f["why"].rstrip("."))
        if f["why"] and f["stopped_at"]
        else (PLAIN_AI_REFUSED_LEG if leg else PLAIN_AI_REFUSED).format(refused_at=_plain_time(f["refused_at"]))
        if f["refused_at"] else PLAIN_AI_VERDICT_ONLY))
    if f["credited"] is None:
        f["credited"] = f["machines"]
    gaps = "".join(" " + _plain_missing(g) for g in (f.get("missing") or []))
    parts = [opening + " " + session + refusal + gaps,
             PLAIN_AI_KEY.format(rotation=rotation) + " " + PLAIN_AI_WHO_CHECKS.format(
                 relay=(" (by the app's record this conversation did not pass through InferRoute's relay)" if direct
                        else (", and operates the relay the app says your traffic would have passed through" if empty
                              else ", and operates the relay the app says your traffic passed through")
                        if "relay" in str(f.get("transport") or "").lower()
                        else ", and operates the relay InferRoute states carries this traffic")),
             " ".join(x for x in (PLAIN_AI_MACHINE.format(text="any text" if empty else "your text",
                 qe_word=("up to date" if f["qe"] and all(q == "UpToDate" for q in f["qe"]) else
                          "software hardening needed" if "SWHardeningNeeded" in f["qe"] else "not stated in these rows"), 
                 provenance=(PLAIN_AI_PROVENANCE_RUNTIME if runtime_only else PLAIN_AI_PROVENANCE_MIXED if mixed
                             else PLAIN_AI_PROVENANCE_LIST.format(status=status)), tcb_word=tcb_word, tcb_scope="for every machine" if f["tcb_uniform"] else "for at least one machine"), _plain_build(f["builds"]), PLAIN_AI_BOOTCONF.replace(" and from which InferRoute buys access to them", "; in this conversation you bought access from it directly") if direct else PLAIN_AI_BOOTCONF,
                                  PLAIN_AI_TCB_HARDENING if any(t != "UpToDate" for t in f["tcb"]) else "") if x),
             PLAIN_AI_GPU.format(text="any text sent to them" if empty or f["requests"] is None else "your text"),
             (PLAIN_AI_OLD_LIMITATIONS + " " if f["old_lims"] else "") + PLAIN_AI_PROGRAM.format(record_file=_record_file_words(f["preamble_path"]),
                                     sends="would also have sent" if empty else "also sends", were="would have been" if empty else "were",
                                     did="would do with text sent to it" if empty else "did with your text"),
             PLAIN_AI_HOSTS + " " + (PLAIN_AI_PATH_DIRECT.format(sent="would have sent" if empty else "sent") if direct
                                     else (PLAIN_AI_PATH_RELAY.format(carried="would have carried" if empty else "carried")
                                           + (" " + PLAIN_AI_OPENED_EMPTY if empty else ""))
                                     if "relay" in str(f.get("transport") or "").lower()
                                     else PLAIN_AI_PATH_OTHER.format(carrier=str(f.get("transport") or "not named")[:80])
                                     ) + " " + PLAIN_AI_LOOKUPS,
             PLAIN_AI_SUMMARY.format(text="any text" if empty else "your text",
                                     supplied=("from a run-time record InferRoute signed, not from the list shipped inside this check"
                                               if runtime_only else "InferRoute supplied")),
             PLAIN_AI_ASK.format(happened="would happen" if empty else "happened",
                                 places="the machines and the gateway" if direct else "the machines, the relay and the gateway",
                                 agreement=("which agreement covers this conversation, since you used your own account with the AI operator"
                                            if direct else "whether your agreement is with InferRoute alone")) + " " + (
                 (PLAIN_AI_SEARCHES_LINKED_LEG if leg else PLAIN_AI_SEARCHES_LINKED).format(n=linked_searches, until=(
                     f"the switch that moved the conversation off it ({_plain_time(f['end'])})" if moved_off
                     else "five minutes after this leg's last activity"), refusal_bound=(
                     ", and before the app stopped trusting a machine unless it selected one again before the search"
                     if f["refused"] else ""))
                 + ((" The app counted no request in this leg, although this check gave these searches to it by their times."
                     if leg else " The app counted no request in this conversation, although it links these searches to it.")
                    if empty else "") if linked_searches
                 else (PLAIN_AI_SEARCHES_NONE_LEG if leg else PLAIN_AI_SEARCHES_NONE))]
    return "\n\n".join(parts)


PLAIN_AI_LANE = plain_ai_lane(0).replace("\n\n", " ")      # the default rendering, for readers of this constant
_AI_LANE_VERIFIED = False
_AI_LANE_MISSING_LEGS: List[str] = []      # "leg N's receipt is not in this record", when that is the only gap


def report_ai_receipts(bundle_dir: str, searches: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Print verify_ai_receipt.py's rows for every session-*.receipt.json in the bundle, as an OPTIONAL section.

    Returns {"receipts": n, "ok": k, "failed": f} or None when nothing could be run. Deliberately NOT folded into
    this program's exit code or its confidentiality statements: those grade the search lane, and the AI lane's
    wording has its own review to pass. What this section establishes is stated by its own rows."""
    v = _load_ai_receipt_verifier()
    try:
        names = sorted(n for n in os.listdir(bundle_dir) if n.startswith("session-") and n.endswith(".receipt.json"))
    except OSError:
        names = []
    if not names:
        return None
    print("\nAI session receipts — offline re-check (OPTIONAL section: these rows do not change the exit code or the "
          "statements below)")
    if v is None:
        print("  NOTE verify_ai_receipt.py is not beside this program, so the receipts were NOT re-checked here. "
              "They remain the professional's own device reporting on the AI machine.")
        return None
    try:
        results = v.verify_bundle(bundle_dir, searches)
    except Exception as exc:                            # noqa: BLE001 — a crash must read as a refusal, not a traceback
        print(f"  FAIL AI receipts: verifier error: {type(exc).__name__}: {str(exc)[:120]}")
        return {"receipts": len(names), "ok": 0, "failed": len(names)}
    # A conversation that moved between machines has a receipt per leg. A leg whose receipt is not in the record, with
    # no search in it, is only "not re-checked": the receipts that ARE here are still described in plain words.
    every_leg = getattr(v, "EVERY_LEG", None)
    gap_rows = tuple(getattr(v, "MISSING_LEG_ROWS", (every_leg,)))
    ok_n = failed_n = gap_n = 0
    plain_ok = []
    for name, c, ok in results:
        print(f"  {name}")
        c.dump(indent="    ")
        rest = [x for x in v.blocking_skips(c) if x not in gap_rows]
        if c.failed:
            failed_n += 1
            gone = [d for st, n, d in c.rows if st == "FAIL" and "whose receipt is not in this record" in d]
            print("    → FAILED: " + (f"{len(gone)} row(s): searches fall in a leg of this conversation whose receipt is "
                                       "not in this record" if len(gone) == len(c.failed)
                                       else f"{len(c.failed)} row(s) contradict the receipt"))
        elif ok:
            ok_n += 1
            print("    → re-checked offline: Intel's and NVIDIA's signed answers, the quote, the key bindings and the "
                  "recorded build all hold; SKIP rows name what no record can establish")
        elif not rest:
            gap_n += 1
            print("    → NOT VERIFIED as a whole: this receipt re-checks, but another leg of its conversation was not "
                  "re-checked, because its receipt is not in this record" + (
                      ", and the searches made during that leg were not re-checked either"
                      if any(n == gap_rows[-1] for _s, n, _d in c.rows) else ""))
        else:
            print(f"    → INCOMPLETE: {len(rest)} row(s) could not be re-checked from this receipt (an older "
                  "client did not keep the material); nothing in it contradicts")
        plain_ok.append(not c.failed and not rest)
    print(f"  AI receipts: {ok_n} of {len(results)} fully re-checked offline, {failed_n} failed, "
          + (f"{gap_n} re-checked but NOT VERIFIED as a whole (a leg of their conversation has no receipt here), "
             if gap_n else "")
          + f"{len(results) - ok_n - failed_n - gap_n} incomplete. Per-request sealing, what the machine's software did with the text, "
          "and retention remain the device's word; see each receipt's SKIP rows.")
    global _AI_LANE_VERIFIED, _AI_LANE_MISSING_LEGS
    _AI_LANE_VERIFIED = bool(results) and ok_n == len(results)
    _AI_LANE_MISSING_LEGS = []
    legs = v.leg_facts(bundle_dir, searches) if hasattr(v, "leg_facts") else {}
    if bool(results) and all(plain_ok) and not _AI_LANE_VERIFIED:
        # A leg whose receipt is not here is a gap in the WHOLE: never a pass, never a failure, and never softened —
        # receipts are not signed, so a removed receipt and one never exported look the same (review of 5051307).
        seen = {}
        for meta in legs.values():
            for g in meta.get("missing") or []:
                seen.setdefault((str(g.get("session") or ""), g["leg"]), g)
        several = len({k[0] for k in seen}) > 1
        for (sid, _leg), g in sorted(seen.items()):
            _AI_LANE_MISSING_LEGS.append((f"in conversation {sid}, " if several else "") + v._gone(g))
        for _name, c, _ok in results:
            for st, n, d in c.rows:
                if st == "SKIP" and n == every_leg and "the last leg's receipt is not in this record" in d:
                    _AI_LANE_MISSING_LEGS.append("the last leg's receipt is not in this record")
        if _AI_LANE_MISSING_LEGS:
            _AI_LANE_MISSING_LEGS.append(v.UNSIGNED)
            print("  AI receipts: NOT VERIFIED as a whole: " + "; ".join(_AI_LANE_MISSING_LEGS) + ". The receipts "
                  "that are here re-check; the plain words below describe only them.")
    if bool(results) and all(plain_ok):
        print("\n  In plain words, for the AI conversation")
        for name, c, _ok in results:
            sid = name[len("session-"):-len(".receipt.json")]
            try:
                receipt = json.load(open(os.path.join(bundle_dir, name)))
            except Exception:                               # noqa: BLE001 — unreadable receipts already FAILED
                receipt = {}
            # A conversation that moved machines has a receipt per leg; each is linked to the searches made while it
            # served, as verify_ai_receipt judged them. An older verify_ai_receipt has no such split: by session id.
            linked = (len(v.searches_by_receipt(bundle_dir, searches).get(name, [])) if hasattr(v, "searches_by_receipt")
                      else sum(1 for x in (searches or []) if isinstance(x, dict) and str(x.get("session_id") or "") == sid))
            if len(results) > 1:
                print(f"\n    — {name} —")
            text = plain_ai_lane(linked, ai_session_facts(receipt if isinstance(receipt, dict) else {}, c.rows,
                                                          legs.get(name)))
            print("\n\n".join("    " + p for p in text.split("\n\n")))
    return {"receipts": len(results), "ok": ok_n, "failed": failed_n}


def _utc_now_iso() -> str:
    """Now, in the one format _parse_time accepts. For LIVE checks only, never for a record: a record is
    judged at the time its search ran, and dating one to "now" would let an entry retired since vouch for
    a search made while it was current, or the reverse."""
    import datetime as _dt
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def verify_offer(offer: Dict[str, Any], *, pins: Optional[Dict[str, str]] = None, uvm_root: Optional[str] = None,
                 uvm_min_svn: int = UVM_MIN_SVN, reference: Optional[Dict[str, Any]] = None,
                 policy_b64: Optional[str] = None, at: Optional[str] = None,
                 min_tcb: Optional[Dict[str, Dict[str, int]]] = None,
                 reference_key: Optional[str] = None, tdx_pins: Optional[Dict[str, str]] = None) -> Checks:
    """Everything checkable about an enclave BEFORE anything is sealed to it — the check a live client must
    pass before it sends a word of the invention.

    It is the same hardware and identity code the bundled verifier runs after the fact, deliberately: if the
    live client and the record's verifier held two implementations, one could accept an enclave the other
    later rejects, and each would look correct on its own. The difference between them is only WHAT IS
    AVAILABLE — here there is no statement yet, so there is nothing to bind a query or a result to, and the
    reference's validity windows are asked about NOW rather than about a search's own time.

    Returns Checks; `Checks.failed` empty means no performed check failed; SKIP is not verification. The
    caller must treat any failure as "do not seal" — a sealed query cannot be recalled.
    """
    # Identity is judged below BEFORE the reference's authentication row is written (at the end). So the delegated
    # index additions, which exist only for an authenticated reference, are settled first, silently; the row
    # reporting them comes with the authentication row at the end, from the same function.
    if isinstance(reference, dict) and reference_key:
        check_reference_signature(Checks(), reference, reference_key)
    elif isinstance(reference, dict):
        reference.pop(INDEX_ADDED_KEY, None)
    c = Checks()
    rd: Dict[str, Any] = {}
    rd_bytes = b""
    try:
        rd_bytes = base64.b64decode((offer or {}).get("runtime_data", ""), validate=True)
        loaded = json.loads(rd_bytes)
        rd = loaded if isinstance(loaded, dict) else {}
        c.add(bool(rd), "runtime data present", f"{len(rd_bytes)} bytes of readable runtime data")
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "runtime data present", f"no readable runtime_data object in the offer ({type(exc).__name__})")

    # The keys we are about to trust with the invention: the enclave's X25519 key (what the query is sealed
    # to) and its statement signer. Both must be present, non-zero and hardware-bound — the binding is what
    # check_hardware establishes below, via REPORT_DATA over exactly these bytes.
    x_pub, signer = rd.get("enclave_x25519_pub"), rd.get("statement_signer_pub")
    c.add(_is_hex32(x_pub) and str(x_pub).lower() != ZERO32, "sealing key committed in runtime data",
          f"the query would be sealed to {str(x_pub)[:16]}…, which the hardware report commits to"
          if _is_hex32(x_pub) and str(x_pub).lower() != ZERO32
          else "the offer names no usable X25519 key — there is nothing safe to seal to")
    c.add(_is_hex32(signer) and str(signer).lower() != ZERO32, "signer key committed in runtime data",
          f"answers would be signed by {str(signer)[:16]}…" if _is_hex32(signer) and str(signer).lower() != ZERO32
          else "the offer names no usable statement signer key")

    for field, label in (("index_manifest_sha256", "index manifest names real bytes"),
                         ("model_manifest_sha256", "encoder manifest names real bytes")):
        v = rd.get(field)
        # Composed OUTSIDE the f-string: an expression that spans two lines inside one is a syntax error
        # before Python 3.12, and this file is the one artifact a third party is asked to run — on whatever
        # Python their firm happens to have.
        why = ("SHA-256 of nothing — a manifest built over NO files; it is the same for every "
               "index and cannot say which one runs" if str(v).lower() == EMPTY_SHA256
               else "missing, malformed or all zeros")
        c.add(_names_bytes(v), label,
              f"{str(v)[:16]}… identifies the files this enclave serves" if _names_bytes(v)
              else f"{field} is {why}")
    # WHY A CUSTOM SKIP REASON. The hardware check only ever sees the CLI's --min-tcb, so with none
    # supplied it said "no minimum pinned for Genoa" -- directly above a row reporting that the
    # reference's declared Genoa minimum WAS met. Both lines are printed to the reader verbatim, so the
    # output contradicted itself about whether a floor existed. Measured 2026-09-29 against the signed
    # production reference. The floor IS enforced, by check_reference_firmware_before_sealing below;
    # only the wording was wrong, so this changes no verdict -- it stays a SKIP and points at the row
    # that did the work. (verify_search does not need this: it feeds the reference's floor straight in.)
    _ref_has_floor = isinstance(reference, dict) and "min_tcb" in reference
    if is_tdx_offer(offer):
        # Intel TDX: a different machine, judged by the same rule -- every check NOW, every failure means do
        # not seal. The AMD-only rows (VCEK, utility VM, HOST_DATA, firmware floor) have no counterpart here
        # and are not printed as passes; the reference's AMD floor is said not to apply rather than skipped silently.
        now = at or _utc_now_iso()
        info = check_tdx(c, offer, rd_bytes, at_iso=now, pins=tdx_pins)
        check_tdx_identity(c, rd, info, reference, now, live=True)
        if _ref_has_floor:
            c.add(None, "reference firmware floor before sealing",
                  "the reference's firmware floor names AMD product lines; this machine is Intel TDX, whose firmware "
                  "and TDX module are judged by Intel's signed TCB status above")
    else:
        _verify_offer_snp(c, offer, rd, rd_bytes, pins=pins, uvm_root=uvm_root, uvm_min_svn=uvm_min_svn,
                          reference=reference, policy_b64=policy_b64, at=at, min_tcb=min_tcb,
                          ref_has_floor=_ref_has_floor)
    _verify_offer_reference_auth(c, reference, reference_key)
    return c


def _verify_offer_snp(c: Checks, offer: Dict[str, Any], rd: Dict[str, Any], rd_bytes: bytes, *, pins, uvm_root,
                      uvm_min_svn, reference, policy_b64, at, min_tcb, ref_has_floor) -> None:
    _ref_has_floor = ref_has_floor
    check_hardware(c, offer or {}, rd, rd_bytes, pins=pins or AMD_ARK_SPKI_SHA256,
                   uvm_root=uvm_root or MS_UVM_ROOT_SHA256_B64URL, uvm_min_svn=uvm_min_svn,
                   policy_b64=policy_b64, min_tcb=min_tcb,
                   floor_skip=(None if min_tcb or not _ref_has_floor else
                               "no --min-tcb was supplied; the reference declares its own firmware floor, "
                               "which is checked in 'reference firmware floor before sealing'"))
    p = None
    try:
        p = parse_report(base64.b64decode((offer or {}).get("evidence", ""), validate=True))
    except Exception:                                       # noqa: BLE001
        p = None
    # A LIVE enclave is judged CURRENT, which is what check_identity's own contract already says: "`at`
    # is the moment the claim is about -- a statement's own time when checking a record, and now when
    # checking a live enclave". An offer carries no statement, so `at` stayed None here and EVERY
    # windowed reference entry failed with "matches a windowed entry, but the statement carries no
    # parsable time". Measured 2026-09-29 against the SHIPPED client with a reference whose anchors
    # matched the enclave exactly: identity still failed. This function's contract is that any failure
    # means DO NOT SEAL, so a windowed reference stopped a client searching at all. Flat references hid
    # it -- a flat entry has no window to resolve -- and the first windowed reference went live that
    # morning. verify_search below deliberately keeps `at` as the search's own time.
    check_identity(c, rd, p, reference, at or _utc_now_iso(), live=True)
    check_reference_firmware_before_sealing(c, offer or {}, reference, pins=pins)


def _verify_offer_reference_auth(c: Checks, reference: Optional[Dict[str, Any]], reference_key: Optional[str]) -> None:
    # WHO SAYS THAT REFERENCE IS OURS. Identity above compares the enclave to a FILE. If nobody checked
    # that the file was signed by the publication key, the comparison establishes only that the enclave
    # matches whatever the file says -- and if the file ever travels in the same bundle as the offer, the
    # host is vouching for itself, which is the one thing this check exists to prevent. The RECORD path
    # already says so (exit 4, "checked against a signed file nobody verified"); the offer path, which is
    # the one that decides whether the invention may be sent, said nothing. Found by an adversarial review
    # on 2026-09-29.
    #
    # This is deliberately NOT a failure. `verify_offer`'s contract is that any failure means DO NOT SEAL,
    # so failing here would stop every client that has not been given a key -- an outage, not a control.
    # It is a distinct row instead, mirroring the record path's distinct exit code, and `reference_key`
    # lets a caller close it outright.
    if isinstance(reference, dict):
        if reference_key:
            check_reference_signature(c, reference, reference_key)
        elif reference.get("sig"):
            c.add(None, "reference authenticated",
                  "this reference carries a signature but NO key was supplied to check it against, so the "
                  "identity above rests on a file nobody verified. Obtain InferRoute's publication key from "
                  "your engagement letter and supply it to close this.")
        else:
            c.add(None, "reference authenticated",
                  "this reference carries NO signature at all — identity above rests on an unsigned file, "
                  "which establishes only that the enclave matches what that file happens to say.")


def verify_search(row: Dict[str, Any], evidence: Dict[str, Any], *, pins: Dict[str, str], uvm_root: str,
                  uvm_min_svn: int, matter_cutoff: Optional[int], reference: Optional[Dict[str, Any]],
                  min_tcb: Optional[Dict[str, Dict[str, int]]] = None,
                  tdx_pins: Optional[Dict[str, str]] = None, tdx_image: Any = None) -> Checks:
    """All checks for one sealed search. `row` is the searches.json entry; `evidence` the bundle it names;
    `reference` the values obtained from InferRoute out of band (None = identity cannot be established);
    `tdx_image` an already-computed tdx_image.ImageReport (--tdx-image), or None."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    c = Checks()
    st = dict(row.get("statement") or {}) if isinstance(row.get("statement"), dict) else {}
    sig_hex = st.pop("sig", None)
    signer = row.get("signer_pub") if isinstance(row.get("signer_pub"), str) else ""

    # 1. statement signature — under the STATED signer; whether that signer is hardware-bound is check 2
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)).verify(bytes.fromhex(sig_hex or ""), canonical(st))
        c.add(True, "statement signature", f"Ed25519 over the canonical statement verifies under {signer[:16]}…")
    except Exception:                                       # noqa: BLE001
        c.add(False, "statement signature", "does NOT verify under the stated signer key (or key/signature malformed)")

    # 2. runtime data and its commitments — these rows ALWAYS appear; a missing or malformed runtime data is a FAIL,
    #    never a silent absence, because an unbound signer is exactly what a forger would ship.
    offer = (evidence or {}).get("offer") if isinstance((evidence or {}).get("offer"), dict) else {}
    rd: Dict[str, Any] = {}
    rd_bytes = b""
    try:
        rd_bytes = base64.b64decode(offer["runtime_data"], validate=True)
        parsed = json.loads(rd_bytes)
        if not isinstance(parsed, dict):
            raise ValueError("runtime data is not a JSON object")
        rd = parsed
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "runtime data present", f"no readable runtime_data object in the evidence bundle ({type(exc).__name__})")
    rd_signer = rd.get("statement_signer_pub")
    c.add(bool(rd) and _is_hex32(rd_signer) and rd_signer.lower() != ZERO32 and rd_signer == signer,
          "signer key committed in runtime data",
          "the signing key is the one the hardware report binds" if rd and rd_signer == signer and _is_hex32(rd_signer) and rd_signer.lower() != ZERO32
          else ("runtime data carries no valid, non-zero statement_signer_pub" if not (_is_hex32(rd_signer) and str(rd_signer).lower() != ZERO32)
                else "the signing key is NOT the one in the runtime data"))
    c.add(bool(rd) and st.get("runtime_data_sha256") == sha256_hex(rd_bytes), "statement names this runtime data",
          f"runtime_data_sha256 {sha256_hex(rd_bytes)[:16]}…" if rd else "no runtime data to compare")
    idx, mdl = rd.get("index_manifest_sha256"), rd.get("model_manifest_sha256")
    commits_ok = (bool(rd) and _names_bytes(idx) and _names_bytes(mdl)
                  and st.get("lifetime_id") == rd.get("lifetime_id") and st.get("index_manifest_sha256") == idx
                  and st.get("model_manifest_sha256") == mdl)
    c.add(commits_ok, "statement matches enclave commitments",
          f"lifetime {str(rd.get('lifetime_id'))[:12]}…, index manifest {str(idx)[:12]}…, encoders {str(mdl)[:12]}… (all non-zero)"
          if commits_ok else "lifetime / index manifest / encoder manifest are missing, zero, EMPTY (a manifest of no "
                                 "files), or differ from the statement")

    # 3-4. hardware and identity, asked by the same code the live client asks them with. `at` is this
    # statement's own time: a reference entry's window must have been current WHEN THE SEARCH RAN, not now.
    at = st.get("started_utc") if isinstance(st.get("started_utc"), str) else None
    _clock_ok, _clock_why = clocks_agree(st)
    c.add(_clock_ok, "machine clock agrees with the client's", _clock_why)
    # The floor is resolved AT THIS STATEMENT'S TIME. A floor signed after a search ran did not
    # constrain it, so it must SKIP rather than PASS: measured 2026-09-28, the live signed reference
    # carried a FLAT floor and every delivered search predates it by three days.
    reference_floor, floor_skip = reference_firmware_floor_at(reference, at)
    operation_floor = (effective_firmware_floors(reference_floor, min_tcb)
                       if reference_floor is not None else min_tcb)
    floor_source = ("operator-declared authenticated reference" if reference_floor is not None
                    else "explicit verifier configuration")
    if is_tdx_offer(offer):
        # Judged at the search's own time, like every other row here: Intel's TCB info, QE identity and CRLs,
        # and Google's certificate, must have been current WHEN THE SEARCH RAN, not now.
        info = check_tdx(c, offer, rd_bytes, at_iso=at, pins=tdx_pins)
        check_tdx_identity(c, rd, info, reference, at)
        if tdx_image is not None:
            check_tdx_image(c, info, tdx_image)
    else:
        p = check_hardware(c, offer, rd, rd_bytes, pins=pins, uvm_root=uvm_root, uvm_min_svn=uvm_min_svn,
                           policy_b64=(evidence or {}).get("policy_b64"), min_tcb=operation_floor,
                           floor_skip=floor_skip, floor_source=floor_source)
        check_identity(c, rd, p, reference, at)

    # 5. content bindings — what this operation was, and that the record shows exactly what was signed.
    rid = str(st.get("request_id") or "")
    check_recipient(c, st, row)
    # A RECORD MAY BE NEWER THAN THE PROGRAM READING IT. This used to be two branches — document, or else
    # treated as a search — so every future kind fell into check_search_content, whose last line is
    # `len(hits) == st["hits_n"]`. A statement without hits_n then gave 0 == None → FAIL, printed as
    # "0 hits, statement says None": a record from a later build reading as a BAD record, which is the one
    # verdict a verifier must never give by accident. Measured 2026-10-01 across every archive on this
    # machine: search 147 (all carry hits_n), document 13 (none do, correctly routed) — so it did not bite
    # yet, and would have bitten the first new kind.
    #
    # Unknown is now its own answer: SKIP, which `failed` does not count, with a sentence that says the
    # verifier is behind rather than the record being wrong.
    checker = CONTENT_CHECKS.get(str(st.get("kind") or "search"))
    if checker is not None:
        checker(c, st, row, rid)
    else:
        c.add(None, "content bindings for this operation",
              f"this record is a {str(st.get('kind'))!r} operation, which this verifier predates — a newer "
              "client can open this check. Nothing failed, and every check above still applies.")
    # The enclave-SIGNED cutoff is the fact; the MANIFEST's is the record's unsigned claim about the matter.
    if matter_cutoff is not None:
        c.add(st.get("cutoff_date") == matter_cutoff, "date bound the enclave was given",
              f"signed statement cutoff_date {st.get('cutoff_date')}; the record claims the matter's date bound was {matter_cutoff} "
              "(consistency with an unsigned value — the signed number is the fact)")
    else:
        c.add(None, "date bound the enclave was given", f"signed statement cutoff_date {st.get('cutoff_date')}; the record states no matter date bound")
    check_filters_applied(c, st, row.get("result") if isinstance(row, dict) else None)
    return c


# Every filter the enclave accepts, and the report it makes about applying it. A signed statement that
# carries only the filter's INPUT attests configuration, never enforcement: on 2026-09-19 an auditor read
# "date bound" as an enforcement claim when nothing enforced was attested, and on 2026-09-20 a jurisdiction
# filter was found to match nothing while a statement would have said the search was restricted to it. Same
# class, so one rule rather than a privileged case for the date.
# The main list's built-in office scope on a root with the Asian layer (open_rank.searcher.MAIN_OFFICES, sorted).
MAIN_LIST_SCOPE = ("EP", "US", "WO")

FILTERS = (("cutoff_date", "cutoff_applied", "removed_by_cutoff", "date bound"),
           ("from_date", "from_date_applied", "removed_by_from_date", "from-date bound"),
           ("offices", "offices_applied", "removed_by_offices", "offices"))


def check_filters_applied(c: Checks, st: Dict[str, Any], result: Any = None) -> None:
    """The enclave's own signed account of what each filter DID, checked for consistency with what it was
    given. This is not proof of enforcement — enforcement is behaviour, and no attestation of what ran can
    establish it. It is the difference between a filter that reports its work and one that is silent.

    Absent or null is a SKIP, never a failure: records made before an enclave reported this must not rot,
    and an enclave that simply was not asked for a filter has nothing to report.
    """
    for given_key, applied_key, removed_key, label in FILTERS:
        given, applied = st.get(given_key), st.get(applied_key)
        if applied in (None, {}, []):
            if given in (None, "", [], "None"):
                continue                        # filter not requested, nothing reported: nothing to say
            c.add(None, f"{label} was applied",
                  f"this enclave reports only the {label} it was GIVEN ({given!r}), not what applying it did; "
                  "enforcement is unattested here")
            continue
        if not isinstance(applied, dict):
            c.add(False, f"{label} was applied", f"{applied_key} is not an object: {type(applied).__name__}")
            continue
        reported = applied.get(given_key)
        if given in (None, "", [], "None"):
            # The ONE scope an enclave applies unasked, and says so: on a root carrying the Asian layer, the main
            # ranking always runs on US/EP/WO, and the CN/JP/KR/TW families and any national side list are served
            # as their OWN lists (open_rank.searcher MAIN_OFFICES / split_offices, every TDX image since the Asian
            # layer). Reporting that built-in scope is the enclave being honest, not overriding the request: until
            # 14 Nov this row failed every such TDX record (a false negative, found on real v18 records). Exactly
            # that set is accepted; any other unrequested office set still FAILS.
            # Accepted ONLY where the rows really went somewhere: the opened result (bound to this statement by
            # result_sha256, checked above) carries the separate Asian list, which a root without that layer never
            # has. Without the layer, US/EP/WO applied unasked is an unrequested filter and FAILS; without the
            # result in the bundle (an evidence-only pack) the layer cannot be seen, so the row is not a pass.
            if given_key == "offices" and isinstance(reported, list) and sorted(map(str, reported)) == list(MAIN_LIST_SCOPE):
                has_layer = isinstance(result, dict) and isinstance(result.get("asia"), dict)
                if has_layer:
                    c.add(True, f"{label} was applied",
                          f"no office filter was requested; the main list ran on its built-in scope {list(MAIN_LIST_SCOPE)} "
                          f"(this root's Asian families and national side lists are served as their own lists); "
                          f"{applied.get(removed_key)} of {applied.get('candidates_considered')} candidate(s) were outside it")
                    continue
                if result is None:
                    c.add(None, f"{label} was applied",
                          f"the enclave reports the main list's built-in scope {list(MAIN_LIST_SCOPE)} with no filter requested; "
                          "whether this root serves the other offices as their own lists is shown by the result, which is "
                          "not in this bundle")
                    continue
            c.add(False, f"{label} was applied",
                  f"the enclave reports applying {label} {reported!r} that this statement never asked for")
            continue
        considered, removed = applied.get("candidates_considered"), applied.get(removed_key)
        same = reported == given
        detail = (f"{label} {reported!r} as signed; {removed} of {considered} candidate(s) removed by it"
                  if same else f"applied {label} {reported!r} is NOT the {label} signed in the statement ({given!r})")
        if same and removed == 0:
            # A real 0 is the common case and must not read as "the filter did nothing" (sealed-research,
            # 20 Sep): it means no candidate fell outside the bound.
            detail += " — no candidate fell outside it, which is not the same as the filter not running"
        c.add(same, f"{label} was applied", detail)
    # k needs no report of its own: the statement carries both k and hits_n, so the applied-k check is
    # arithmetic on what is already signed.
    k, hits = st.get("k"), st.get("hits_n")
    if isinstance(k, int) and isinstance(hits, int):
        c.add(hits <= k, "at most k results", f"{hits} hit(s) against k={k}"
              if hits <= k else f"{hits} hit(s) exceeds the k={k} this statement asked for")


CLOCK_TOLERANCE_SECONDS = 300


def clocks_agree(st: Dict[str, Any]) -> Tuple[Optional[bool], str]:
    """Did the machine's clock (started_utc, set by whoever hosts it) agree with the client's (client_utc, which
    the client put in its sealed request and the enclave signed back)? Everything time-scoped in this record is
    judged at started_utc, so a host that set the machine's clock back could have a search judged against a
    reference entry or an Intel document that had already been withdrawn. None = this statement does not carry
    the client's time (an older enclave build)."""
    cu, su = st.get("client_utc"), st.get("started_utc")
    if cu is None:
        return None, ("this statement does not carry the client's clock (the client or the enclave build predates the "
                      "field): nothing here rules out a machine clock set wrong by whoever hosts it")
    a, b = _parse_time(cu), _parse_time(su)
    if a is None or b is None:
        return False, f"cannot compare the clocks (client {cu!r}, machine {su!r})"
    skew = abs((b - a).total_seconds())
    if skew <= CLOCK_TOLERANCE_SECONDS:
        return True, (f"the machine's clock ({su}) was within {int(skew)} s of the client's ({cu}): every time-scoped "
                      "check here is judged at the machine's time, and the client's own clock agreed with it")
    return False, (f"the machine's clock ({su}) differs from the client's ({cu}) by {int(skew)} s, more than "
                   f"{CLOCK_TOLERANCE_SECONDS} s: every time-scoped check here is judged at the machine's time, and "
                   "the client's clock did not agree with it; one of the two was wrong and this record cannot say which")


def check_recipient(c: Checks, st: Dict[str, Any], row: Dict[str, Any]) -> None:
    """Compare the enclave-signed recipient hash with the public key recorded in the search row.

    A match binds the signed destination to that recorded key. It does not prove that the key was the only
    destination, rule out another copy or disclosure channel, or independently establish how the key was
    created or used. Statements from before the field existed get a SKIP that says what is unchecked."""
    rt, want = st.get("reply_to_sha256"), row.get("reply_to")
    if rt is None:
        c.add(None, "signed recipient matches recorded key",
              "this statement predates the signed recipient key; nothing here rules out a second recipient")
    elif not isinstance(want, str) or not want:
        c.add(None, "signed recipient matches recorded key",
              "the statement names a recipient but the record kept no reply key to compare it against")
    else:
        try:
            same = sha256_hex(bytes.fromhex(want)) == rt
        except ValueError:
            same = False
        c.add(same, "signed recipient matches recorded key",
              ("the signed hash matches the public key recorded in this search row; this does not rule out "
               "another copy or disclosure channel, or prove how that key was created or used")
              if same else "the signed recipient is NOT the key this record says was used")


def check_search_content(c: Checks, st: Dict[str, Any], row: Dict[str, Any], rid: str) -> None:
    q = row.get("query_text")
    if isinstance(q, str):
        ok = salted(rid, q) == st.get("query_sha256")
        c.add(ok, "query text is the one searched", "SHA-256(request_id ‖ canonical(query)) == query_sha256" if ok else "query text does NOT match query_sha256")
    else:
        c.add(None, "query text is the one searched", "query text not in bundle; query_sha256 cannot be opened")
    res = row.get("result")
    if isinstance(res, dict):
        ok = salted(rid, res) == st.get("result_sha256")
        c.add(ok, "result is the signed result", "SHA-256(request_id ‖ canonical(result)) == result_sha256" if ok else "result does NOT match result_sha256")
        c.add(len(res.get("hits") or []) == st.get("hits_n"), "hit count as signed", f"{len(res.get('hits') or [])} hits, statement says {st.get('hits_n')}")
    else:
        c.add(None, "result is the signed result", "opened result not in bundle")


def _as_yyyymmdd(value: Any) -> Optional[int]:
    """A date as the enclave may state it: 20180417, "20180417" or "2018-04-17"."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 19000101 <= value <= 20991231 else None
    if isinstance(value, str):
        digits = value.replace("-", "")
        if digits.isdigit() and len(digits) == 8:
            return _as_yyyymmdd(int(digits))
    return None


def check_document(c: Checks, st: Dict[str, Any], row: Dict[str, Any], rid: str) -> None:
    """A document read: the enclave returns the text it holds for one publication number and signs the text,
    the number, how much of the document it held, and the publication date."""
    text = row.get("text")
    if isinstance(text, str):
        ok = salted(rid, text) == st.get("text_sha256")
        c.add(ok, "document text is the one signed",
              "SHA-256(request_id ‖ canonical(text)) == text_sha256" if ok else "the text shown does NOT match text_sha256")
    else:
        c.add(None, "document text is the one signed", "the document's text is not in the bundle; text_sha256 cannot be opened")
    signed_key, shown_key = st.get("key"), row.get("key")
    cov = st.get("coverage") if isinstance(st.get("coverage"), dict) else {}
    held = "; ".join(f"{k}: {v}" for k, v in sorted(cov.items())) or "not stated"
    if shown_key is not None and shown_key != signed_key:
        c.add(False, "document is the one signed", f"the record shows {shown_key}, the enclave signed {signed_key}")
    else:
        c.add(bool(signed_key), "document is the one signed",
              f"{signed_key or '(the statement names no document)'}, published {st.get('publication_date') or 'date not stated'} — "
              f"the enclave signed that it held {held}")
    # THE MATTER'S DATE BOUND APPLIES TO A READ, not only to a search. The enclave refuses a read of art
    # published on or after the bound; the record must fail if one ever got through, or the bound would hold
    # only while someone was watching.
    pub, cut = _as_yyyymmdd(st.get("publication_date")), _as_yyyymmdd(st.get("cutoff_date"))
    if pub is None or cut is None:
        c.add(None, "the document predates the date bound",
              f"publication date {st.get('publication_date')!r} or date bound {st.get('cutoff_date')!r} is not a date this can compare")
    else:
        c.add(pub < cut, "the document predates the date bound",
              f"published {pub}, before the matter's bound {cut}" if pub < cut
              else f"published {pub}, NOT before the matter's bound {cut} — this read went outside the matter's date bound")


# WHAT THIS VERIFIER KNOWS HOW TO OPEN. A kind absent from this table is not an error — it is a record this
# program predates, and it is answered with a SKIP above. Adding a kind here is the whole of teaching a
# newer verifier to check it.
CONTENT_CHECKS = {"search": check_search_content, "document": check_document}


# ───────────────────────────── bundle-level ─────────────────────────────


def check_manifest(bundle_dir: str) -> Tuple[Checks, Dict[str, Any]]:
    """MANIFEST.json is an INDEX, not a seal (it is unsigned). It lets a reader detect a file changed after
    export; it cannot prove the export was honest. Membership is enforced both ways: every required file must
    be listed and present, and every file present must be listed."""
    c = Checks()
    mp = os.path.join(bundle_dir, "MANIFEST.json")
    try:
        manifest = json.load(open(mp))
    except Exception as exc:                                # noqa: BLE001
        c.add(False, "MANIFEST.json", f"missing or unreadable ({type(exc).__name__})")
        return c, {}
    listed = manifest.get("files") or {}
    bad, missing = [], [f for f in REQUIRED_FILES if f not in listed]
    for name, want in listed.items():
        try:
            got = sha256_hex(open(os.path.join(bundle_dir, name), "rb").read())
        except OSError:
            bad.append(f"{name} (missing)")
            continue
        if got != want:
            bad.append(name)
    present = {n for n in os.listdir(bundle_dir) if os.path.isfile(os.path.join(bundle_dir, n))}
    unlisted = sorted(present - set(listed) - UNLISTED_OK)
    ok = not bad and not missing and not unlisted
    c.add(ok, "bundle integrity (MANIFEST is an index, not a seal)",
          f"{len(listed)} files match MANIFEST.json; all required files listed; no unlisted files" if ok
          else f"MISMATCH {bad}; required-but-unlisted {missing}; present-but-unlisted {unlisted}")
    return c, manifest


def extract(bundle_dir: str, out_dir: str, searches: List[Dict[str, Any]]) -> None:
    """Write each search's raw evidence as files for independent tools (snpguest, go-sev-guest, go-cose…)."""
    os.makedirs(out_dir, exist_ok=True)
    for i, row in enumerate(searches, 1):
        ef = row.get("evidence_file")
        if not ef:
            continue
        try:
            ev = json.load(open(os.path.join(bundle_dir, ef)))
        except Exception:                                   # noqa: BLE001
            continue
        offer = ev.get("offer") or {}
        d = os.path.join(out_dir, f"search-{i}")
        os.makedirs(d, exist_ok=True)
        if is_tdx_offer(offer):
            try:
                open(os.path.join(d, "quote.bin"), "wb").write(base64.b64decode(offer["evidence"]["quote"], validate=True))
                open(os.path.join(d, "ccel.bin"), "wb").write(base64.b64decode(offer["evidence"]["ccel"], validate=True))
                open(os.path.join(d, "endorsements.json"), "w").write(json.dumps(offer.get("endorsements"), indent=1))
                open(os.path.join(d, "runtime_data.json"), "wb").write(base64.b64decode(offer.get("runtime_data", ""), validate=True))
                open(os.path.join(d, "statement.json"), "w").write(json.dumps(row.get("statement"), indent=1, sort_keys=True))
            except Exception as exc:                        # noqa: BLE001
                open(os.path.join(d, "EXTRACT-FAILED.txt"), "w").write(f"{type(exc).__name__}: {exc}\n")
            continue
        try:
            open(os.path.join(d, "report.bin"), "wb").write(base64.b64decode(offer.get("evidence", ""), validate=True))
            certs = load_certs(base64.b64decode(offer.get("endorsements", ""), validate=True))
            from cryptography.hazmat.primitives import serialization
            open(os.path.join(d, "vcek.pem"), "wb").write(certs[0].public_bytes(serialization.Encoding.PEM))
            open(os.path.join(d, "ask_ark.pem"), "wb").write(b"".join(x.public_bytes(serialization.Encoding.PEM) for x in certs[1:]))
            open(os.path.join(d, "uvm_endorsement.cose"), "wb").write(base64.b64decode(offer.get("uvm_endorsements", ""), validate=True))
            open(os.path.join(d, "runtime_data.json"), "wb").write(base64.b64decode(offer.get("runtime_data", ""), validate=True))
            if ev.get("policy_b64"):
                open(os.path.join(d, "policy.rego"), "wb").write(base64.b64decode(ev["policy_b64"]))
            open(os.path.join(d, "statement.json"), "w").write(json.dumps(row.get("statement"), indent=1, sort_keys=True))
        except Exception as exc:                            # noqa: BLE001
            open(os.path.join(d, "EXTRACT-FAILED.txt"), "w").write(f"{type(exc).__name__}: {exc}\n")
    print(f"extracted raw evidence under {out_dir}/search-N/ (report.bin, vcek.pem, ask_ark.pem, uvm_endorsement.cose, runtime_data.json, policy.rego, statement.json)")


def _parse_min_tcb(items: List[str]) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for it in items:
        product, _, spec = it.partition("=")
        floor: Dict[str, int] = {}
        for kv in spec.split(","):
            k, _, v = kv.partition(":")
            if k and v.isdigit():
                floor[k] = int(v)
        out[product] = floor
    return out


def main(argv: Optional[List[str]] = None) -> int:
    """Exit codes: 0 every check passed under production roots; 1 one or more checks failed (or nothing to
    verify); 2 usage / refused; 3 every check passed but under TEST roots (never a verification of Azure);
    4 every check passed, but the reference was signed and no --reference-key was given, so the identity
    rests on a file nobody authenticated."""
    import argparse
    class _Parser(argparse.ArgumentParser):
        """argparse cannot tell a VALUE that starts with "-" from a flag, and several of the values here can:
        a base64url fingerprint begins with a hyphen about 1.3% of the time (measured by sealed-research: 51
        of 4,000). The user then sees "expected one argument" and has no idea why a correct paste failed.
        Say what to do instead — the equals form is the only shape immune to it."""

        def error(self, message: str) -> None:                  # type: ignore[override]
            if "expected one argument" in message:
                message += ("\n\nIf the value you pasted starts with '-' (base64url fingerprints often do), "
                            "attach it with '=' so it cannot be read as a flag:\n"
                            "    --uvm-root=VALUE      --reference-key=VALUE      --amd-pin=PRODUCT:VALUE")
            super().error(message)

    ap = _Parser(description="Independently verify an attested prior-art record bundle.")
    ap.add_argument("bundle", help="the export directory (record.html, searches.json, MANIFEST.json, *.evidence.json)")
    ap.add_argument("--reference", default=None, metavar="FILE",
                    help="InferRoute's published reference (policy_sha256, index_manifest_sha256, model_manifest_sha256), obtained OUT OF BAND; without it identity FAILS")
    ap.add_argument("--reference-key", default=None, metavar="ED25519_PUB_HEX",
                    help="InferRoute's long-lived publication key, recorded at first use; verifies the reference file's signature")
    ap.add_argument("--min-tcb", action="append", default=[], metavar="PRODUCT=snpSPL:N,ucodeSPL:N",
                    help="minimum firmware TCB per product line (same shape as the UVM SVN floor)")
    ap.add_argument("--extract", default=None, metavar="DIR", help="also write each search's raw evidence as files for independent tools")
    ap.add_argument("--amd-pin", action="append", default=[], metavar="PRODUCT=SPKI_SHA256_HEX", help="TEST ROOTS ONLY; requires --i-am-testing")
    ap.add_argument("--check-revocation", action="store_true",
                    help="also ask AMD whether the chip certificates are revoked (needs network; off by default "
                         "so an offline run stays deterministic)")
    ap.add_argument("--uvm-root", default=None, help="TEST ROOTS ONLY; requires --i-am-testing")
    ap.add_argument("--tdx-pin", action="append", default=[], metavar="intel_root|gce_root=SPKI_SHA256_HEX",
                    help="TEST ROOTS ONLY; requires --i-am-testing")
    ap.add_argument("--uvm-min-svn", type=int, default=UVM_MIN_SVN)
    ap.add_argument("--tdx-image", default=None, metavar="DIR",
                    help="the PUBLISHED Intel TDX image (uki.efi, root.img, verity.img): adds the image rows of tdx_image.py to every TDX search")
    ap.add_argument("--tdx-source", default=None, metavar="PATH", help="with --tdx-image: the published source (git checkout or unpacked tarball) to compare the image's files with")
    ap.add_argument("--tdx-root-tree", default=None, metavar="DIR", help="with --tdx-image: an already-extracted root (when fsck.erofs is not available)")
    ap.add_argument("--i-am-testing", action="store_true", help="acknowledge that pin overrides make this a TEST run, never a verification of Azure (exit 3 at best)")
    a = ap.parse_args(argv)

    try:
        import cryptography
        major = int(str(cryptography.__version__).split(".")[0])
    except Exception:                                       # noqa: BLE001
        print("REFUSED: the `cryptography` package is required (pip install cryptography>=42)")
        return 2
    if major < MIN_CRYPTOGRAPHY:
        print(f"REFUSED: cryptography {cryptography.__version__} is too old; this verifier needs >= {MIN_CRYPTOGRAPHY} (pip install -U cryptography). Not a verdict on the record.")
        return 2

    test_roots = bool(a.amd_pin) or a.uvm_root is not None or bool(a.tdx_pin)
    if test_roots and not a.i_am_testing:
        print("REFUSED: --amd-pin / --uvm-root / --tdx-pin replace the production roots; a run with them can never verify an Azure record. "
              "Add --i-am-testing if that is what you mean (the exit code will then be 3, not 0).")
        return 2
    pins = dict(AMD_ARK_SPKI_SHA256)
    for kv in a.amd_pin:
        k, _, v = kv.partition("=")
        pins[k] = v.lower()
    uvm_root = a.uvm_root or MS_UVM_ROOT_SHA256_B64URL
    tdx_pins = dict(TDX_PINS)
    for kv in a.tdx_pin:
        k, _, v = kv.partition("=")
        if k not in TDX_PINS:
            print(f"REFUSED: --tdx-pin names {k!r}; expected intel_root or gce_root")
            return 2
        tdx_pins[k] = v.lower()
    reference = None
    if a.reference:
        try:
            reference = load_reference(a.reference)
            if not isinstance(reference, dict):
                raise ValueError("not an object")
        except Exception as exc:                            # noqa: BLE001
            print(f"REFUSED: --reference {a.reference} unreadable ({type(exc).__name__})")
            return 2

    print(f"Attested prior-art record: {os.path.abspath(a.bundle)}")
    print("Trust model: two root pins (AMD ARK per product line, Microsoft Supply Chain RSA Root CA 2022) plus signature links. "
          + ("Revocation: AMD's ARK-signed CRL is fetched and the ASK checked against it (--check-revocation). "
             if a.check_revocation else "No revocation checking (pass --check-revocation to fetch AMD's CRL). ")
          + "No basicConstraints / keyUsage / path-length validation. Identity comes only from --reference. "
          "Intel TDX searches: Intel SGX Root CA and Google's GCE-cc-tcb-root pinned instead, with Intel's signed "
          "TCB documents and CRLs carried in the evidence and judged at each search's time.")
    if test_roots:
        print("!!! NON-PRODUCTION ROOTS PINNED (--i-am-testing): this run verifies a TEST enclave, never Azure. Exit code 3 at best. !!!")
    c0, manifest = check_manifest(a.bundle)
    # Looked up unconditionally. Deriving these only when a reference was supplied made the row say "no
    # attestation in this folder" for a folder that plainly contained one — absence and not-having-looked
    # wearing the same words. What is on disk does not depend on which flags were passed.
    _att = os.path.join(a.bundle, "trust-anchors", "publication-key-attestation.json")
    _bun = os.path.join(a.bundle, "trust-anchors", "publication-key-attestation.bundle")
    _att_paths = (_bun if os.path.isfile(_bun) else None,
                  _att if os.path.isfile(_att) else None)
    if reference is not None:
        check_reference_signature(c0, reference, a.reference_key)
    c0.dump()
    fails = len(c0.failed)
    try:
        searches = json.load(open(os.path.join(a.bundle, "searches.json")))
        if not isinstance(searches, list):
            raise ValueError("not a list")
    except Exception as exc:                                # noqa: BLE001
        print(f"  FAIL searches.json: missing or unreadable ({type(exc).__name__})")
        return 1
    cutoff = manifest.get("matter_cutoff") if isinstance(manifest.get("matter_cutoff"), int) else None
    min_tcb = _parse_min_tcb(a.min_tcb)
    # A firmware floor may also travel IN the reference, so a firm does not have to know SPL numbers to hold
    # one. A floor given on the command line wins, and a reference that pins none leaves the check a SKIP.
    try:
        reference_floors = reference_firmware_floors(reference)
    except ValueError as exc:
        print(f"REFUSED: invalid reference firmware requirement: {exc}")
        return 2
    # Reference floors are selected PER STATEMENT in verify_search, at that statement's own time.
    # Keeping the CLI floor separate is what stops a later reference threshold being applied
    # retroactively to an older run — merging the flattened all-window maximum here did exactly that.
    _ = reference_floors   # parsed above so a malformed reference still REFUSES; not used as a floor
    listed = set((manifest.get("files") or {}).keys())
    # A record can legitimately hold no search and still hold evidence: the sealed SESSION with the AI
    # machine (AUDIT.md claim 7). Such a pack became producible on 23 Sep, which made this branch reachable
    # in normal use for the first time. It must still not PASS -- an empty record must never be passed off
    # as verified -- but "FAILED" is read as "the evidence is bad", and the truth is that no search was run.
    absent_searches = False
    try:
        in_folder = sorted(n for n in os.listdir(a.bundle)
                           if n.startswith("session-") and n.endswith(".receipt.json"))
    except OSError:
        in_folder = []
    if not searches:
        absent_searches = True
        if in_folder:
            print("  FAIL sealed searches: this record contains NO sealed search, so this program verified "
                  "nothing about searching. That is an ABSENCE -- no search was run for this matter -- not a "
                  "defect in the evidence. It is still not a pass.")
            print(f"  NOTE sealed session: {len(in_folder)} session receipt(s) present "
                  f"({', '.join(in_folder)}). This program does NOT verify them: they are the professional's "
                  "own device reporting on the AI machine. Audit them by hand -- see claim 7 in AUDIT.md.")
        else:
            print("  FAIL sealed searches: this record contains NO sealed search — there is nothing to verify")
        fails += 1
    seen_policies: Dict[str, str] = {}
    seen_chains: Dict[Tuple[str, bytes], Tuple[str, Any, Any]] = {}
    seen_host_data: set = set()
    tdx_searches = 0
    tdx_image_report = None
    if a.tdx_image:
        try:
            _ti = load_tdx_image_module()
        except Exception as exc:                            # noqa: BLE001 — a vendored verifier without the file beside it
            print(f"REFUSED: --tdx-image needs tdx_image.py beside this verifier ({type(exc).__name__}: {exc})")
            return 2
        try:
            tdx_image_report = _ti.verify_image(a.tdx_image, source=a.tdx_source, root_tree=a.tdx_root_tree)
        except Exception as exc:                            # noqa: BLE001 — a crash must read as a refusal, not a traceback
            print(f"REFUSED: --tdx-image {a.tdx_image} could not be assessed ({type(exc).__name__}: {exc})")
            return 2
    firmware_floor_results: List[bool] = []
    posture_results: List[bool] = []
    posture_states: List[Optional[str]] = []
    for i, row in enumerate(searches, 1):
        if not isinstance(row, dict):
            print(f"\nSearch {i}: FAIL malformed row")
            fails += 1
            continue
        print(f"\nSearch {i} — session {row.get('session_id')}, recorded {row.get('at')}")
        ev: Dict[str, Any] = {}
        ef = row.get("evidence_file")
        if ef:
            if ef not in listed:
                print(f"  FAIL evidence file: {ef} is not listed in MANIFEST.json")
                fails += 1
            try:
                raw = open(os.path.join(a.bundle, ef), "rb").read()
                if row.get("evidence_sha256") and sha256_hex(raw) != row["evidence_sha256"]:
                    print(f"  FAIL evidence file: {ef} sha256 does not match searches.json")
                    fails += 1
                loaded = json.loads(raw)
                ev = loaded if isinstance(loaded, dict) else {}
            except Exception as exc:                        # noqa: BLE001
                print(f"  FAIL evidence file: {ef} unreadable ({type(exc).__name__})")
                fails += 1
        else:
            print("  FAIL evidence file: none named for this search")
            fails += 1
        try:
            # Keyed on the ASK's own bytes, never on a serial: AMD issues every VCEK with serial 0, so a
            # serial is not an identity here and deduplicating on one silently collapses the whole record
            # to a single certificate. An earlier version of this did, and reported "1 distinct VCEK" for
            # a record spanning two chips.
            _rep = base64.b64decode((ev.get("offer") or {}).get("evidence", ""), validate=True)
            if len(_rep) == REPORT_LEN:
                seen_host_data.add(parse_report(_rep)["host_data"].hex())
        except Exception:                                   # noqa: BLE001 — the report is checked per search
            pass
        try:
            _certs = load_certs(base64.b64decode((ev.get("offer") or {}).get("endorsements", ""), validate=True))
            _prod = (_der_ia5(_ext(_certs[0], OID_PRODUCT)) or "").split("-", 1)[0]
            _ask = next((x for x in _certs[1:] if _cn(x) == f"SEV-{_prod}"), None)
            _ark = next((x for x in _certs[1:] if _cn(x) == f"ARK-{_prod}"), None)
            if _prod and _ask is not None and _ark is not None:
                seen_chains.setdefault((_prod, _ask.tbs_certificate_bytes), (_prod, _ask, _ark))
        except Exception:                                   # noqa: BLE001 — the chain is checked per search above
            pass
        if ev.get("policy_b64"):
            try:
                _hd = sha256_hex(base64.b64decode(ev["policy_b64"]))
                if _hd not in seen_policies:
                    seen_policies[_hd] = ev["policy_b64"]
            except Exception:                               # noqa: BLE001 — a malformed policy is reported by the row below
                pass
        tdx_searches += int(is_tdx_offer(ev.get("offer")))
        try:
            c = verify_search(row, ev, pins=pins, uvm_root=uvm_root, uvm_min_svn=a.uvm_min_svn, matter_cutoff=cutoff,
                              reference=reference, min_tcb=min_tcb, tdx_pins=tdx_pins, tdx_image=tdx_image_report)
        except Exception as exc:                            # noqa: BLE001 — a crash must read as a refusal, not a traceback
            print(f"  FAIL verifier error on this search: {type(exc).__name__}: {exc}")
            fails += 1
            continue
        c.dump()
        # The image rows answer how the program was built, not whether this record is intact: they decide the
        # TDX grade below and never the exit code.
        fails += len([f for f in c.failed if not str(f).startswith("image:")])
        posture_results.append(c.tdx_posture_verified is True)
        posture_states.append(getattr(c, "tdx_posture_state", None))
        if c.tdx_posture_verified is not None:
            st = getattr(c, "tdx_posture_state", None)
            print("  image posture: " + ("VERIFIED — every required image row passed for this search" if c.tdx_posture_verified
                                         else "NOT VERIFIED (found a difference) — see the image rows above" if st == "differs"
                                         else "NOT VERIFIED (incomplete: a missing input, a tool, or a supplied file that could not be "
                                         "read — see the image rows above)"))
        firmware_floor_results.append(any(status == "PASS" and name == "configured firmware TCB floor"
                                          for status, name, _ in c.rows))
    if searches:
        cc = Checks()
        check_key_attestation(cc, _att_paths[0], _att_paths[1], a.reference_key)
        # Read only if the manifest listed it — an attacker-supplied side file must not be able to narrate a
        # gap it created. Membership is already enforced both ways, so an unlisted unanswered.json fails the
        # bundle before we get here.
        unanswered = None
        up = os.path.join(a.bundle, "unanswered.json")
        if os.path.exists(up):
            try:
                loaded = json.load(open(up))
                unanswered = loaded if isinstance(loaded, list) else None
            except (OSError, ValueError):
                unanswered = None
        check_completeness(cc, [r for r in searches if isinstance(r, dict)], unanswered)
        if cc.rows:
            print("\nRecord")
            cc.dump()
            fails += len(cc.failed)
    if a.extract:
        extract(a.bundle, a.extract, [r for r in searches if isinstance(r, dict)])
    # OPTIONAL: the AI session receipts, re-checked offline by verify_ai_receipt.py when it travels in the record.
    # Rows only; no effect on `fails`, the exit code, or the confidentiality statements below (those still cover
    # the SEARCH lane alone until the AI lane's wording is graded in its own right).
    report_ai_receipts(a.bundle, [r for r in searches if isinstance(r, dict)])
    revocation_failed = False
    if searches and a.check_revocation:
        rc_checks = Checks()
        revocation_ok = check_revocation(rc_checks, list(seen_chains.values()))
        rc_checks.dump()
        revocation_failed = not revocation_ok
        fails += len(rc_checks.failed)
    print()
    if fails == 1 and absent_searches:
        print("RESULT: NOTHING VERIFIED — this record contains no sealed search, so there was nothing for "
              "this program to check. Not a pass, and not a finding against the evidence.")
    elif fails:
        print(f"RESULT: FAILED — {fails} check(s) did not pass; see FAIL lines above")
    elif test_roots:
        print("RESULT: no failing record checks UNDER TEST ROOTS — this is not a verification of an Azure enclave (exit 3)")
    else:
        if isinstance(reference, dict) and reference.get("sig") and not a.reference_key:
            print("RESULT: no failing record checks, but this reference was NOT authenticated (exit 4); SKIP rows remain unverified")
            print("        The identity above was checked against a signed file nobody verified. Obtain InferRoute's "
                  "publication key from your engagement letter and pass --reference-key to close this.")
        else:
            print("RESULT: no failing record checks under production roots; SKIP rows remain unverified" + ("" if reference else " — but identity FAILED above"))
    print("Completeness: with sequence numbers the record shows every search of each enclave SHOWN, in order — not that every enclave is shown, "
          "and not a search dropped from the very end of a lifetime; without them, only what it shows.")
    print("Not redone here: confinement of the machine that made this record (self-reported); fetching anything"
          + ("" if a.check_revocation else "; certificate revocation") + ".")
    if searches:
        report_confidentiality(
            [(hd, pol) for hd, pol in seen_policies.items()],
            reference=reference,
            floor_pinned=(len(firmware_floor_results) == len(searches) and all(firmware_floor_results)),
            revocation_checked=bool(a.check_revocation and not revocation_failed),
            # An unsigned reference remains usable as manually supplied expected measurements, but
            # this program has not authenticated its provenance. A supplied key alone proves nothing;
            # the signature must exist and the earlier signature check must pass (record_ok below).
            authenticated=bool(isinstance(reference, dict) and reference.get("sig") and a.reference_key),
            record_ok=(fails == 0),
            committed=seen_host_data,
            production_roots=not test_roots,
            tdx_searches=tdx_searches, searches_total=len(searches),
            tdx_image_checked=bool(searches) and len(posture_results) == len(searches) and all(posture_results),
            tdx_image_facts=tdx_image_facts(tdx_image_report),
            # None: no --tdx-image; else the worst of the searches' states: a found difference anywhere outranks an
            # incomplete check, which outranks verified.
            tdx_image_state=None if tdx_image_report is None else
            ("differs" if "differs" in posture_states else "incomplete" if ("incomplete" in posture_states or not searches
             or len(posture_states) != len(searches)) else "verified"))
    # A reference that is signed but was checked against no key: every other line can pass, and the identity
    # still rests on a file nobody authenticated. That is not a clean verification, and the exit code has to
    # say so — a reader who only reads the number would otherwise be told the strongest verdict.
    unauthenticated = bool(isinstance(reference, dict) and reference.get("sig") and not a.reference_key)
    if fails:
        return 1
    if test_roots:
        return 3
    return 4 if unauthenticated else 0


if __name__ == "__main__":
    sys.exit(main())
