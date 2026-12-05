"""Minimal DER for the key containers OpenSSL reads and writes (RFC 5280 SPKI, RFC 5958 PKCS #8).

Only what the OpenSSL oracle needs: build a SubjectPublicKeyInfo and a OneAsymmetricKey around raw
key bytes, and read the raw bytes back out. ML-DSA private keys use the ``expandedKey`` choice of the
LAMPS ML-DSA private-key CHOICE when written, and accept ``both`` (seed and expanded key) when read.
"""

from __future__ import annotations

ML_DSA_ARC = {"ML-DSA-44": 17, "ML-DSA-65": 18, "ML-DSA-87": 19}
SLH_DSA_ARC = {
    "SLH-DSA-SHA2-128s": 20,
    "SLH-DSA-SHA2-128f": 21,
    "SLH-DSA-SHA2-192s": 22,
    "SLH-DSA-SHA2-192f": 23,
    "SLH-DSA-SHA2-256s": 24,
    "SLH-DSA-SHA2-256f": 25,
    "SLH-DSA-SHAKE-128s": 26,
    "SLH-DSA-SHAKE-128f": 27,
    "SLH-DSA-SHAKE-192s": 28,
    "SLH-DSA-SHAKE-192f": 29,
    "SLH-DSA-SHAKE-256s": 30,
    "SLH-DSA-SHAKE-256f": 31,
}


class DerError(ValueError):
    pass


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def oid(param: str) -> bytes:
    """DER OBJECT IDENTIFIER 2.16.840.1.101.3.4.3.<arc> (NIST CSOR signature algorithms)."""
    arc = ML_DSA_ARC.get(param) or SLH_DSA_ARC.get(param)
    if arc is None:
        raise DerError(f"no object identifier for {param}")
    return tlv(0x06, bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, arc]))


def spki(param: str, pk: bytes) -> bytes:
    return tlv(0x30, tlv(0x30, oid(param)) + tlv(0x03, b"\x00" + pk))


def pkcs8(param: str, sk: bytes) -> bytes:
    """OneAsymmetricKey v0. ML-DSA: privateKey holds the expandedKey OCTET STRING; SLH-DSA: the raw key."""
    inner = tlv(0x04, sk) if param in ML_DSA_ARC else sk
    return tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, oid(param)) + tlv(0x04, inner))


def read(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """One TLV at ``pos``: (tag, content, position after it)."""
    if pos + 2 > len(data):
        raise DerError("truncated")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        k = first & 0x7F
        if k == 0 or k > 4 or pos + k > len(data):
            raise DerError("bad length")
        length = int.from_bytes(data[pos : pos + k], "big")
        pos += k
    end = pos + length
    if end > len(data):
        raise DerError("truncated content")
    return tag, data[pos:end], end


def children(content: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(content):
        tag, value, pos = read(content, pos)
        out.append((tag, value))
    return out


def public_key_from_spki(der: bytes) -> bytes:
    tag, body, _ = read(der)
    items = children(body) if tag == 0x30 else []
    if len(items) != 2 or items[1][0] != 0x03 or not items[1][1].startswith(b"\x00"):
        raise DerError("not a SubjectPublicKeyInfo")
    return items[1][1][1:]


def private_key_from_pkcs8(param: str, der: bytes) -> bytes:
    tag, body, _ = read(der)
    items = children(body) if tag == 0x30 else []
    if len(items) < 3 or items[2][0] != 0x04:
        raise DerError("not a OneAsymmetricKey")
    key = items[2][1]
    if param not in ML_DSA_ARC:
        return key
    ktag, kval, _ = read(key)
    if ktag == 0x04:  # expandedKey
        return kval
    if ktag == 0x30:  # both: SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
        parts = children(kval)
        if len(parts) == 2 and parts[1][0] == 0x04:
            return parts[1][1]
    raise DerError("ML-DSA private key has neither an expanded key nor both forms")
