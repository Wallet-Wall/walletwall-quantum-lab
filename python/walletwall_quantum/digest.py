"""SHA-512 L0 fingerprints and L1 domain-separated commitments (mirror of lab-core digest.rs).

L1 = SHA-512( UTF-8(tag) || 0x00 || UTF-8(JCS-WW(object)) ), the WWIP 0.1 section 8 construction.
`TAG_WWIP_MANIFEST` is the WWIP 0.1 registry tag; the quantum-lab tags are lab-owned.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .jcs import canonicalize

TAG_WWIP_MANIFEST = "walletwall.integrity/0.1/manifest"
TAG_LAB_ARTIFACT = "walletwall.quantum-lab/0.1/artifact"
TAG_LAB_INPUTS = "walletwall.quantum-lab/0.1/inputs"
TAG_LAB_RESULTS = "walletwall.quantum-lab/0.1/results"
TAGS = (TAG_WWIP_MANIFEST, TAG_LAB_ARTIFACT, TAG_LAB_INPUTS, TAG_LAB_RESULTS)

_HEX512 = re.compile(r"[0-9a-f]{128}")


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def l1_preimage(tag: str, canonical_text: str) -> bytes:
    if tag not in TAGS:
        raise ValueError("unknown domain tag")
    return tag.encode("ascii") + b"\x00" + canonical_text.encode("utf-8")


def l1_digest(tag: str, value: Any) -> str:
    return sha512_hex(l1_preimage(tag, canonicalize(value)))


def is_hex512(s: Any) -> bool:
    return isinstance(s, str) and _HEX512.fullmatch(s) is not None
