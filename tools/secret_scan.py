#!/usr/bin/env python3
"""Scan files for secret-shaped content before anything is published.

Looks for private-key blocks, common credential token shapes and raw key-material encodings.
SHA-512 digests (128 hex characters) are expected in evidence and are not reported.
A planted-positive self-test runs first, so a scan that cannot detect anything fails loudly.
Usage: python -I tools/secret_scan.py FILE...    (exit 1 if anything is found)
"""

from __future__ import annotations

import re
import sys

PATTERNS = {
    "PRIVATE_KEY_BLOCK": re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"),
    "AWS_ACCESS_KEY": re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    "GITHUB_TOKEN": re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    "OPENAI_STYLE_KEY": re.compile(rb"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
    "ANTHROPIC_KEY": re.compile(rb"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    "SLACK_TOKEN": re.compile(rb"\bxox[abpr]-[A-Za-z0-9-]{10,}\b"),
    "JWT": re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "GOOGLE_API_KEY": re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b"),
    "ETH_PRIVATE_KEY_SHAPE": re.compile(rb"(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])"),
    "SEED_PHRASE_WORDS": re.compile(rb"\b(?:mnemonic|seed phrase|recovery phrase)\s*[:=]\s*\"?[a-z]+(?: [a-z]+){11,23}"),
}

SELF_TEST = [
    b"-----BEGIN " + b"PRIVATE KEY-----",
    b"AKIA" + b"ABCDEFGHIJKLMNOP",
    b"ghp_" + b"a" * 36,
    b"0x" + b"ab" * 32,
    b"mnemonic: " + b" ".join([b"word"] * 12),
]


def scan(data: bytes) -> list[str]:
    return [name for name, rx in PATTERNS.items() if rx.search(data)]


def main(argv: list[str]) -> int:
    missed = [s for s in SELF_TEST if not scan(s)]
    if missed:
        print(f"self-test failed: {len(missed)} planted positives not detected", file=sys.stderr)
        return 2
    found = 0
    for path in argv[1:]:
        with open(path, "rb") as fh:
            hits = scan(fh.read())
        for h in hits:
            print(f"{path}: {h}")
            found += 1
    print(f"self-test {len(SELF_TEST)}/{len(SELF_TEST)} detected; scanned {len(argv) - 1} files; {found} findings")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
