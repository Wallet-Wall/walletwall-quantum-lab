"""Extract the published signature-count figures that signature margins 01 is compared with.

Usage: python -I tools/sigm_known_answers.py UPSTREAM_DIR OUT.json
       python -I tools/sigm_known_answers.py UPSTREAM_DIR --check PARAMS.json

UPSTREAM_DIR holds three files of chrisfenner/slh-dsa-rls (Apache-2.0) at the pinned commit:
README.md, pkg/slhdsa/param_test.go and pkg/slhdsa/param.go (the computation the figures come
from; pinned, read by people, not parsed). Each is refused unless its SHA-512 equals the pin
below; nothing of the upstream repository is carried here. The figures are the README's
`sigs at N` column (log2 of the number of signatures at which the tool's security level falls to
N bits) and the expectations of the upstream test. That repository says it is based on, and
tested against, Fluhrer's parameter search and Fluhrer and Dang, "Smaller SPHINCS+" (IACR ePrint
2024/018); which figure comes from where is not stated there and was not checked.

With --check the extraction is compared with the `publishedThresholds` member of a parameter
file; exit 1 on any difference. Exit codes: 0 ok, 1 different, 64 usage, 65 a pinned file differs,
66 unreadable.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import Any

REPOSITORY = "https://github.com/chrisfenner/slh-dsa-rls"
COMMIT = "375c69e638b079fdf4bb8ef10c9c3549f08e05f9"
PINS = {
    "README.md": "62fbf25ca497c8cefa897714286f77ec0cb66d36a96048cf8e328d0af2323cf5d24f9dab781d59fe97f2f0cfbf490f96a5d3153a57415537e3fc6fa526db0615",
    "pkg/slhdsa/param_test.go": "1968e82606176c6fd51e56e4042521ef7ef1d2c082603a96fe2f8a64d821ecd971d3c277d32717d3d8a19ab8282acd4d4b9e6fddad46fb3503b0851bf5f1805f",
    "pkg/slhdsa/param.go": "17efdf348ff492284a7ecd243f845df1a04f2ce49b690301ccd45c66bdf25ef229a0117a5f69e0c9a5ac374eab93b42ae2dae786588b0bd9138de0dc356b5fa1",
}

_HEADER = re.compile(r"\| id \| h \| d \| h' \| a \| k \| w \| m \| sig bytes \| .* \| sigs at (\d+) \|")
_CASE = re.compile(
    r'Name:\s+"([A-Za-z0-9-]+)",.*?TargetSecurityLevel:\s+(\d+),\s+HPrime:\s+(\d+),\s+D:\s+(\d+),\s+T:\s+(\d+),\s+K:\s+(\d+),'
    r".*?ReducedTarget:\s+(\d+),\s+SignaturesAtTarget:\s+([0-9.]+),\s+SignaturesAtReducedTarget:\s+([0-9.]+),",
    re.S,
)


def hundredths(text: str) -> str:
    """ "27.25" -> "2725", "44" -> "4400", "31.2" -> "3120"; anything else is refused."""
    m = re.fullmatch(r"(\d{1,3})(?:\.(\d{1,2}))?", text)
    if m is None:
        raise ValueError(f"NOT_A_FIGURE:{text!r}")
    return str(int(m.group(1)) * 100 + int((m.group(2) or "0").ljust(2, "0")))


def _read(root: str, rel: str) -> str:
    with open(os.path.join(root, *rel.split("/")), "rb") as fh:
        data = fh.read()
    if hashlib.sha512(data).hexdigest() != PINS[rel]:
        print(f"{rel}: SHA-512 differs from the pin", file=sys.stderr)
        raise SystemExit(65)
    return data.decode("utf-8")


def extract(root: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    level = None
    for line in _read(root, "README.md").splitlines():
        header = _HEADER.fullmatch(line.strip())
        if header:
            level = header.group(1)
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if level and len(cells) == 13 and cells[0].startswith("rls"):
            rows.append(
                {
                    "id": cells[0],
                    "origin": "README.md",
                    "h": cells[1],
                    "a": cells[4],
                    "k": cells[5],
                    "level": level,
                    "publishedHundredths": hundredths(cells[12]),
                }
            )
        elif not line.strip().startswith("|"):
            level = None
    for name, target, hp, d, a, k, reduced, at_target, at_reduced in _CASE.findall(_read(root, "pkg/slhdsa/param_test.go")):
        h = str(int(hp) * int(d))
        for suffix, lvl, value in (("target", target, at_target), ("reduced", reduced, at_reduced)):
            rows.append(
                {
                    "id": f"{name}-{suffix}",
                    "origin": "pkg/slhdsa/param_test.go",
                    "h": h,
                    "a": a,
                    "k": k,
                    "level": lvl,
                    "publishedHundredths": hundredths(value),
                }
            )
    return rows


def document(root: str) -> dict[str, Any]:
    _read(root, "pkg/slhdsa/param.go")
    return {
        "repository": REPOSITORY,
        "commit": COMMIT,
        "licence": "Apache-2.0",
        "files": [{"path": p, "sha512": PINS[p]} for p in sorted(PINS)],
        "rows": extract(root),
    }


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "--check":
        try:
            with open(argv[2], encoding="utf-8") as fh:
                committed = json.load(fh)["publishedThresholds"]
        except (OSError, ValueError, KeyError) as exc:
            print(f"cannot read {argv[2]}: {exc}", file=sys.stderr)
            return 66
        same = committed == document(argv[0])
        print(
            f"published thresholds: {len(committed['rows'])} rows, {'IDENTICAL to' if same else 'DIFFERENT from'} the pinned upstream files"
        )
        return 0 if same else 1
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 64
    try:
        doc = document(argv[0])
    except OSError as exc:
        print(f"cannot read: {exc}", file=sys.stderr)
        return 66
    with open(argv[1], "w", encoding="ascii", newline="\n") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"{len(doc['rows'])} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
