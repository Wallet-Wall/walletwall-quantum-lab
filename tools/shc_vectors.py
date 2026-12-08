"""Stateful hash conformance 01: the known answers of RFC 8554 and RFC 9858, the cases derived from them and the
synthetic cases, each with the opinions of two published implementations.

Usage, in the tool environment of stateful hash feasibility 01, which holds exactly hsslms 0.1.3 and pyhsslms 2.0.1
(neither is a dependency of this repository, and nothing here is imported by the laboratory's package):

    python -I tools/shc_vectors.py extract experiments/shc01/case-plan.json RFC_DIR KNOWN_ANSWERS.json
    python -I tools/shc_vectors.py build experiments/shc01/case-plan.json experiments/shc01/known-answers.json RFC_DIR OUT.json

`extract` reads the test-case appendices of the two RFC copies in RFC_DIR, refusing a copy whose SHA-512 is not the
one the plan names, and writes the keys, messages and signatures they publish. `build` extracts again, refuses any
difference from the committed known answers, and writes every case the EVM measurement runs:

  - each known answer, and each LMS signature it contains at the level it belongs to;
  - the published signers reproducing a known answer from the published SEED, I, leaf and randomizer, byte for byte,
    where they implement every level's parameter set and the tree is small enough to build (guardrail CR-C2);
  - one stated change to each LMS signature a known answer contains (derived negative cases, not published ones);
  - the known answers as the published entry point reads its input, as published and with a 32-byte stand-in;
  - synthetic HSS signatures, made by pyhsslms after it reproduced the published signatures, with every key and
    randomizer derived from the public label: nothing here is a signer anyone should use.

Every case carries the verdicts of hsslms and pyhsslms on the same key, signature and message. The output follows
the laboratory's record convention: no JSON numbers, sorted keys, compact, ASCII, one final LF.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Any

REQUIRED = {"hsslms": "0.1.3", "pyhsslms": "2.0.1"}
SCHEMA = "walletwall.quantum-lab/stateful-hash-conformance-01/"
CORES = 4

# IANA "Leighton-Micali Signatures (LMS)" registry, as RFC 8554 and RFC 9858 fill it: type code -> parameters
LMS_TYPES: dict[int, tuple[str, int, int]] = {}
OTS_TYPES: dict[int, tuple[str, int, int, int]] = {}
P_OF = {32: {1: 265, 2: 133, 4: 67, 8: 34}, 24: {1: 200, 2: 101, 4: 51, 8: 26}}
for _i, _h in enumerate((5, 10, 15, 20, 25)):
    LMS_TYPES[5 + _i] = ("SHA256", 32, _h)
    LMS_TYPES[10 + _i] = ("SHA256", 24, _h)
    LMS_TYPES[15 + _i] = ("SHAKE", 32, _h)
    LMS_TYPES[20 + _i] = ("SHAKE", 24, _h)
for _i, _w in enumerate((1, 2, 4, 8)):
    OTS_TYPES[1 + _i] = ("SHA256", 32, _w, P_OF[32][_w])
    OTS_TYPES[5 + _i] = ("SHA256", 24, _w, P_OF[24][_w])
    OTS_TYPES[9 + _i] = ("SHAKE", 32, _w, P_OF[32][_w])
    OTS_TYPES[13 + _i] = ("SHAKE", 24, _w, P_OF[24][_w])


def lms_name(code: int) -> str:
    hash_, n, h = LMS_TYPES[code]
    return f"LMS_{hash_}_M{n}_H{h}"


def ots_name(code: int) -> str:
    hash_, n, w, _ = OTS_TYPES[code]
    return f"LMOTS_{hash_}_N{n}_W{w}"


CODE_OF = {**{lms_name(c): c for c in LMS_TYPES}, **{ots_name(c): c for c in OTS_TYPES}}


def u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def num(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def derive(label: str, name: str, length: int) -> bytes:
    """`length` public bytes: SHA-512 in counter mode over the label and a name."""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"{label}{name}/{counter}".encode("ascii")).digest()
        counter += 1
    return out[:length]


def number_free(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return [number_free(v) for v in value]
    if isinstance(value, dict):
        return {k: number_free(v) for k, v in value.items()}
    return value


def dump(path: str, doc: Any) -> None:
    text = json.dumps(number_free(doc), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    Path(path).write_text(text + "\n", encoding="ascii", newline="\n")


# ---------------------------------------------------------------------------------------------- the RFC appendices

# a labelled value (the label is words that begin with a letter, the value starts after one or more spaces), or the
# continuation of the value above (only spaces before it); a comment (# ...) or a text column (|...|) may follow
HEX_LINE = re.compile(
    r"^ {3}(?:(?P<label>[A-Za-z][A-Za-z0-9\[\]_-]*(?: [A-Za-z][A-Za-z0-9\[\]_-]*)*) +| +)(?P<hex>[0-9a-f]{2,})(?: +(?:#.*|\|.*))?\s*$"
)


def appendix(text: str, start: str, stop: str) -> list[str]:
    lines = text.split("\n")
    first = [i for i, line in enumerate(lines) if re.match(start, line)]
    if len(first) != 1:
        raise SystemExit(f"the appendix heading {start!r} was found {len(first)} times")
    end = next((i for i in range(first[0] + 1, len(lines)) if re.match(stop, lines[i])), None)
    if end is None:
        raise SystemExit(f"no end found for the appendix {start!r}")
    return lines[first[0] : end]


def add_value(values: list[list[str]], line: str) -> bool:
    """One line of a figure: a labelled value, or the continuation of the value above. False if it is neither."""
    m = HEX_LINE.match(line)
    if not m:
        return False
    if m.group("label"):
        values.append([m.group("label").strip(), m.group("hex")])
    else:
        if not values:
            raise SystemExit(f"a continuation line with nothing to continue: {line!r}")
        values[-1][1] += m.group("hex")
    return True


def as_bytes(values: list[list[str]]) -> bytes:
    """RFC 8554 Appendix F and RFC 9858 Appendix A: the concatenation of all values of a figure is the object."""
    return bytes.fromhex("".join(v for _, v in values))


def private_levels(values: list[list[str]]) -> list[dict[str, str]]:
    if not values or len(values) % 2 or any(label != ("SEED", "I")[i % 2] for i, (label, _) in enumerate(values)):
        raise SystemExit(f"a private key figure is not SEED and I per level: {[label for label, _ in values]}")
    return [{"SEED": values[i][1], "I": values[i + 1][1]} for i in range(0, len(values), 2)]


def extract_rfc8554(text: str) -> list[dict[str, Any]]:
    lines = appendix(text, r"^Appendix F\.  Test Cases", r"^(Acknowledgements|Authors' Addresses)")
    heading = re.compile(r"^   Test Case (\d) (Public Key|Message|Signature|Private Key)\s*$")
    blocks: dict[tuple[int, str], list[list[str]]] = {}
    current: tuple[int, str] | None = None
    for line in lines:
        h = heading.match(line)
        if h:
            current = (int(h.group(1)), h.group(2))
            if current in blocks:
                raise SystemExit(f"RFC 8554: {current} twice")
            blocks[current] = []
            continue
        if current is not None:
            add_value(blocks[current], line)
    cases = []
    for number in sorted({c for c, _ in blocks}):
        cases.append(
            {
                "id": f"rfc8554/tc{number}", "source": "rfc8554", "where": f"Appendix F, Test Case {number}", "title": f"Test Case {number}",
                "publicKey": as_bytes(blocks[(number, "Public Key")]).hex(), "message": as_bytes(blocks[(number, "Message")]).hex(),
                "signature": as_bytes(blocks[(number, "Signature")]).hex(),
                "private": private_levels(blocks[(number, "Private Key")]) if (number, "Private Key") in blocks else [],
            }
        )  # fmt: skip
    return cases


def extract_rfc9858(text: str) -> list[dict[str, Any]]:
    lines = appendix(text, r"^Appendix A\.  Test Cases", r"^(Acknowledgments|Acknowledgements|Authors' Addresses)")
    section = re.compile(r"^A\.(\d)\.  (.+?)\s*$")
    caption = re.compile(r"^ +Figure \d+: (Private Key|Public Key|Message|Signature) for (.+?)\s*$")
    cases: list[dict[str, Any]] = []
    pending: list[list[str]] = []
    current: dict[str, Any] | None = None
    for line in lines:
        s = section.match(line)
        if s:
            if pending:
                raise SystemExit("RFC 9858: values outside a figure")
            current = {
                "id": f"rfc9858/a{s.group(1)}",
                "source": "rfc9858",
                "where": f"Appendix A.{s.group(1)}",
                "title": s.group(2),
                "captions": [],
            }
            cases.append(current)
            continue
        c = caption.match(line)
        if c:
            if current is None or not pending:
                raise SystemExit(f"RFC 9858: a caption without a figure: {line!r}")
            kind, name = c.group(1), c.group(2)
            current["captions"].append(name)
            if kind == "Private Key":
                current["private"] = private_levels(pending)
            else:
                current[{"Public Key": "publicKey", "Message": "message", "Signature": "signature"}[kind]] = as_bytes(pending).hex()
            pending = []
            continue
        if current is not None:
            add_value(pending, line)
    if pending:
        raise SystemExit("RFC 9858: values after the last figure")
    for case in cases:
        names = sorted(set(case.pop("captions")))
        if len(names) != 1:
            raise SystemExit(f"{case['id']}: its figures name different parameter sets: {names}")
        case["figuresFor"] = names[0]
        if not all(k in case for k in ("publicKey", "message", "signature", "private")):
            raise SystemExit(f"{case['id']}: a figure is missing")
    return cases


def extract(plan: dict[str, Any], rfc_dir: str) -> dict[str, Any]:
    texts = {}
    for src in plan["rfcSources"]:
        data = Path(rfc_dir, src["file"]).read_bytes()
        if hashlib.sha512(data).hexdigest() != src["sha512"]:
            raise SystemExit(f"{src['file']}: the copy is not the one the plan names")
        texts[src["id"]] = data.decode("utf-8-sig")  # the rfc-editor copies are UTF-8 with a byte order mark
    cases = [*extract_rfc8554(texts["rfc8554"]), *extract_rfc9858(texts["rfc9858"])]
    return {
        "schema": SCHEMA + "known-answers.v1",
        "note": (
            "The test cases of RFC 8554 Appendix F and RFC 9858 Appendix A as published (IRTF; Copyright (c) the IETF Trust and "
            "the persons identified as the document authors). Extracted by tools/shc_vectors.py from the copies whose SHA-512 is "
            "given; the concatenation of the values of each figure, as both appendices define it. private lists SEED and I per "
            "level where a case publishes them."
        ),
        "sources": [{"id": s["id"], "url": s["url"], "sha512": s["sha512"]} for s in plan["rfcSources"]],
        "cases": cases,
    }


# ---------------------------------------------------------------------------------------------- reading an object


def parse_lms_key(data: bytes, offset: int = 0) -> dict[str, Any]:
    t, o = num(data, offset), num(data, offset + 4)
    if t not in LMS_TYPES or o not in OTS_TYPES:
        raise ValueError(f"unregistered type {t} or {o}")
    n = LMS_TYPES[t][1]
    end = offset + 24 + n
    if len(data) < end:
        raise ValueError("short public key")
    return {"lmsType": t, "otsType": o, "I": data[offset + 8 : offset + 24], "end": end, "bytes": data[offset:end]}


def parse_lms_signature(data: bytes, offset: int) -> dict[str, Any]:
    q, o = num(data, offset), num(data, offset + 4)
    if o not in OTS_TYPES:
        raise ValueError(f"unregistered LM-OTS type {o}")
    _, n, w, p = OTS_TYPES[o]
    at = offset + 8 + n + p * n
    t = num(data, at)
    if t not in LMS_TYPES:
        raise ValueError(f"unregistered LMS type {t}")
    h = LMS_TYPES[t][2]
    end = at + 4 + h * LMS_TYPES[t][1]
    if len(data) < end:
        raise ValueError("short signature")
    return {"q": q, "otsType": o, "lmsType": t, "n": n, "w": w, "p": p, "h": h, "end": end, "bytes": data[offset:end]}


def levels_of(public_key: bytes, signature: bytes, message: bytes) -> list[dict[str, Any]]:
    """The LMS signatures an HSS signature holds (RFC 8554 section 6), each with the key it verifies under and what it
    signs: the encoded public key of the level below, or the message."""
    count = num(public_key, 0)
    if num(signature, 0) != count - 1:
        raise ValueError("Nspk is not L - 1")
    key = parse_lms_key(public_key, 4)
    if key["end"] != len(public_key):
        raise ValueError("public key length")
    out = []
    offset = 4
    for level in range(count):
        sig = parse_lms_signature(signature, offset)
        if (sig["lmsType"], sig["otsType"]) != (key["lmsType"], key["otsType"]):
            raise ValueError("a signature's types are not its key's")
        offset = sig["end"]
        if level < count - 1:
            child = parse_lms_key(signature, offset)
            signs, signs_what = child["bytes"], "the public key of the level below"
            offset = child["end"]
        else:
            child, signs, signs_what = None, message, "the message"
        hash_, n, h = LMS_TYPES[key["lmsType"]]
        out.append(
            {
                "level": level, "lmsType": key["lmsType"], "otsType": key["otsType"], "lms": lms_name(key["lmsType"]), "ots": ots_name(key["otsType"]),
                "hash": hash_, "n": n, "w": sig["w"], "p": sig["p"], "h": h, "q": sig["q"],
                "publicKey": key["bytes"], "signature": sig["bytes"], "signs": signs, "signsWhat": signs_what,
            }
        )  # fmt: skip
        if child is not None:
            key = child
    if offset != len(signature):
        raise ValueError("bytes after the last signature")
    return out


# ---------------------------------------------------------------------------------------------- the build


def main_build(plan_path: str, known_path: str, rfc_dir: str, out_path: str) -> int:
    for name, version in REQUIRED.items():
        found = metadata.version(name)
        if found != version:
            raise SystemExit(f"{name} {found} is installed; this tool was written against {version}")
    import hsslms.lmots
    import hsslms.lms
    from hsslms import LMOTS_ALGORITHM_TYPE as OTS
    from hsslms import LMS_ALGORITHM_TYPE as LMS
    from hsslms import HSS_Pub, LMS_Priv, LMS_Pub
    from hsslms.utils import INVALID
    from pyhsslms import pyhsslms as second

    plan_bytes = Path(plan_path).read_bytes()
    plan = json.loads(plan_bytes.decode("ascii"))
    label = plan["label"]
    known_bytes = Path(known_path).read_bytes()
    known = json.loads(known_bytes.decode("ascii"))
    again = json.loads(json.dumps(number_free(extract(plan, rfc_dir)), sort_keys=True))
    if again != known:
        raise SystemExit("the committed known answers are not what the RFC copies publish")

    first_codes = ({t.value for t in LMS}, {t.value for t in OTS})

    def first_supports(levels: list[dict[str, Any]]) -> bool:
        return all(lv["lmsType"] in first_codes[0] and lv["otsType"] in first_codes[1] for lv in levels)

    # the random sources of both libraries, replaced: a queue of exact values, refused when asked for anything else
    queue: list[bytes] = []

    def scripted(length: int) -> bytes:
        if not queue or len(queue[0]) != length:
            raise SystemExit(f"a library asked for {length} random bytes; the script holds {[len(v) for v in queue]}")
        return queue.pop(0)

    hsslms.lms.token_bytes = scripted
    hsslms.lmots.token_bytes = scripted
    second.randBytes = scripted

    def structure(kind: str, pk: bytes, msg: bytes, sig: bytes) -> list[dict[str, Any]] | None:
        try:
            if kind == "hss":
                return levels_of(pk, sig, msg)
            key, s = parse_lms_key(pk), parse_lms_signature(sig, 0)
            hash_, n, h = LMS_TYPES[key["lmsType"]]
            return [
                {
                    "lmsType": key["lmsType"],
                    "otsType": key["otsType"],
                    "hash": hash_,
                    "n": n,
                    "h": h,
                    "sigTypes": (s["lmsType"], s["otsType"]),
                }
            ]
        except ValueError:
            return None

    def opinion_first(kind: str, pk: bytes, msg: bytes, sig: bytes) -> str:
        levels = structure(kind, pk, msg, sig)
        if levels is not None and not first_supports(levels):
            return "UNSUPPORTED"
        try:
            (HSS_Pub if kind == "hss" else LMS_Pub)(pk).verify(msg, sig)
        except INVALID:
            return "INVALID"
        except Exception as error:  # what the library raises on a malformed input is itself the observation
            return f"EXCEPTION:{type(error).__name__}"
        return "ACCEPT"

    def opinion_second(kind: str, pk: bytes, msg: bytes, sig: bytes) -> str:
        try:
            key = (second.HssPublicKey if kind == "hss" else second.LmsPublicKey).deserialize(pk)
            return "ACCEPT" if key.verify(msg, sig) is True else "INVALID"
        except Exception as error:  # as above
            return f"EXCEPTION:{type(error).__name__}"

    def opinions(kind: str, pk: bytes, msg: bytes, sig: bytes) -> dict[str, str]:
        return {"hsslms": opinion_first(kind, pk, msg, sig), "pyhsslms": opinion_second(kind, pk, msg, sig)}

    def serialized(obj: Any) -> bytes:
        return bytes(obj.serialize()) if hasattr(obj, "serialize") else bytes(obj)

    # ------------------------------------------------------------------ known answers
    max_height = int(plan["signerKnownAnswers"]["maxHeight"])
    answers_out: list[dict[str, Any]] = []
    cases: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}

    def add(case: dict[str, Any]) -> None:
        if case["id"] in by_id:
            raise SystemExit(f"duplicate case {case['id']}")
        by_id[case["id"]] = case
        cases.append(case)

    def hexed(row: dict[str, Any]) -> dict[str, Any]:
        return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in row.items()}

    level_items: dict[str, dict[str, Any]] = {}
    for kat in known["cases"]:
        pk, msg, sig = bytes.fromhex(kat["publicKey"]), bytes.fromhex(kat["message"]), bytes.fromhex(kat["signature"])
        levels = levels_of(pk, sig, msg)
        whole = opinions("hss", pk, msg, sig)
        # the signers, from the published SEED and I, at the published leaf and with the published randomizer
        signer: dict[str, Any] = {}
        for lib in ("hsslms", "pyhsslms"):
            if not kat["private"]:
                signer[lib] = {"result": "UNEXECUTED", "reason": "the case publishes no private key"}
                continue
            if lib == "hsslms" and not first_supports(levels):
                signer[lib] = {"result": "UNEXECUTED", "reason": "the library does not implement the parameter set"}
                continue
            if max(lv["h"] for lv in levels) > max_height:
                signer[lib] = {
                    "result": "UNEXECUTED",
                    "reason": f"a tree of height {max(lv['h'] for lv in levels)} is too large to build here",
                }
                continue
            if len(kat["private"]) != len(levels):
                raise SystemExit(f"{kat['id']}: private keys and levels do not pair up")
            remade_keys, remade_sigs = [], []
            for lv, prv in zip(levels, kat["private"], strict=True):
                seed, ident = bytes.fromhex(prv["SEED"]), bytes.fromhex(prv["I"])
                randomizer = lv["signature"][8 : 8 + lv["n"]]
                if lib == "hsslms":
                    queue[:] = [seed, ident]
                    key = LMS_Priv(LMS(lv["lmsType"]), OTS(lv["otsType"]), num_cores=CORES)
                    public = bytes(key.gen_pub().get_pubkey())
                    queue[:] = [randomizer]
                    key.q = lv["q"]
                    made = bytes(key.sign(lv["signs"]))
                else:
                    key = second.LmsPrivateKey(lms_type=u32(lv["lmsType"]), lmots_type=u32(lv["otsType"]), SEED=seed, I=ident, q=lv["q"])
                    public = serialized(key.publicKey())
                    queue[:] = [randomizer]
                    made = serialized(key.sign(lv["signs"]))
                if queue:
                    raise SystemExit(f"{kat['id']}: {lib} left random values unused")
                remade_keys.append(public)
                remade_sigs.append(made)
            hss_sig = u32(len(levels) - 1) + b"".join(remade_sigs[i] + remade_keys[i + 1] for i in range(len(levels) - 1)) + remade_sigs[-1]
            signer[lib] = {
                "result": "MATCH" if remade_keys[0] == levels[0]["publicKey"] and hss_sig == sig else "MISMATCH",
                "publicKeyMatches": remade_keys[0] == levels[0]["publicKey"], "signatureMatches": hss_sig == sig,
            }  # fmt: skip
        answers_out.append(
            {
                "id": kat["id"], "source": kat["source"], "where": kat["where"], "title": kat["title"],
                **({"figuresFor": kat["figuresFor"]} if "figuresFor" in kat else {}),
                "levels": [{k: v for k, v in hexed(lv).items() if k not in ("publicKey", "signature", "signs")} for lv in levels],
                "publicKeyBytes": len(pk), "signatureBytes": len(sig), "messageBytes": len(msg),
                "publicKeySha512": hashlib.sha512(pk).hexdigest(), "signatureSha512": hashlib.sha512(sig).hexdigest(), "messageSha512": hashlib.sha512(msg).hexdigest(),
                "opinions": whole, "signers": signer,
            }
        )  # fmt: skip
        if set(whole.values()) - {"ACCEPT", "UNSUPPORTED"} or "ACCEPT" not in whole.values():
            raise SystemExit(f"{kat['id']}: a published case is not accepted by the implementations that implement it: {whole}")
        print(f"known answer {kat['id']}: opinions {whole}, signers {signer}", file=sys.stderr, flush=True)
        # each LMS signature it holds, at its own level, for the verification function
        for lv in levels:
            item = {
                "id": f"{kat['id']}/level-{lv['level']}", "family": "known-answer", "target": "function", "vector": kat["id"], "level": lv["level"],
                "parameterSets": [[lv["lms"], lv["ots"]]], "signsWhat": lv["signsWhat"], "expected": "ACCEPT",
                "publicKey": lv["publicKey"].hex(), "signature": lv["signature"].hex(), "message": lv["signs"].hex(),
                "opinions": opinions("lms", lv["publicKey"], lv["signs"], lv["signature"]),
            }  # fmt: skip
            add(item)
            level_items[item["id"]] = {**lv, "id": item["id"]}
        # the whole vector as the entry point reads its input
        for form in plan["entryForms"]:
            given = msg if form["id"] == "standard" else hashlib.sha256(msg).digest()
            add(
                {
                    "id": f"{kat['id']}/{form['id']}", "family": "entry-form", "target": "entry", "vector": kat["id"], "form": form["id"],
                    "parameterSets": [[lv["lms"], lv["ots"]] for lv in levels], "expected": "NOT_ACCEPT" if form["id"] == "stand-in" else "ACCEPT",
                    "publicKey": pk.hex(), "signature": sig.hex(), "message": given.hex(), "opinions": opinions("hss", pk, given, sig),
                }
            )  # fmt: skip

    # ------------------------------------------------------------------ one stated change to each LMS signature held
    ots_codes = {c: v for c, v in OTS_TYPES.items()}
    for item_id, lv in level_items.items():
        if lv["hash"] != "SHA256":
            continue  # the verifier implements no SHAKE256 type: a change to such a signature tells nothing new
        pk, sig, msg = lv["publicKey"], lv["signature"], lv["signs"]
        n, h, p = lv["n"], lv["h"], lv["p"]
        q_at = 0
        for change in plan["derivedNegatives"]:
            cid = change["id"]
            npk, nsig, nmsg = bytearray(pk), bytearray(sig), bytearray(msg)
            if cid == "message-bit":
                nmsg[-1] ^= 1
            elif cid == "C-byte":
                nsig[8] ^= 1
            elif cid == "y0-byte":
                nsig[8 + n] ^= 1
            elif cid == "path-last-byte":
                nsig[-1] ^= 1
            elif cid == "q-plus-one":
                nsig[q_at : q_at + 4] = u32(lv["q"] + 1)
            elif cid == "q-out-of-range":
                nsig[q_at : q_at + 4] = u32(1 << h)
            elif cid == "key-root-byte":
                npk[-1] ^= 1
            elif cid == "key-I-byte":
                npk[8] ^= 1
            elif cid == "sig-ots-type":
                _, _, w, _ = ots_codes[lv["otsType"]]
                other = next(c for c, v in ots_codes.items() if v[0] == "SHA256" and v[1] == n and v[2] == (w * 2 if w < 8 else 1))
                nsig[4:8] = u32(other)
            elif cid == "sig-lms-type":
                other = next(c for c, v in LMS_TYPES.items() if v[0] == "SHA256" and v[1] == n and v[2] == (h + 5 if h < 25 else 5))
                at = 8 + n + p * n
                nsig[at : at + 4] = u32(other)
            elif cid == "key-shake-type":
                npk[0:4] = u32(next(c for c, v in LMS_TYPES.items() if v == ("SHAKE", n, h)))
            elif cid == "sig-truncated":
                del nsig[-1]
            elif cid == "sig-extended":
                nsig.append(0)
            else:
                raise SystemExit(f"unknown change {cid}")
            add(
                {
                    "id": f"{item_id}!{cid}", "family": "derived-negative", "target": "function", "vector": item_id.rsplit("/", 1)[0], "level": lv["level"],
                    "base": item_id, "change": cid, "parameterSets": [[lv["lms"], lv["ots"]]], "expected": "NOT_ACCEPT",
                    "publicKey": bytes(npk).hex(), "signature": bytes(nsig).hex(), "message": bytes(nmsg).hex(),
                    "opinions": opinions("lms", bytes(npk), bytes(nmsg), bytes(nsig)),
                }
            )  # fmt: skip
            if "ACCEPT" in by_id[f"{item_id}!{cid}"]["opinions"].values():
                raise SystemExit(f"{item_id}!{cid}: an implementation accepts a changed signature")

    # ------------------------------------------------------------------ the levels field of one known answer
    lf = plan["levelsField"]
    base = by_id[f"{lf['vector']}/{lf['form']}"]
    for value in lf["values"]:
        npk = u32(int(value)) + bytes.fromhex(base["publicKey"])[4:]
        add(
            {
                "id": f"{lf['vector']}/{lf['form']}/levels-{value}", "family": "entry-form", "target": "entry", "vector": lf["vector"],
                "form": f"{lf['form']}, levels field {value}", "parameterSets": base["parameterSets"], "expected": "NOT_ACCEPT",
                "publicKey": npk.hex(), "signature": base["signature"], "message": base["message"],
                "opinions": opinions("hss", npk, bytes.fromhex(base["message"]), bytes.fromhex(base["signature"])),
            }
        )  # fmt: skip

    # ------------------------------------------------------------------ synthetic HSS signatures (pyhsslms)
    if any(a["signers"]["pyhsslms"]["result"] == "MISMATCH" for a in answers_out) or not any(
        a["signers"]["pyhsslms"]["result"] == "MATCH" for a in answers_out
    ):
        raise SystemExit("pyhsslms did not reproduce the published signatures; it signs nothing here")
    message_bytes = int(plan["syntheticMessageBytes"])
    for spec in plan["synthetic"]:
        keys, publics = [], []
        for i, (lms, ots) in enumerate(spec["levels"]):
            t, o = CODE_OF[lms], CODE_OF[ots]
            n = LMS_TYPES[t][1]
            key = second.LmsPrivateKey(
                lms_type=u32(t),
                lmots_type=u32(o),
                SEED=derive(label, f"seed/{spec['id']}/{i}", n),
                I=derive(label, f"I/{spec['id']}/{i}", 16),
                q=0,
            )
            keys.append((key, n))
            publics.append(serialized(key.publicKey()))
        msg = derive(label, f"message/{spec['id']}", message_bytes)
        sigs = []
        for i, (key, n) in enumerate(keys):
            queue[:] = [derive(label, f"C/{spec['id']}/{i}", n)]
            sigs.append(serialized(key.sign(publics[i + 1] if i + 1 < len(keys) else msg)))
        count = len(keys)
        pk = u32(count) + publics[0]
        sig = u32(count - 1) + b"".join(sigs[i] + publics[i + 1] for i in range(count - 1)) + sigs[-1]
        add(
            {
                "id": f"synthetic/{spec['id']}/standard", "family": "synthetic", "target": "entry", "vector": f"synthetic/{spec['id']}", "form": "standard",
                "parameterSets": spec["levels"], "expected": "ACCEPT", "note": spec["note"],
                "publicKey": pk.hex(), "signature": sig.hex(), "message": msg.hex(), "opinions": opinions("hss", pk, msg, sig),
            }
        )  # fmt: skip
        if by_id[f"synthetic/{spec['id']}/standard"]["opinions"]["pyhsslms"] != "ACCEPT":
            raise SystemExit(f"synthetic/{spec['id']}: pyhsslms does not accept what it signed")

    for item in plan["gasLadder"]["items"]:
        if item not in by_id or f"{item}!{plan['gasLadder']['negative']}" not in by_id:
            raise SystemExit(f"the gas ladder names {item}, which is not a case")
    if plan["replay"]["case"] not in by_id:
        raise SystemExit("the replay case is not a case")

    families: dict[str, int] = {}
    for c in cases:
        families[c["family"]] = families.get(c["family"], 0) + 1
    dump(
        out_path,
        {
            "schema": SCHEMA + "vectors.v1",
            "label": label,
            "tools": {name: metadata.version(name) for name in REQUIRED},
            "planSha512": hashlib.sha512(plan_bytes).hexdigest(),
            "knownAnswersSha512": hashlib.sha512(known_bytes).hexdigest(),
            "knownAnswers": answers_out,
            "cases": cases,
            "counts": families,
        },
    )
    print(f"wrote {out_path}: {len(cases)} cases {families}", file=sys.stderr)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 5 and argv[1] == "extract":
        plan = json.loads(Path(argv[2]).read_text(encoding="ascii"))
        dump(argv[4], extract(plan, argv[3]))
        print(f"wrote {argv[4]}", file=sys.stderr)
        return 0
    if len(argv) == 6 and argv[1] == "build":
        return main_build(argv[2], argv[3], argv[4], argv[5])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
