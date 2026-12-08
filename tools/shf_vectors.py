"""Stateful hash feasibility 01: synthetic LMS and HSS inputs, made and judged by two published implementations.

Usage, in a tool environment that holds exactly hsslms 0.1.3 and pyhsslms 2.0.1 (neither is a dependency of this
repository, and nothing here is imported by the laboratory's package):

    python -I tools/shf_vectors.py experiments/shf01/vector-plan.json OUT.json

hsslms (MIT) generates every key and signature; pyhsslms (BSD-3-Clause) recomputes the public keys of the small trees
from the same seed and gives the second opinion on every input. Nothing here is a signer anyone should use: the
random source of both libraries is replaced by SHA-512 of a public label and a counter, so that two runs write the
same bytes and so that every private key is public by construction. The leaf counter is set back on purpose in the
cases the plan calls stateReuse and in the composed case that certifies two trees with one leaf: they exist to show
what a verifier accepts, and no forgery is built. Everywhere else the tool refuses a leaf that was used before.

The output follows the laboratory's record convention: no JSON numbers, sorted keys, compact, ASCII, one final LF.
"""

from __future__ import annotations

import hashlib
import json
import sys
from importlib import metadata
from pathlib import Path
from typing import Any

REQUIRED = {"hsslms": "0.1.3", "pyhsslms": "2.0.1"}
SCHEMA = "walletwall.quantum-lab/stateful-hash-feasibility-01/vectors.v1"
# IANA "Leighton-Micali Signatures (LMS)" registry: the SHAKE256 types of RFC 9858, which hsslms does not carry.
LMS_SHAKE_H5 = {32: 0x0F, 24: 0x14}
LMOTS_SHAKE_W4 = {32: 0x0B, 24: 0x0F}
UNREGISTERED_TYPE = 0xFF
CORES = 4


def u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


class Stream:
    """The stand-in for both libraries' random source: SHA-512 of the label, a context and a counter."""

    def __init__(self, label: str) -> None:
        self.label = label
        self.context = "unset"
        self.counter = 0

    def enter(self, context: str) -> None:
        self.context = context
        self.counter = 0

    def token_bytes(self, length: int) -> bytes:
        if not 0 < length <= 64:
            raise ValueError(f"random request of {length} bytes")
        out = hashlib.sha512(f"{self.label}random/{self.context}/{self.counter}".encode("ascii")).digest()[:length]
        self.counter += 1
        return out


def derive(label: str, name: str, length: int) -> bytes:
    """`length` public bytes for a message: SHA-512 in counter mode over the label and a name."""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"{label}message/{name}/{counter}".encode("ascii")).digest()
        counter += 1
    return out[:length]


def patch_of(old: bytes, new: bytes) -> dict[str, Any] | None:
    """`new` as a change to `old`: keep the first `keep` bytes, overwrite the runs in `set`, then append `append`."""
    if old == new:
        return None
    keep = min(len(old), len(new))
    runs: list[list[Any]] = []
    i = 0
    while i < keep:
        if old[i] == new[i]:
            i += 1
            continue
        j = i
        while j < keep and old[j] != new[j]:
            j += 1
        runs.append([i, new[i:j].hex()])
        i = j
    return {"keep": keep, "set": runs, "append": new[keep:].hex()}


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


def main(plan_path: str, out_path: str) -> int:
    for name, version in REQUIRED.items():
        found = metadata.version(name)
        if found != version:
            raise SystemExit(f"{name} {found} is installed; this tool was written against {version}")
    import hsslms.lmots
    import hsslms.lms
    from hsslms import LMOTS_ALGORITHM_TYPE as OTS
    from hsslms import LMS_ALGORITHM_TYPE as LMS
    from hsslms import HSS_Priv, HSS_Pub, LMS_Priv, LMS_Pub
    from hsslms.utils import INVALID
    from pyhsslms import pyhsslms as second

    plan = json.loads(Path(plan_path).read_text(encoding="ascii"))
    label = plan["label"]
    stream = Stream(label)
    # the three places the two libraries draw random bytes from
    hsslms.lms.token_bytes = stream.token_bytes
    hsslms.lmots.token_bytes = stream.token_bytes
    second.randBytes = stream.token_bytes

    def opinion_first(kind: str, pk: bytes, message: bytes, signature: bytes) -> str:
        try:
            (HSS_Pub if kind == "hss" else LMS_Pub)(pk).verify(message, signature)
        except INVALID:
            return "INVALID"
        except Exception as error:  # what the library raises on a malformed input is itself the observation
            return f"EXCEPTION:{type(error).__name__}"
        return "ACCEPT"

    def opinion_second(kind: str, pk: bytes, message: bytes, signature: bytes) -> str:
        try:
            key = (second.HssPublicKey if kind == "hss" else second.LmsPublicKey).deserialize(pk)
            return "ACCEPT" if key.verify(message, signature) is True else "INVALID"
        except Exception as error:  # as above
            return f"EXCEPTION:{type(error).__name__}"

    def opinions(kind: str, pk: bytes, message: bytes, signature: bytes) -> dict[str, str]:
        return {"hsslms": opinion_first(kind, pk, message, signature), "pyhsslms": opinion_second(kind, pk, message, signature)}

    # ------------------------------------------------------------------ keys
    private: dict[str, Any] = {}
    keys_out: list[dict[str, Any]] = []
    shape: dict[str, dict[str, Any]] = {}
    for k in plan["keys"]:
        lms, ots = LMS[k["lms"]], OTS[k["ots"]]
        stream.enter(f"key/{k['id']}")
        priv = LMS_Priv(lms, ots, num_cores=CORES)
        pk = priv.gen_pub().get_pubkey()
        recomputed = "not recomputed"
        if lms.h == 5:
            again = second.LmsPrivateKey(lms_type=u32(lms.value), lmots_type=u32(ots.value), SEED=priv.SEED, I=priv.I)
            if again.publicKey().serialize() != pk:
                raise SystemExit(f"{k['id']}: the two implementations derive different public keys from one seed")
            recomputed = "pyhsslms"
        private[k["id"]] = priv
        shape[k["id"]] = {"kind": "lms", "n": ots.n, "w": ots.w, "p": ots.p, "ls": ots.ls, "h": lms.h, "lms": lms, "ots": ots}
        keys_out.append(
            {
                "id": k["id"], "kind": "lms", "levels": [k["lms"]], "ots": k["ots"], "lmsType": lms.value, "otsType": ots.value,
                "n": ots.n, "w": ots.w, "p": ots.p, "ls": ots.ls, "h": [lms.h], "publicKey": pk.hex(), "publicKeyRecomputedBy": recomputed,
            }
        )  # fmt: skip
        print(f"key {k['id']} ready", file=sys.stderr, flush=True)
    for k in plan["hss"]:
        levels, ots = [LMS[x] for x in k["levels"]], OTS[k["ots"]]
        stream.enter(f"key/{k['id']}")
        priv = HSS_Priv(levels, ots, num_cores=CORES)
        pk = priv.gen_pub().get_pubkey()
        private[k["id"]] = priv
        shape[k["id"]] = {"kind": "hss", "n": ots.n, "w": ots.w, "p": ots.p, "ls": ots.ls, "h": levels[-1].h, "lms": levels[0], "ots": ots}
        keys_out.append(
            {
                "id": k["id"], "kind": "hss", "levels": k["levels"], "ots": k["ots"], "lmsType": levels[0].value, "otsType": ots.value,
                "n": ots.n, "w": ots.w, "p": ots.p, "ls": ots.ls, "h": [x.h for x in levels], "publicKey": pk.hex(), "publicKeyRecomputedBy": "not recomputed",
            }
        )  # fmt: skip
        print(f"key {k['id']} ready", file=sys.stderr, flush=True)

    vectors: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}

    def add(row: dict[str, Any], pk: bytes, message: bytes, signature: bytes) -> None:
        row.update({"publicKey": pk.hex(), "message": message.hex(), "signature": signature.hex()})
        row["opinions"] = opinions(row["kind"], pk, message, signature)
        if row["id"] in by_id:
            raise SystemExit(f"duplicate vector {row['id']}")
        by_id[row["id"]] = row
        vectors.append(row)

    def public_key(key_id: str) -> bytes:
        return bytes(private[key_id].gen_pub().get_pubkey())

    used: dict[str, set[int]] = {}

    def sign_at(key_id: str, leaf: int | None, message: bytes, *, second_use: bool = False) -> bytes:
        """One LMS signature under a named leaf (or the lowest unused one). A leaf is refused the second time unless
        the plan asks for exactly that."""
        priv = private[key_id]
        taken = used.setdefault(key_id, set())
        if leaf is None:
            leaf = next(i for i in range(1 << shape[key_id]["h"]) if i not in taken)
        if (leaf in taken) != second_use:
            raise SystemExit(f"{key_id}: leaf {leaf} {'was not used before' if second_use else 'has been used'}")
        taken.add(leaf)
        priv.q = leaf
        signature = bytes(priv.sign(message))
        if int.from_bytes(signature[0:4], "big") != leaf:
            raise SystemExit(f"{key_id}: the signature is not under leaf {leaf}")
        return signature

    # ------------------------------------------------------------------ valid signatures
    for entry in plan["valid"]:
        key_id, kind = entry["key"], shape[entry["key"]]["kind"]
        leaves = entry.get("leaves", [None] * len(entry["messageBytes"]))
        if len(leaves) != len(entry["messageBytes"]) or (kind == "hss" and "leaves" in entry):
            raise SystemExit(f"{key_id}/{entry['group']}: leaves and messages do not pair up")
        for index, (length, leaf) in enumerate(zip(entry["messageBytes"], leaves, strict=True)):
            vid = f"{key_id}/{entry['group']}/{index}"
            message = derive(label, vid, length)
            stream.enter(f"signature/{vid}")
            # an HSS key made by the library keeps its own leaf counters; an LMS key signs under the leaf the plan names
            signature = private[key_id].sign(message) if kind == "hss" else sign_at(key_id, leaf, message)
            add(
                {"id": vid, "kind": kind, "role": "valid", "key": key_id, "group": entry["group"], "expected": "ACCEPT"},
                public_key(key_id),
                message,
                signature,
            )
            if set(by_id[vid]["opinions"].values()) != {"ACCEPT"}:
                raise SystemExit(f"{vid}: a valid signature is not accepted by both implementations: {by_id[vid]['opinions']}")

    # ------------------------------------------------------------------ one leaf used twice (state set back)
    for entry in plan["stateReuse"]:
        key_id = entry["key"]
        for index, length in enumerate(entry["messageBytes"]):
            vid = f"{entry['id']}/{index}"
            message = derive(label, vid, length)
            stream.enter(f"signature/{vid}")
            # the second signature is made with the counter set back to the leaf the first one used
            signature = sign_at(key_id, entry["leaf"], message, second_use=index > 0)
            add(
                {"id": vid, "kind": "lms", "role": "reuse", "key": key_id, "group": entry["id"], "expected": "ACCEPT"},
                public_key(key_id),
                message,
                signature,
            )
        first, other = by_id[f"{entry['id']}/0"], by_id[f"{entry['id']}/1"]
        if first["signature"][:8] != other["signature"][:8] or first["message"] == other["message"]:
            raise SystemExit(f"{entry['id']}: the two signatures do not share a leaf over different messages")

    # ------------------------------------------------------------------ HSS signatures composed from LMS signatures
    for entry in plan["composed"]:
        for index, child_id in enumerate(entry["children"]):
            vid = f"{entry['id']}/{index}"
            child_pk = public_key(child_id)
            stream.enter(f"signature/{vid}/top")
            # one top leaf certifying a second tree is the reuse this entry exists to show
            certificate = sign_at(entry["top"], entry["topLeaf"], child_pk, second_use=index > 0)
            message = derive(label, vid, entry["messageBytes"])
            stream.enter(f"signature/{vid}/bottom")
            signature = u32(1) + certificate + child_pk + sign_at(child_id, None, message)
            add(
                {
                    "id": vid,
                    "kind": "hss",
                    "role": "composed",
                    "key": entry["top"],
                    "group": entry["id"],
                    "child": child_id,
                    "expected": "RECORDED",
                },
                u32(2) + public_key(entry["top"]),
                message,
                signature,
            )

    # ------------------------------------------------------------------ two-level HSS, each lower tree certified once
    for entry in plan["series"]:
        for index, (child_id, leaf) in enumerate(zip(entry["children"], entry["topLeaves"], strict=True)):
            child_pk = public_key(child_id)
            stream.enter(f"signature/{entry['id']}/{index}/top")
            certificate = sign_at(entry["top"], leaf, child_pk)
            for j, (length, child_leaf) in enumerate(zip(entry["messageBytes"], entry["childLeaves"], strict=True)):
                vid = f"{entry['id']}/{index}/{j}"
                message = derive(label, vid, length)
                stream.enter(f"signature/{vid}/bottom")
                signature = u32(1) + certificate + child_pk + sign_at(child_id, child_leaf, message)
                add(
                    {
                        "id": vid,
                        "kind": "hss",
                        "role": "valid",
                        "key": entry["top"],
                        "group": entry["id"],
                        "child": child_id,
                        "expected": "ACCEPT",
                    },
                    u32(2) + public_key(entry["top"]),
                    message,
                    signature,
                )
                if set(by_id[vid]["opinions"].values()) != {"ACCEPT"}:
                    raise SystemExit(f"{vid}: a composed HSS signature is not accepted by both implementations: {by_id[vid]['opinions']}")

    # ------------------------------------------------------------------ negative cases: one change each
    def mutate(entry: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
        base = by_id[entry["base"]]
        s = shape[base["key"]]
        n, p, h, lms = s["n"], s["p"], s["h"], s["lms"]
        pk, message, sig = bytearray.fromhex(base["publicKey"]), bytearray.fromhex(base["message"]), bytearray.fromhex(base["signature"])
        other_n = 24 if n == 32 else 32
        name = entry["mutation"]
        y0 = 8 + n  # offset of y[0] in an LMS signature
        lms_type_at = 8 + n + p * n
        if name == "msg-bit":
            message[0] ^= 1
        elif name == "sig-c-bit":
            sig[8] ^= 1
        elif name == "sig-y-first-bit":
            sig[y0] ^= 1
        elif name == "sig-y-last-bit":
            sig[lms_type_at - 1] ^= 1
        elif name == "sig-path-first-bit":
            sig[lms_type_at + 4] ^= 1
        elif name == "sig-path-last-bit":
            sig[-1] ^= 1
        elif name == "sig-q-neighbour":
            sig[0:4] = u32(int.from_bytes(sig[0:4], "big") ^ 1)
        elif name == "sig-q-out-of-range":
            sig[0:4] = u32(1 << h)
        elif name == "sig-q-max":
            sig[0:4] = u32(0xFFFFFFFF)
        elif name == "sig-ots-type-other-w":
            sig[4:8] = u32(OTS[f"LMOTS_SHA256_N{n}_W2"].value)
        elif name == "sig-ots-type-other-n":
            sig[4:8] = u32(OTS[f"LMOTS_SHA256_N{other_n}_W{s['w']}"].value)
        elif name == "sig-lms-type-other-h":
            sig[lms_type_at : lms_type_at + 4] = u32(LMS[f"LMS_SHA256_M{n}_H10"].value)
        elif name == "sig-truncated":
            del sig[-n:]
        elif name == "sig-extended":
            sig += b"\x00"
        elif name == "pk-root-bit":
            pk[24] ^= 1
        elif name == "pk-identifier-bit":
            pk[8] ^= 1
        elif name == "pk-lms-type-unregistered":
            pk[0:4] = u32(UNREGISTERED_TYPE)
        elif name == "pk-lms-type-shake":
            pk[0:4] = u32(LMS_SHAKE_H5[n])
        elif name == "pk-ots-type-shake":
            pk[4:8] = u32(LMOTS_SHAKE_W4[n])
        elif name == "pk-ots-type-other-n":
            pk[4:8] = u32(OTS[f"LMOTS_SHA256_N{other_n}_W{s['w']}"].value)
        elif name == "pk-lms-type-other-h":
            pk[0:4] = u32(LMS[f"LMS_SHA256_M{n}_H10"].value)
        elif name == "pk-truncated":
            del pk[-1:]
        elif name == "pk-extended":
            pk += b"\x00"
        elif name == "pk-other-key":
            pk = bytearray(public_key(entry["other"]))
        elif name == "hss-levels-zero":
            pk[0:4] = u32(0)
        elif name == "hss-levels-three":
            pk[0:4] = u32(3)
        elif name == "hss-nspk-mismatch":
            sig[0:4] = u32(0)
        elif name == "hss-top-sig-bit":
            sig[4 + 8] ^= 1
        elif name == "hss-child-pk-bit":
            top_h = lms.h
            sig[4 + 12 + n + p * n + top_h * n + 24] ^= 1
        elif name == "hss-bottom-sig-bit":
            sig[-1] ^= 1
        elif name == "hss-truncated":
            del sig[-n:]
        elif name == "hss-extended":
            sig += b"\x00"
        else:
            raise SystemExit(f"unknown mutation {name}")
        return bytes(pk), bytes(message), bytes(sig)

    for entry in plan["negatives"]:
        base = by_id[entry["base"]]
        if base["role"] != "valid":
            raise SystemExit(f"{entry['base']} is not a valid vector")
        pk, message, signature = mutate(entry)
        if (pk.hex(), message.hex(), signature.hex()) == (base["publicKey"], base["message"], base["signature"]):
            raise SystemExit(f"{entry['mutation']} changed nothing")
        vid = f"{entry['base']}!{entry['mutation']}"
        row = {
            "id": vid,
            "kind": base["kind"],
            "role": "negative",
            "key": base["key"],
            "group": "negative",
            "base": entry["base"],
            "mutation": entry["mutation"],
            "expected": "NOT_ACCEPT",
        }
        # a negative case is stored as its difference from the valid vector, with the SHA-512 of each resulting part
        row["patch"] = {}
        row["sha512"] = {}
        for part, new in (("publicKey", pk), ("message", message), ("signature", signature)):
            row["sha512"][part] = hashlib.sha512(new).hexdigest()
            change = patch_of(bytes.fromhex(base[part]), new)
            if change is not None:
                row["patch"][part] = change
        row["opinions"] = opinions(row["kind"], pk, message, signature)
        if vid in by_id:
            raise SystemExit(f"duplicate vector {vid}")
        by_id[vid] = row
        vectors.append(row)

    counts: dict[str, int] = {}
    for row in vectors:
        counts[row["role"]] = counts.get(row["role"], 0) + 1
    out = {
        "schema": SCHEMA,
        "label": label,
        "note": plan["note"],
        "tools": {
            **REQUIRED,
            "signer": "hsslms",
            "secondOpinion": "pyhsslms",
            "randomSource": "SHA-512 of the label, a context and a counter, in place of both libraries' own",
        },
        "planSha512": hashlib.sha512(Path(plan_path).read_bytes()).hexdigest(),
        "counts": counts,
        "keys": keys_out,
        "vectors": vectors,
    }
    text = json.dumps(number_free(out), sort_keys=True, separators=(",", ":")) + "\n"
    text.encode("ascii")
    Path(out_path).write_bytes(text.encode("ascii"))
    print(
        f"wrote {out_path}: {len(keys_out)} keys, {len(vectors)} vectors {counts}, {len(text)} bytes, sha512 {hashlib.sha512(text.encode('ascii')).hexdigest()[:16]}..."
    )
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: shf_vectors.py PLAN.json OUT.json")
    sys.exit(main(sys.argv[1], sys.argv[2]))
