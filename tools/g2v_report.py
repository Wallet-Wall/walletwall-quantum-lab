"""Render the results tables of a Gen-2 verifier conformance package (or check that a file matches them): the first
study's research/gen2-verifier-conformance-01-results.md, and those of the studies that reuse its harness.

Every figure comes from the package's records; nothing is typed in. Refuses to render a package whose analysis does
not hold in every respect, or whose records differ from the ones the analysis read.

Usage: python -I tools/g2v_report.py PACKAGE OUT.md [--check]
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

NATIVE = ("dilithium-py", "integritychain", "libcrux-avx2", "libcrux-portable", "openssl", "rustcrypto")
PARTIES = (*NATIVE, "noble", "evm")
PARTY_NAME = {"evm": "on-chain verifier", "noble": "noble (JavaScript)"}
ANSWERS = ("accepted", "rejected", "refused")
TITLES = {
    "gen2-verifier-conformance-01": "Gen-2 verifier conformance 01",
    "gen2-guardian-conformance-01": "Gen-2 guardian conformance 01",
    "gen2-stateful-conformance-01": "Gen-2 stateful conformance 01",
    "gen2-stateful-conformance-02": "Gen-2 stateful conformance 02",
    "gen2-stateful-conformance-03": "Gen-2 stateful conformance 03",
    "gen2-verifier-conformance-02": "Gen-2 verifier conformance 02",
}
CHECKS = {
    "sourceUnitsSameSet": "the Vault's build record, its vendored sources and the upstream import closure name the same source units",
    "vaultSourcesAreWhatItsRecordsName": "each vendored source has the SHA-256 the Vault's build record and source pins state",
    "sourcesEqualOnceLineEndingsAreSetAside": "each vendored source equals the upstream file once line endings are set aside",
    "expansionModulesEqualOnceLineEndingsAreSetAside": "each vendored key-expansion module equals the upstream file once line endings are set aside",
    "helperEqual": "the Keccak helper's bytes are the same in both",
    "compilerEqual": "both builds use the compiler the Vault records",
    "settingsEqual": "the compiler settings are the ones the Vault records",
    "vaultBuildReproduced": "the build from the vendored sources has the creation and runtime digests the Vault records",
    "sameRuntimeCodeAsUpstreamBuildOnceMetadataIsSetAside": "the two builds have the same runtime code once the compiler's metadata tail is set aside",
    "vaultBuildRecordDetailsEqual": "the metadata tail's length and the immutable's positions are the ones the Vault records",
    "deployedCodeIsTheVaultsBuild": "the code deployed and tested is that runtime with the helper's address written into the immutable",
    "bothVaultCommitsCarryTheSameVerifier": "every verifier file read is the same bytes in both Vault commits",
}
OBSERVATIONS = {
    "sourcesByteEqualToUpstream": "the vendored sources are byte-equal to the upstream files",
    "expansionModulesByteEqualToUpstream": "the vendored key-expansion modules are byte-equal to the upstream files",
    "creationByteEqualToUpstreamBuild": "the creation code is byte-equal to the upstream build's",
    "runtimeByteEqualToUpstreamBuild": "the runtime code is byte-equal to the upstream build's",
}


def sha512_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha512(fh.read()).hexdigest()


def load(path: str):
    with open(path, encoding="ascii") as fh:
        return json.load(fh)


def g(n: str) -> str:
    """A whole number with thousands separators."""
    return f"{int(n):,}"


def span(s: dict) -> str:
    return g(s["min"]) if s["min"] == s["max"] else f"{g(s['min'])} to {g(s['max'])}"


def yes(b: bool) -> str:
    return "yes" if b else "no"


def table(head: list[str], rows: list[list[str]]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return [*out, ""]


def kind(change: str) -> str:
    """The family of a stated change: FIELD-to -> a message field, SIG-Z-BIT -> the signature, and so on."""
    for prefix, name in (
        ("FIELD-", "one bit of one message field"),
        ("MESSAGE-", "the message's length"),
        ("CONTEXT-OF-", "another profile's context"),
        ("CONTEXT-", "the context"),
        ("SIGNATURE-OF-", "another profile's valid signature"),
        ("SIG-", "the signature's bytes"),
    ):
        if change.startswith(prefix):
            return name
    return {
        "OTHER-ACT": "another act's valid signature",
        "OTHER-KEY": "a valid signature by another key",
        "KEY-ARGUMENT": "another key as the key argument",
        "DIGEST-SHA512": "a signature over a digest of the message",
        "PREHASH-SHA512": "a HashML-DSA signature offered as pure",
        "INTERNAL": "an internal-interface signature offered as external",
        "SUPERSEDED-KEY-SIGNS": "a valid signature, over the same message, by the key that held the role before",
        "SUPERSEDED-KEY-ARGUMENT": "the key that held the role before as the key argument",
    }[change]


NOT_EXERCISED_FIRST = [
    "Not exercised, and so not observed: the classical cancellation and its bound (`cancelRecovery`,",
    "`challengeLimit`); the threshold and the counting of seats beyond two valid approvals (every guardian",
    "refusal here is at the first seat given; no repeated or decreasing seats); deadlines of functions other",
    "than the initiation; any deadline of the guardian closure; an incoming credential or roster that shares a",
    "key with a seated principal; an execution or an initiation after a cancellation by quorum; a wrong nonce",
    "other than one replayed recovery; a wrong signature of the incoming credential's ECDSA leg; transfers of",
    "value beyond one spend per trial. A step that is accepted or",
    "refused here says nothing of other inputs.",
]


NOT_EXERCISED_SECOND = [
    "Not exercised, and so not observed: a spend to the zero address; an asset that misreports a transfer;",
    "a key blob or a verifier whose code changes (`IdentityChanged`); a wrong proof of possession of an",
    "incoming guardian, or of an incoming credential in the guardian closure's ML-DSA-65 leg; a party that",
    "shares one key and not the others with a seated one; a classical cancellation in the second of its",
    "request's initiation; a cancellation signature by the right key that is malformed or made for another",
    "deadline; parameters other than the one delay, expiry and limit of this plan, a limit of zero",
    "included; orders of the same acts other than the one scripted. The classical cancellation's message",
    "and digest are the closure's own and were not rebuilt independently. A step that is accepted or",
    "refused here says nothing of other inputs, and what a refusal is called says what the code does, not",
    "what was intended.",
]
NOT_EXERCISED_THIRD = [
    "Not exercised, and so not observed: a spend to the zero address; an asset that misreports a transfer;",
    "a key blob or a verifier whose code changes (`IdentityChanged`); a wrong ML-DSA-65 proof of possession of the",
    "guardian closure's incoming credential; a party that shares one kind of key and not the others with the",
    "credential in place or with a seated guardian (the mixed parties are tried against a live request's incoming",
    "credential only); a party that shares only its key hashes, at other key handles, with another; a classical",
    "cancellation in the second of its request's initiation; a cancellation signature by the right key that is",
    "malformed or made for another deadline; parameters other than the one delay, expiry and limit of this plan, a",
    "limit of zero included; orders of the same acts other than the one scripted. The classical cancellation's",
    "message and digest are the closure's own and were not rebuilt independently. A step that is accepted or",
    "refused here says nothing of other inputs, and what a refusal is called says what the code does, not what was",
    "intended.",
]


def short(path: str) -> str:
    """A pinned path without the prefix every one of them has."""
    return path.replace("prototype/vnext-kernel/", "")


def revision_sections(r: dict) -> list[str]:
    """Sections 10 and 11: this study beside the sealed one it follows, and the findings that revision answers."""
    L = [
        "## 10. Beside the previous study (not verifier conformance)",
        "",
        f"The previous study is `evidence/{r['previous']['evidence']}`, read as sealed. Its plan, its world record, its",
        "analysis and its pin lock are compared with this study's. The labels, and so the keys, the parties and the",
        "addresses, are the same in both on purpose: what differs here differs because the pinned sources do. A step is",
        "the same call when its closure, its id and everything the plan says of the call are the same. Which",
        "differences are expected is declared in the plan before the run; an undeclared one, or a declared one that is",
        "not observed, fails the comparison.",
        "",
    ]
    pins = r["pins"]
    L += table(
        ["The setting", ""],
        [
            ["keys deposited, the same in both studies", g(r["setting"]["keys"])],
            ["parties then", g(r["setting"]["principalsThen"])],
            ["parties now (the earlier ones and the mixed ones)", g(r["setting"]["principalsNow"])],
            ["the same keys, parties, closure and asset addresses and chain in both", yes(r["setting"]["theSameKeysPartiesAndAddresses"])],
        ],
    )
    L += table(
        ["Pinned Vault files", ""],
        [
            ["commits then", ", ".join(f"{k} {v[:8]}" for k, v in pins["commitsThen"].items())],
            ["commits now", ", ".join(f"{k} {v[:8]}" for k, v in pins["commitsNow"].items())],
            ["files pinned now", g(pins["filesPinned"])],
            ["of which the same bytes as then", g(pins["sameBytes"])],
            ["changed", "; ".join(short(x) for x in pins["changed"]) or "none"],
            ["read now and not then", "; ".join(short(x) for x in pins["added"]) or "none"],
            ["read then and not now", "; ".join(short(x) for x in pins["noLongerRead"]) or "none"],
        ],
    )
    L += table(
        ["Closure", "Runtime bytes then", "Runtime bytes now", "Deployed code", "As declared"],
        [
            [
                x["closure"],
                g(x["runtimeBytesThen"]),
                g(x["runtimeBytesNow"]),
                "differs" if x["codeDiffers"] else "the same bytes",
                yes(x["asDeclared"]),
            ]
            for x in r["closureCode"]
        ],
    )
    st = r["steps"]
    L += table(
        ["Scripted steps", "Count"],
        [
            ["made in both studies", g(st["inBoth"])],
            ["of which the same call in both", g(int(st["inBoth"]) - len(st["notTheSameCall"]))],
            ["of which the same outcome", g(st["sameOutcome"])],
            ["with another outcome", g(len(st["differences"]))],
            ["made then and not now", g(len(st["removed"]))],
            ["made now and not then", g(len(st["added"]))],
            ["moved a closure on in both", g(st["movedTheClosureOnInBoth"])],
            ["of which left the same reported state", g(st["ofWhichLeftTheSameState"])],
            ["on the main line in one study and a trial in the other", ", ".join(st["leftTheMainLine"]) or "none"],
            ["trials with the same outcome in both", g(st["trialsWithTheSameOutcomeInBoth"])],
            ["of which left and restored the same reported states", g(st["ofWhichLeftAndRestoredTheSameStates"])],
        ],
    )
    L += table(
        [
            "Closure",
            "Steps then",
            "Steps now",
            "In both",
            "Same outcome",
            "Accepted in both",
            "With the same gas",
            "Gas difference, least to most",
        ],
        [
            [
                x["closure"],
                g(x["stepsThen"]),
                g(x["stepsNow"]),
                g(x["inBoth"]),
                g(x["sameOutcome"]),
                g(x["acceptedInBoth"]),
                g(x["acceptedWithTheSameGas"]),
                f"{signed(x['gasDifferenceLeast'])} to {signed(x['gasDifferenceMost'])}",
            ]
            for x in st["byClosure"]
        ],
    )
    L += table(
        ["Step with another outcome", "Then", "Now", "Declared in the plan", "Why (the plan's words)"],
        [[f"{d['closure']}:{d['id']}", d["was"], d["now"], yes(d["declared"] and d["asDeclared"]), d["why"]] for d in st["differences"]],
    )
    L += table(["Step made then and not now", "Why (the plan's words)"], [[f"{d['closure']}:{d['id']}", d["why"]] for d in st["removed"]])
    L += table(
        ["Closure", "Messages", "The same bytes as then", "Fields that differ (messages)", "Declared", "As declared"],
        [
            [
                x["closure"],
                g(x["messages"]),
                g(x["sameBytes"]),
                "; ".join(f"{k} ({g(n)})" for k, n in x["fieldsThatDiffer"].items()),
                x["declared"],
                yes(x["asDeclared"]),
            ]
            for x in r["messages"]
        ],
    )
    c = r["conformance"]
    L += table(
        ["Conformance cases", "Count"],
        [
            ["cases then", g(c["casesThen"])],
            ["cases now", g(c["casesNow"])],
            ["the same case ids", yes(c["sameCaseIds"])],
            ["cases on which every party's class is unchanged", g(c["casesWithEveryPartysClassUnchanged"])],
        ],
    )
    L += table(["Check of the comparison", "Holds"], [[k, yes(v)] for k, v in r["checks"].items() if k != "all"])
    L += [
        "## 11. The handoff findings against the engineering response",
        "",
        "Each finding the previous study handed to Vault engineering, with the class this study gives the response.",
        "\"Engineering says\" is the plan's summary of the response; the response's own words are the quotations below,",
        'each looked for, as written, on one line of the pinned file. "Observed" is what was measured here. A class is',
        "held to the steps the plan names under the finding: a changed behaviour needs one of them to be a step of the",
        "previous study that answers differently now, as declared; a clarification needs its quotations in the pinned",
        "sources and none of those steps, measured before, to answer differently; a confirmation needs those steps to",
        "have gone as expected. Beyond the steps a finding names, the comparison of section 10 holds for every step.",
        "A part of a finding that its class does not cover is classed apart, in the last column. What engineering",
        "intends is quoted, not assessed.",
        "",
    ]
    L += table(
        [
            "Finding",
            "Class",
            "The finding",
            "Engineering says",
            "Observed here",
            "Steps (also then / unchanged / changed)",
            "Quotations as stated",
            "Parts classed apart",
        ],
        [
            [
                d["id"],
                d["class"],
                d["finding"],
                d["engineering"],
                d["observed"],
                f"{g(d['steps'])} ({g(d['stepsAlsoInThePreviousStudy'])} / {g(d['ofWhichUnchanged'])} / {g(d['ofWhichChangedAsDeclared'])})",
                f"{g(d['quotationsFound'])} of {g(d['quotations'])}",
                "; ".join(f"{x['class']}: {x['what']}" for x in d["parts"]) or "none",
            ]
            for d in r["dispositions"]
        ],
    )
    L += table(["Class", "Findings"], [[k, g(n)] for k, n in r["dispositionsByClass"].items()])
    L += table(["Parts classed apart", "Count"], [[k, g(n)] for k, n in r["partsClassedApart"].items()])
    L += table(
        ["Quotation", "Pinned file", "Text looked for", "The plan states it is", "Found", "As stated"],
        [
            [
                q["id"],
                short(q["file"]),
                q["text"].replace("|", "/"),
                "on no line of the file" if q["statedAbsent"] else "in the file",
                yes(q["found"]),
                yes(q["asStated"]),
            ]
            for q in r["statements"]
        ],
    )
    return L


LIFECYCLE_CHECKS = {
    "everyStepIsAsThePlanExpects": "every scripted call answered as the plan expects",
    "everyOutcomeIsAsDerivedFromThePlanAlone": "every answer is the one derived a second time, from the plan alone, by the order of checks read from the pinned sources",
    "everyAcceptedCallLeavesTheDerivedState": "after every accepted call the closure reported the derived state, with its storage changed",
    "everyRefusalLeavesTheStateAndStorageAsTheyWere": "after every refusal the closure reported the state it had, with its storage unchanged",
    "everyVaultIsBornAsThePlanSays": "every vault reports, at birth, the eligible set and the state the plan gives it",
    "theVerifiersAreWhatThePlanSays": "two verifiers have the same code hash on chain exactly where the plan says they are the same code",
    "everyInstallationIsWhole": "every executed recovery installed the credential, and with a replacing request the verifier, in the one call; with an ordinary request the verifier stayed",
    "everyRefusedExecutionInstallsNothing": "every refused execution left the credential, the verifier and the request as they were",
    "everyReplacementIsWhole": "every accepted replacement advanced the verifier generation by one, retired the verifier it replaced and kept the credential's key",
    "classicalAccountingWithinItsBound": "every classical cancellation was counted within the limit and accounted within the bound the closure reports",
    "everyProfileExpectationHolds": "every message was read in the state the plan expects: the verifier its head names, the generations, the parties",
    "everyPairOfSlotsIsToldApart": "every message function that carries two verifiers, or two generations, is read at least once where the two differ",
    "everyQuotationIsFound": "every quotation is on one line of the pinned file it is quoted from",
    "everyBoundaryAndDiscrepancyHolds": "every step and quotation named in sections 11 and 12 is as stated there",
    "theKnownAnswerIsTheSignatureEveryImplementationProduces": "the answer the vaults commit to is the signature of its case: the same bytes from all six implementations and noble",
}
INTEROPERABILITY_CHECKS = {
    "everyCaseHasTheSameOutcomeAtEveryDeployment": "every case has the same outcome, of the same kind, at every supported deployment",
    "everyValidCaseIsAcceptedAtEveryDeployment": "every valid case is accepted at every supported deployment",
    "noInvalidCaseIsAcceptedAtAnyDeployment": "no invalid case is accepted at any supported deployment",
    "everyHandlePublishedAgainIsAcceptedEverywhere": "every valid case is accepted at every supported deployment under the handle its key was published under a second time",
    "theBatteryIsTheSameAtEveryDeployment": "the ML-DSA-65 battery has the same outcomes at every supported deployment",
}
NOT_EXERCISED_LIFECYCLE = [
    "Not exercised, and so not observed: a key blob or a verifier whose code changes after it was pinned (the refusal",
    "`IdentityChanged`); a spend to the zero address; an asset that misreports a transfer; a handle of another length;",
    "a constructor refusing its arguments; a gas limit in the narrow band above the probe's allowance where the",
    "source's own comparison decides whether the probe was funded; a call that goes on past the probe under a stated",
    "gas limit; a verifier that answers its known answer and refuses everything else; an alternate verifier with",
    "another key format; the least gas under which a call completes; a limit of zero; a withdrawal by the guardians",
    "kept and sent against a later request. The errors each contract declares and no scripted call met are listed",
    "below. A refusal's reason is asked of the node, not traced: where a refusal is said to be decided is derived from",
    "the order of the source, and is observed only where a call that carries no signature, or two faults, shows it.",
    "The scripted calls sign the closure's own messages; what is rebuilt without its encoder is the message of each",
    "profile of section 3. The message of the classical cancellation, signed with ECDSA alone, is not among them.",
]


def lifecycle_stages(lc: dict) -> list[str]:
    """The stages at which messages are read, and what tells two fields of one width apart."""
    L = [
        "Each message is read after a step of a script of state-changing calls (section 9), and compared with the",
        "fields the plan expects in that state. Every field is obtained without the closure's encoder: the verifier",
        "a message names is read from the chain by its address, the party from the key handles it was given.",
        "",
    ]
    L += table(
        [
            "Stage (vault:step)",
            "Verifier in place",
            "Verifier generation",
            "Credential",
            "Credential generation",
            "Recorded request",
            "Profiles read",
            "Expectations hold",
        ],
        [
            [
                st["stage"],
                st["verifier"],
                g(st["verifierGeneration"]),
                st["credential"],
                "none" if st["credentialGeneration"] is None else g(st["credentialGeneration"]),
                "none"
                if st["request"] is None
                else f"nonce {g(st['request']['requestNonce'])}, to {st['request']['incoming']}, verifier {st['request']['verifier']}"
                + (" (replacing)" if st["request"]["replacesVerifier"] else ""),
                g(st["profiles"]),
                yes(st["expectationsHold"]),
            ]
            for st in lc["stages"]
        ],
    )
    L += [
        "A message that carried one verifier in the slot of another, or one generation in the slot of another, would",
        "equal the expected message wherever the two are the same. So each message function that carries two verifiers",
        "is read at least once where their addresses and their code hashes differ, and each that carries the credential",
        "generation beside the verifier generation at least once where those differ.",
        "",
    ]
    L += table(
        ["Contract", "Message function", "Profiles that tell two verifiers apart", "Profiles that tell the two generations apart", "Holds"],
        [
            [
                x["contract"],
                x["messageFunction"],
                g(len(x["profilesThatTellTheVerifiersApart"])),
                g(len(x["profilesThatTellTheGenerationsApart"])),
                yes(x["holds"]),
            ]
            for x in lc["slots"]
        ],
    )
    return L


def lifecycle_sections(a: dict, world: dict) -> list[str]:
    """Sections 9 to 13 of a lifecycle study: the scripted calls, the same cases at every deployment, what each
    property rests on, what is handed to engineering, and the quotations."""
    lc, io, lw = a["lifecycle"], a["interoperability"], world["lifecycle"]
    if set(a["lifecycleObserved"]) - {"all"} != set(LIFECYCLE_CHECKS) or set(io["checks"]) - {"all"} != set(INTEROPERABILITY_CHECKS):
        raise SystemExit("the lifecycle checks are not the ones this report words")
    L = [
        "## 9. Verifier lifecycle observed (not verifier conformance)",
        "",
        "This section is not about whether the verifier verifies. It records what the two closures did with each",
        "scripted call, on these inputs only, and it has its own verdict; nothing in it enters the conformance verdict",
        "of sections 1 to 8. A step of the main line moves a vault on, and the state it leaves is read. A trial is made",
        "on a snapshot: what an accepted trial did is read, then the snapshot is restored and the restored state is",
        f"read. Every call is mined at the block time shown (the first block mined was at {g(int(world['firstBlockTime']))},",
        "as pinned). A refusal is named twice, by the same call asked before the transaction and asked again in the",
        "block it was mined in, and the two must agree.",
        "",
        "Every answer is also derived a second time, from the plan alone and in another language, by the order of",
        "checks read from the pinned sources. That derivation takes what each verifier does from what the plan says",
        "the verifier is, not from its code: a build of the code under test verifies; the stand-ins revert, answer",
        "false, answer true or use up their gas; the switchable fixture forwards while on; the weak fixture answers",
        "true to everything but the known answer with one bit changed. Where a refusal is decided is derived too:",
        "before any signature is read; at the known answer, which is a signature by a key that holds no place, hashed",
        "or put to a verifier before any party's signature is read; or at a party's signature. A refused call is a",
        "transaction that reverted",
        f"with an error the closure declares; the SHA-512 of the first {g(int(world['storageSlots']))} storage slots, taken before and",
        "after every call, is a check on the harness.",
        "",
        *NOT_EXERCISED_LIFECYCLE,
        "",
    ]
    L += table(["Check (each must hold)", "Holds"], [[text, yes(a["lifecycleObserved"][k])] for k, text in LIFECYCLE_CHECKS.items()])
    L += table(
        ["", "Count"],
        [
            ["messages of the profiles of section 3, each rebuilt from the fields the plan expects", g(len(world["messages"]))],
            ["scripted calls", g(len(lc["steps"]))],
            ["vaults", g(len(lc["births"]))],
            ["steps of the main line, all accepted", g(lc["mainLine"])],
            ["trials", g(lc["trials"])],
            ["trials accepted (controls)", g(lc["trialsAccepted"])],
            ["trials refused", g(lc["trialsRefused"])],
            ["refusals decided before any signature is read", g(lc["decidedBeforeAnySignature"])],
            [
                "refusals decided at the known answer (a signature that is no party's), before any party's signature",
                g(lc["decidedAtTheKnownAnswer"]),
            ],
            ["refusals decided at an ECDSA signature", g(lc["decidedAtAnEcdsaSignature"])],
            ["refusals decided at an ML-DSA-65 signature", g(lc["decidedAtAnMlDsaSignature"])],
            ["executions refused, each installing nothing", g(lc["executionsRefused"])],
        ],
    )
    per: dict[str, dict[str, int]] = {}
    kinds = {b["closure"]: b["kind"] for b in lc["births"]}
    for r in lc["steps"]:
        row = per.setdefault(r["closure"], {"calls": 0, "main": 0, "accepted": 0, "refused": 0})
        row["calls"] += 1
        row["main"] += not r["trial"]
        row["accepted"] += r["trial"] and r["outcome"] == "ACCEPT"
        row["refused"] += r["outcome"] != "ACCEPT"
    totals = {
        name: {k: sum(v[k] for c, v in per.items() if kinds[c] == kind) for k in ("calls", "main", "accepted", "refused")}
        for kind, name in (
            ("verifier", "every vault of the verifier replacement closure"),
            ("verifierRecovery", "every vault of the verifier-independent recovery closure"),
        )
    }
    L += table(
        ["Vault", "Scripted calls", "Main line", "Trials accepted", "Refused"],
        [[c, g(v["calls"]), g(v["main"]), g(v["accepted"]), g(v["refused"])] for c, v in [*per.items(), *totals.items()]],
    )
    L += ["### 9.1 The verifiers", ""]
    L += table(
        ["Verifier", "What it is", "Runtime bytes", "Code hash (first 16 hex digits)", "Same code as the first"],
        [
            [v["id"], v["what"], g(v["runtimeBytes"]), v["codeHash"][:16] or "no code", yes(v["sameCodeAsTheFirst"])]
            for v in lw["verifiers"]
        ],
    )
    ka = lw["knownAnswer"]
    L += [
        f"The known answer is one deterministic signature of {g(ka['signatureBytes'])} bytes by key {ka['key']}, which holds no place in any",
        "vault, over a fixed text (profile `ra@b1/known-answer`: the six implementations and noble produce the same",
        f"bytes). A vault commits to its Keccak-256 hash. The damaged answer is that signature with one bit of byte {g(ka['damagedByte'])}",
        "changed, as the closure changes it.",
        "",
    ]
    for name, r in sorted(lw["republished"].items()):
        L += [
            f"Party `{name}` is party `{r['of']}` under a second handle: the same key published again at deployment `{r['publishedAt']}`",
            f"(another handle: {yes(r['otherHandle'])}; blobs of the same code: {yes(r['sameBlobCode'])}).",
            "",
        ]
    L += ["### 9.2 The vaults", ""]
    notes = {c["id"]: c for c in load_plan_closures(world, a)}
    L += table(
        [
            "Vault",
            "Closure",
            "Born over",
            "Eligible code named at birth",
            "Delay, window (seconds) and limit",
            "Probe allowance",
            "Known answer committed",
            "Eligible set and state at birth as the plan says",
        ],
        [
            [
                b["closure"],
                "verifier replacement" if b["kind"] == "verifier" else "verifier-independent recovery",
                b["bornOver"],
                " and ".join(x if x != "none" else "no other" for x in b["eligible"]),
                ", ".join(g(notes[b["closure"]]["parameters"][k]["value"]) for k in ("recoveryDelay", "recoveryExpiry", "challengeLimit"))
                if b["kind"] != "verifier"
                else "none",
                g(notes[b["closure"]]["parameters"]["probeGas"]["value"]) if b["kind"] != "verifier" else "none",
                {"committed": "the valid signature", "damaged": "the damaged one", "another": "a signature over another text"}[
                    notes[b["closure"]]["knownAnswer"]
                ]
                if b["kind"] != "verifier"
                else "none",
                yes(b["eligibleSetIsThePlans"] and b["stateAtBirthHolds"]),
            ]
            for b in lc["births"]
        ],
    )
    L += ["### 9.3 Replacements accepted (the verifier replacement closure)", ""]
    L += table(
        [
            "Vault",
            "Step",
            "Kind",
            "Verifier",
            "Same code",
            "Verifier generation",
            "Handle the credential stands under",
            "Key unchanged",
            "Retired",
            "Whole",
        ],
        [
            [
                x["closure"],
                x["id"],
                "trial" if x["trial"] else "main line",
                f"{x['verifier'][0]} to {x['verifier'][1]}",
                yes(x["sameCode"]),
                f"{g(x['verifierGeneration'][0])} to {g(x['verifierGeneration'][1])}",
                f"{x['handle'][0]} to {x['handle'][1]}" if x["handleChanged"] else f"{x['handle'][0]}, unchanged",
                yes(x["keyUnchanged"]),
                ", ".join(x["retired"]),
                yes(x["whole"]),
            ]
            for x in lc["replacements"]
        ],
    )
    L += ["### 9.4 Recoveries executed (the verifier-independent recovery closure)", ""]
    L += table(
        [
            "Vault",
            "Step",
            "Kind",
            "Request",
            "Verifier in place when executed",
            "Credential",
            "Credential generation",
            "Verifier",
            "Verifier generation",
            "Retired",
            "Whole",
        ],
        [
            [
                x["closure"],
                x["id"],
                "trial" if x["trial"] else "main line",
                "replacing" if x["replacesVerifier"] else "ordinary",
                {"verifies": "answering", "reverts": "not answering", "burns": "not answering", "false": "answering false"}.get(
                    x["verifierInPlaceAnswered"], x["verifierInPlaceAnswered"]
                ),
                f"{x['credential'][0]} to {x['credential'][1]}",
                f"{g(x['credentialGeneration'][0])} to {g(x['credentialGeneration'][1])}",
                f"{x['verifier'][0]} to {x['verifier'][1]}" if x["verifier"][0] != x["verifier"][1] else f"{x['verifier'][0]}, unchanged",
                f"{g(x['verifierGeneration'][0])} to {g(x['verifierGeneration'][1])}"
                if x["verifierGeneration"][0] != x["verifierGeneration"][1]
                else f"{g(x['verifierGeneration'][0])}, unchanged",
                ", ".join(x["retired"]) or "none",
                yes(x["whole"]),
            ]
            for x in lc["installations"]
        ],
    )
    L += table(
        ["Classical cancellation accepted", "Vault", "Kind", "Verifier in place", "Count", "Limit", "Seconds accounted", "Bound"],
        [
            [
                x["id"],
                x["closure"],
                "trial" if x["trial"] else "main line",
                "answering" if x["verifierInPlaceAnswered"] == "verifies" else "not answering",
                g(x["count"]),
                g(x["limit"]),
                g(x["seconds"]),
                g(x["bound"]),
            ]
            for x in lc["classicalCancellations"]
        ],
    )
    L += [
        "The Vault's measurement records give figures for its own deployments (Read). Each is set beside the scripted",
        "call most like it here (Measured). Gas depends on the addresses a deployment lands at and is not compared;",
        "the calldata of the same call has the same length wherever it is made.",
        "",
    ]
    L += table(
        [
            "Figure of the Vault's record",
            "What",
            "Gas the Vault records",
            "Calldata bytes the Vault records",
            "Step here",
            "Gas used here",
            "Calldata bytes here",
            "Calldata bytes equal",
        ],
        [
            [
                x["record"],
                x["what"],
                g(x["vaultGasUsed"]),
                "not recorded" if x["vaultCalldataBytes"] is None else g(x["vaultCalldataBytes"]),
                x["step"],
                g(x["gasUsed"]),
                g(x["calldataBytes"]),
                "not recorded" if x["calldataBytesEqual"] is None else yes(x["calldataBytesEqual"]),
            ]
            for x in lc["recordedFigures"]
        ],
    )
    L += ["### 9.5 Refusals", ""]
    L += table(["Refusal", "Steps"], [[k, g(n)] for k, n in lc["refusalsByError"].items()])
    L += table(
        ["Closure", "Errors it declares that no scripted call met"],
        [
            ["verifier replacement" if k == "verifier" else "verifier-independent recovery", ", ".join(v) or "none"]
            for k, v in sorted(lc["errorsNeverTheOutcome"].items())
        ],
    )
    L += ["### 9.6 Every scripted call", ""]
    L += table(
        [
            "Vault",
            "Step",
            "Kind",
            "Block time",
            "Verifier in place",
            "What",
            "Expected",
            "Observed",
            "Derived",
            "Decided",
            "State",
            "Gas used",
        ],
        [
            [
                r["closure"],
                r["id"],
                "trial" if r["trial"] else "main line",
                g(r["at"]),
                r["verifierInPlace"]
                + (
                    ""
                    if r["verifierAnswers"] == "verifies"
                    else f" ({ {'reverts': 'not answering', 'burns': 'uses up its gas', 'false': 'answers false', 'true': 'answers true', 'weak': 'weak'}.get(r['verifierAnswers'], r['verifierAnswers']) })"
                ),
                r["what"],
                r["expect"],
                r["outcome"],
                r["derived"],
                r["decided"],
                "as derived" if r["stateHolds"] else "NOT as derived",
                g(r["gasUsed"]) + ("" if int(r["gasLimit"]) == 16_777_216 else f", under a limit of {g(r['gasLimit'])}"),
            ]
            for r in lc["steps"]
        ],
    )
    L += [
        "## 10. The same cases at every supported deployment (measured interoperability, not assurance)",
        "",
        f"Every case of sections 5 and 6 was put, under the same key handle, to deployment `{io['first']}` (whose answers are",
        f"the on-chain verifier's in those sections) and to {g(len(io['others']))} others: {', '.join('`' + d + '`' for d in io['others'])}. Every key was published once,",
        f"at `{io['first']}`. What is compared is the answer to the same call of the verifier, by its outcome and its detail;",
        "the gas used in the forwarded call is reported beside it and is not required to be equal. The plan calls these",
        "deployments supported: they are the ones every case is put to, not a set any vault names. This measures whether",
        "the deployments answer alike on these inputs. It is not a statement that any of them is correct beyond these",
        "inputs, and it says nothing of code other than the build under test.",
        "",
    ]
    L += table(["Check (each must hold)", "Holds"], [[text, yes(io["checks"][k])] for k, text in INTEROPERABILITY_CHECKS.items()])
    L += table(
        [
            "Deployment",
            "Cases",
            "Same outcome",
            "Same outcome and detail",
            "Same gas used in the forwarded call",
            "Valid cases accepted",
            "Invalid cases accepted",
        ],
        [
            [
                d,
                g(p["cases"]),
                g(p["sameOutcome"]),
                g(p["sameDetail"]),
                g(p["sameGas"]),
                f"{g(p['validAccepted'])} of {g(io['validCases'])}",
                g(p["invalidAccepted"]),
            ]
            for d, p in io["perDeployment"].items()
        ],
    )
    L += table(
        ["Handle published again", "Of party", "Published at", "Valid cases", *[f"Accepted at {d}" for d in [io["first"], *io["others"]]]],
        [
            [n, r["of"], r["publishedAt"], g(r["validCases"]), *[g(r["acceptedAt"][d]) for d in [io["first"], *io["others"]]]]
            for n, r in io["handlesPublishedAgain"].items()
        ],
    )
    L += table(
        ["Battery at deployment", "Cases put to it", "Same outcome", "Same outcome and detail", "Same gas used in the forwarded call"],
        [[d, g(q["cases"]), g(q["sameOutcome"]), g(q["sameDetail"]), g(q["sameGas"])] for d, q in io["battery"].items()],
    )
    L += [
        "## 11. What each property rests on",
        "",
        "Each row names a property of a vault and which of three things it rests on: what was named at genesis, the",
        'correctness of a verifier, or the availability of a verifier. "Varied here" names those a vault or a call',
        'was varied in, with the property changing; "Read, not varied" names those the pinned sources state and',
        'nothing here varied. "Observed" is Measured, on the steps named; the quotations are Read. A row holds when',
        "every step it names answered as expected and as derived, and every quotation it names is in the pinned",
        "sources. That a property rests on something is the lab's reading of what was measured; it is not a proof",
        "that it rests on nothing else.",
        "",
    ]
    L += table(
        ["Id", "Property", "Varied here", "Read, not varied", "Observed", "Steps", "Quotations", "Holds"],
        [
            [
                b["id"],
                b["property"],
                ", ".join(b["dependsOn"]) or "nothing",
                ", ".join(b.get("read", [])) or "nothing",
                b["observed"],
                "; ".join(f"{x['step']} ({x['outcome']})" for x in b["steps"]),
                ", ".join(x["statement"] for x in b["statements"]) or "none",
                yes(b["holds"]),
            ]
            for b in lc["boundaries"]
        ],
    )
    L += [
        "## 12. What is handed to Vault engineering",
        "",
        '"Stated" is Read; "Measured" is Measured. The lab changed no contract and no document of the Vault.',
        "",
    ]
    L += table(
        ["Id", "Kind", "Stated", "Measured", "Action", "Steps", "Quotations"],
        [
            [
                d["id"],
                d["kind"],
                d["stated"],
                d["measured"],
                d["action"],
                "; ".join(f"{x['step']} ({x['outcome']})" for x in d["steps"]),
                ", ".join(x["statement"] for x in d["statements"]) or "none",
            ]
            for d in lc["discrepancies"]
        ],
    )
    L += ["## 13. Quotations looked for in the pinned sources", ""]
    L += table(
        ["Id", "File", "Text", "Found on one line"],
        [
            [q["id"], short(q["file"]), "`" + q["text"].replace("|", "\\|").replace("`", "'") + "`", yes(q["found"])]
            for q in world["statements"]
        ],
    )
    return L


def load_plan_closures(world: dict, a: dict) -> list[dict]:
    """The closures of the plan the package holds beside its records."""
    return _PLAN["closures"]


_PLAN: dict = {}


def signed(n: str) -> str:
    """A gas difference with its sign."""
    v = int(n)
    return ("+" if v > 0 else "-" if v < 0 else "") + g(str(abs(v)))


def render(pkg: str) -> str:
    rec = os.path.join(pkg, "records")
    a = load(os.path.join(rec, "analysis.json"))
    for name, rel in (
        ("world", "world.json"),
        ("native", "native.json"),
        ("environment", "evm/environment.json"),
        ("verdicts", "evm/verdicts.json"),
        ("battery", "evm/battery.json"),
    ):
        if a["inputs"][f"{name}Sha512"] != sha512_file(os.path.join(rec, rel)):
            raise SystemExit(f"records/{rel} is not the record the analysis read")
    behaviour = a.get("behaviourObserved", {"all": True})
    for verdict in (a.get("lifecycleObserved", {}), a.get("interoperability", {}).get("checks", {})):
        if not all(v is True for v in verdict.values()):
            raise SystemExit(f"the analysis does not hold: {[k for k, v in verdict.items() if v is not True]}")
    if not all(v is True for v in a.get("revision", {"checks": {}})["checks"].values()):
        raise SystemExit(f"the analysis does not hold: {[k for k, v in a['revision']['checks'].items() if v is not True]}")
    if a["ok"]["all"] is not True or not all(v is True for v in a["ok"].values()) or not all(v is True for v in behaviour.values()):
        raise SystemExit(f"the analysis does not hold: {[k for k, v in a['ok'].items() if v is not True]}")
    world = load(os.path.join(rec, "world.json"))
    if "lifecycle" in a:
        # the plan the package holds: what each vault was born with is worded from it
        if a["inputs"]["planSha512"] != sha512_file(os.path.join(pkg, "inputs", "plan.json")):
            raise SystemExit("inputs/plan.json is not the plan the analysis read")
        _PLAN.clear()
        _PLAN.update(load(os.path.join(pkg, "inputs", "plan.json")))
    idn, conf, bat, sig, costs = a["identity"], a["conformance"], a["battery"], a["signatures"], a["costs"]
    s = conf["summary"]
    first = a["id"] == "gen2-verifier-conformance-01"
    L = [
        f"# {TITLES[a['id']]}: results",
        "",
        f"Generated by `tools/g2v_report.py` from `evidence/{a['id']}`: every figure is read from the",
        "package's records, the plan among them (`inputs/plan.json`"
        + (", which holds the lengths the Vault's source states)." if first else ")."),
        "Gas is execution gas on a local simulated EVM (Hardhat EDR, Osaka rules): not a fee, not a cost on any network.",
        "A party is one of six validated implementations, noble, or the on-chain verifier. Its answer is accepted,",
        "rejected (the verification said no) or refused (the input never reached the verification, or the tool declined it).",
        "",
        "## 1. Which verifier",
        "",
    ]
    checks = dict(CHECKS)
    if not first:
        # a later study names its Vault commits in its plan: the check covers every one of them
        checks = {k: v for k, v in CHECKS.items() if k != "bothVaultCommitsCarryTheSameVerifier"}
        checks["everyVaultCommitCarriesTheSameVerifier"] = "every verifier file read is the same bytes in every Vault commit the plan names"
    if set(idn["checks"]) != set(checks) or set(idn["observations"]) != set(OBSERVATIONS):
        raise SystemExit("the identity checks are not the ones this report words")
    L += table(
        ["Check (each must hold)", "Holds"],
        [[text, yes(idn["checks"][k])] for k, text in checks.items()],
    )
    L += table(
        ["Observation", "Value"],
        [[text, yes(idn["observations"][k])] for k, text in OBSERVATIONS.items()]
        + [
            ["source units compared", g(idn["sourceUnits"])],
            ["lines ending CR LF in the Vault's vendored sources", g(idn["crLfLinesInVendoredSources"])],
            ["lines ending CR LF in the upstream sources", g(idn["crLfLinesInUpstreamSources"])],
            ["deployed code equal to the code EVM ML-DSA conformance 01 deployed", yes(idn["deployedRuntimeEqualsBaseline"])],
        ],
    )
    v, u, r = idn["vaultBuild"], idn["upstreamBuild"], idn["vaultRecord"]
    L += table(
        ["Build (" + idn["compiler"].split("+")[0] + ")", "Runtime bytes", "Runtime SHA-256", "Runtime without metadata, SHA-256"],
        [
            ["the Vault's record", g(r["runtimeBytes"]), r["runtimeSha256"], r["runtimeSansCborSha256"]],
            ["from the Vault's vendored sources (tested here)", g(v["runtimeBytes"]), v["runtimeSha256"], v["runtimeSansCborSha256"]],
            ["from the upstream checkout", g(u["runtimeBytes"]), u["runtimeSha256"], u["runtimeSansCborSha256"]],
        ],
    )
    L += table(
        ["Closure", "Vault commit", "Runtime bytes", "Runtime bytes the Vault records", "Equal"],
        [
            [name, c["source"], g(c["runtimeBytes"]), g(c["vaultRecordedRuntimeBytes"]), yes(c["equal"])]
            for name, c in sorted(idn["closures"].items())
        ],
    )
    L += ["## 2. The ML-DSA-65 battery on this build", ""]
    classes = sorted({c for src in bat["bySource"].values() for c in src})
    L += table(
        ["Battery", *classes],
        [[src, *[g(row.get(c, "0")) for c in classes]] for src, row in sorted(bat["bySource"].items())]
        + [["all", *[g(bat["classes"].get(c, "0")) for c in classes]]],
    )
    L += table(
        ["Against the sealed records of entry " + bat["entry"], "Cases"],
        [
            ["cases of the battery", g(bat["cases"])],
            ["put to the verifier", g(bat["putToTheVerifier"])],
            ["not put to it: the vendor's key preparation refused the key, as in the baseline", g(bat["keyRefusedCases"])],
            ["same outcome", g(bat["sameOutcome"])],
            ["same detail", g(bat["sameDetail"])],
            ["same gas", g(bat["sameGas"])],
            ["false acceptances", g(bat["falseAccepts"])],
            ["false rejections", g(bat["falseRejects"])],
            ["no verdict", g(bat["noVerdicts"])],
            ["keys prepared / refused by the vendor's preparation", f"{g(bat['keysPrepared'])} / {g(bat['keysRefused'])}"],
        ],
    )
    L += ["## 3. Keys and messages", ""]
    L += table(
        ["Key", "Implementations that derived the same key", "Role"],
        [[k["id"], f"{len(a['keygen']['keys'][k['id']]['identical'])} of {len(NATIVE)}, and noble", k["role"]] for k in world["keys"]],
    )
    L += table(
        ["Profile", "Vault commit", "Messages", "Fields", "Message bytes", "Bytes the source states", "Context bytes", "Signer"],
        [
            [
                p["profile"],
                p["source"],
                g(p["messages"]),
                g(p["fields"]),
                g(p["messageBytes"]),
                (
                    g(p["statedInSource"])
                    if first
                    else "no head: a fixed text"
                    if "headBytes" not in p
                    else f"head {g(p['headStatedInSource'])}, measured {g(p['headBytes'])}"
                )
                + ("" if p["statedLengthHolds"] else " (does not hold)"),
                g(p["contextBytes"]),
                p["signer"],
            ]
            for p in a["messages"]["profiles"]
        ],
    )
    stateful = "transitions" in a
    if "lifecycle" in a:
        L += lifecycle_stages(a["lifecycle"])
    if stateful:
        tr = a["transitions"]
        L += [
            "Each message is read after a step of a script of state-changing calls (section 9), and compared with the",
            "fields the plan expects in that state: the principal in each role and the generations. The principals passed",
            "to a message function are also derived by the closure itself, and must be the same.",
            "",
        ]
        L += table(
            [
                "Stage (closure:step)",
                "Credential generation",
                "Guardian generation",
                "Generation the recorded request is bound to",
                "Profiles read",
                "Expectations hold",
            ],
            [
                [
                    st["stage"],
                    g(st["credentialGeneration"]),
                    g(st["guardianGeneration"]),
                    "no request" if st["boundGuardianGeneration"] is None else g(st["boundGuardianGeneration"]),
                    g(st["profiles"]),
                    yes(st["expectationsHold"]),
                ]
                for st in tr["stages"]
            ],
        )
        L += [
            "A message that carried one generation in the slot of another would equal the expected message wherever the",
            "two are the same. So each message function of each closure is read at least once where every generation its",
            "message carries is nonzero and no two are the same; and the message that carries the generation a request",
            "is bound to is read where that differs from the closure's current guardian generation, which it does not carry.",
            "",
        ]
        L += table(
            ["Closure", "Message function", "Profiles in which the slots are told apart"],
            [[f["closure"], f["messageFunction"], g(len(f["profilesThatTellTheSlotsApart"]))] for f in tr["messageFunctions"]],
        )
    elif not first and "lifecycle" not in a:
        L += [
            "The generation fields of every message are zero in this run, so which generation sits in which slot is read",
            "from the Vault's source and is not measured. The principals passed to a message function are also derived by",
            "the closure itself from a signer and a handle, and must be the same.",
            "",
            "One state-changing call of a closure was made, once, as setup: the request that two messages name. It was",
            "mined at a pinned block time, and its window is computed here from that time and the closure's two parameters.",
            "Nothing is concluded from its being accepted, and its gas is not a figure of this study.",
            "",
        ]
        L += table(
            ["Request", "Pinned block time", "Mined at", "Executable at", "Expires at", "As pinned"],
            [
                [
                    f"{r['closure']}: {r['function']}",
                    g(r["pinnedBlockTime"]),
                    g(r["minedAt"]),
                    g(r["executableAt"]),
                    g(r["expiresAt"]),
                    yes(r["holds"]),
                ]
                for r in a["requests"]["requests"]
            ],
        )
    L += ["## 4. Signatures", ""]
    L += table(
        ["Valid signatures", "Count"],
        [
            ["made (each message with rnd of zeros and with a labelled rnd)", g(sig["positives"])],
            ["the same bytes from all six implementations", g(sig["identicalFromAllSix"])],
            ["the same bytes from noble", g(sig["nobleEqual"])],
            ["accepted by every party", g(s["positivesAcceptedByEveryParty"])],
        ],
    )
    opt: dict[str, dict[str, int]] = {}
    for key, who in sig["optionalConstructions"].items():
        name = key.rsplit("/", 1)[1]
        row = opt.setdefault(name, {"identical": 0, "unsupported": 0, "bases": 0})
        row["bases"] += 1
        row["identical"] = max(row["identical"], sum(1 for x in who.values() if x == "identical"))
        row["unsupported"] = max(row["unsupported"], sum(1 for x in who.values() if x == "unsupported"))
    L += table(
        [
            "Signature made for a negative case",
            "Profiles",
            "Implementations giving the same bytes",
            "Implementations without the construction",
        ],
        [[name, g(str(row["bases"])), g(str(row["identical"])), g(str(row["unsupported"]))] for name, row in sorted(opt.items())],
    )
    L += ["## 5. Verdicts", ""]
    L += table(
        ["", "Cases"],
        [
            ["cases", g(s["cases"])],
            ["valid, accepted by every party", f"{g(s['positivesAcceptedByEveryParty'])} of {g(s['positives'])}"],
            ["invalid, accepted by no party", f"{g(s['negativesAcceptedByNoParty'])} of {g(s['negatives'])}"],
            ["invalid, rejected by every party", g(s["negativesRejectedByEveryParty"])],
            ["invalid, rejected by some parties and refused by others", g(s["negativesWithALevelDifference"])],
            ["false acceptances", g(s["falseAccepts"])],
            ["false rejections", g(s["falseRejects"])],
            ["answers that are neither accepted, rejected nor refused", g(s["anomalies"])],
            ["invalid cases of a malformed size", g(s["malformedNegatives"])],
            ["invalid cases of well-formed size refused by some party", g(s["wellFormedNegativesRefusedBySomeParty"])],
        ],
    )
    by_party = conf["negativeAnswersByParty"]
    L += table(
        ["Party, on the invalid cases", *ANSWERS],
        [[PARTY_NAME.get(p, p), *[g(by_party[p].get(c, "0")) for c in ANSWERS]] for p in PARTIES],
    )
    kinds: dict[str, list[int]] = {}
    for t in conf["table"]:
        if t["family"] != "negative":
            continue
        change = t["id"][len(f"N/{t['profile']}/") :]
        row = kinds.setdefault(kind(change), [0, 0, 0])
        row[0] += 1
        row[1] += int(not t["falseAccept"])
        row[2] += int(t["levelDifference"])
    L += table(
        ["What was changed", "Cases", "Accepted by no party", "With a level difference"],
        [[k, g(str(n[0])), g(str(n[1])), g(str(n[2]))] for k, n in sorted(kinds.items())],
    )
    L += ["## 6. Every difference between parties", ""]
    L += [
        f"Verdict differences (one party accepts what another does not): {g(str(len(conf['verdictDisagreements'])))}.",
        "Level differences (all say no; some reject, some refuse), by stated change:",
        "",
    ]
    L += table(
        ["Change", "Profiles", "Refuse", "Reject"],
        [
            [
                f"{d['change']}: {d['what']}",
                g(str(len(d["profiles"]))),
                ", ".join(PARTY_NAME.get(p, p) for p in PARTIES if d["classes"][p] == "refused"),
                ", ".join(PARTY_NAME.get(p, p) for p in PARTIES if d["classes"][p] == "rejected"),
            ]
            for d in conf["levelDifferences"]
        ],
    )
    L += ["In the battery, how the verifier and noble each said no to the invalid cases (the verifier's reverts by their error):", ""]
    L += table(
        ["On-chain verifier", "noble", "Cases"],
        [[*k.split(" | "), g(n)] for k, n in bat["invalidCasesVerifierBesideNoble"].items()],
    )
    L += ["## 7. Cost (Measured)", ""]
    L += table(
        ["Profile", "Message bytes", "Context bytes", "Calldata bytes", "Forwarded execution gas", "Transaction gas", "of which calldata"],
        [
            [
                p["profile"],
                g(p["messageBytes"]),
                g(p["contextBytes"]),
                span(p["calldataBytes"]),
                span(p["forwardedGas"]),
                span(p["transactionGas"]),
                span(p["transactionCalldataGas"]),
            ]
            for p in costs["profiles"]
        ],
    )
    L += table(
        ["Other", "Gas"],
        [[f"an invalid case, {cls} on chain ({g(st['n'])} cases)", span(st)] for cls, st in sorted(costs["negatives"].items())]
        + [
            [
                f"setKey, one expanded key of {g(str(costs['expandedKeyBytes'][0]))} bytes ({g(costs['setKeyGas']['n'])} keys)",
                span(costs["setKeyGas"]),
            ]
        ]
        + [[f"deployment: {name} ({g(costs['runtimeBytes'][name])} bytes)", g(gas)] for name, gas in sorted(costs["deployGas"].items())],
    )
    if first:
        sp = costs["vaultRecorded"]["VaultPqSpendClosurePrototype"]
        cr = costs["vaultRecorded"]["VaultPqCredentialClosurePrototype"]
        L += table(
            ["The Vault's own recorded figures (Read; whole calls of a closure, not verifications)", "Gas"],
            [
                [
                    "spend closure: a spend, least and greatest of " + g(sp["spend"]["transactions"]),
                    f"{g(sp['spend']['gasUsedMin'])} to {g(sp['spend']['gasUsedMax'])}",
                ],
                ["rotation closure: a spend", g(cr["spend"]["gasUsed"])],
                ["rotation closure: a rotation (two verifications)", g(cr["rotateCredential"]["gasUsed"])],
            ],
        )
    else:
        # every act a closure's measurement record gives a gas figure for, with the verifications it says the act makes
        rows = []
        recorded = sorted(costs["vaultRecorded"].items())
        if "lifecycle" in a:
            # several vaults of one contract read the same measurement record: it is listed once, under the first
            seen: dict[str, str] = {}
            for name, rec in recorded:
                seen.setdefault(json.dumps(rec, sort_keys=True), name)
            recorded = [
                (f"{name} (and every vault of its contract)", rec)
                for name, rec in recorded
                if seen[json.dumps(rec, sort_keys=True)] == name
            ]
        for name, rec in recorded:
            for act, m in sorted(rec.items()):
                if isinstance(m, dict) and "gasUsed" in m:
                    n = m.get("mlDsa65VerificationsPerCall")
                    rows.append([f"{name}: {act}" + (f" ({g(n)} verifications)" if n is not None else ""), g(m["gasUsed"])])
        L += table(["The Vault's own recorded figures (Read; whole calls of a closure, not verifications)", "Gas"], rows)
    L += ["## 8. Versions", ""]
    ver = a["versions"]
    L += table(
        ["Component", "Version"],
        [[name, ver["implementations"][name]] for name in NATIVE]
        + [[name, v2] for name, v2 in sorted(ver["harness"].items())]
        + [["Node.js", ver["node"]], ["simulated EVM", ver["evm"]["client"]]]
        + [[f"solc ({what})", v2] for what, v2 in sorted(ver["solc"].items())],
    )
    if stateful:
        watched = "everyStructuralRuleHolds" in tr
        L += [
            "## 9. Authorization behaviour observed (not verifier conformance)",
            "",
            "This section is not about the verifier. It records what the two closures did with each scripted call, on",
            "these inputs only, and it has its own verdict; nothing in it enters the conformance verdict of sections 1",
            "to 8. A step of the main line moves the closure on, and the state it leaves is read. A trial is made on a",
            "snapshot: what an accepted trial did is read, then the snapshot is restored and the restored state is",
            "read. Every call is mined at the block time shown (the first block mined was at",
            f"{g(int(world['firstBlockTime']))}, as pinned). A refusal is named twice, by the same call asked before the",
            "transaction and asked again in the block it was mined in, and the two must agree.",
            "",
            "The timing rule is derived from the plan's times alone, by rules read from the pinned sources (the README",
            "of the recovery closure where it speaks, the comparison in the code otherwise): a call is refused after its",
            "deadline and not in the second of it; a request is executable from the second it becomes executable and no",
            "longer in the second it expires, and not when none is recorded; while a request has not expired another",
            "is not initiated; a request is cancelled by a quorum only while it has not expired. A rule names the refusal it requires, or permits the",
            "step, or does not apply.",
            "",
            *(
                NOT_EXERCISED_FIRST
                if not watched
                else [
                    "Three more things are derived from the plan alone and compared with the closures. First, the state:",
                    "generations, the nonces, the asset the closure holds, the count and the seconds of classical",
                    "cancellation, and the recorded request. After an accepted call the closure reported the derived state.",
                    "A refused call here is a transaction that reverted with an error the closure declares, so that it",
                    "left the state as it was follows from the EVM and is not a finding; what is observed is that every",
                    "scripted refusal was such a revert, and that the closure, read before the snapshot was restored,",
                    f"reported the state it had. The SHA-512 of the first {g(int(world['storageSlots']))} storage slots, taken before and after",
                    "every call, is a check on the harness: unchanged after each refusal, changed after each accepted call.",
                    "Second, which refusal the order of checks in the pinned sources gives a call before any signature is",
                    "read: the deadline; whether a request is live, counted out, early or expired; the nonce; the seats.",
                    "That order is observed only where a call carries two faults, and those steps say so. Third, the",
                    "accounting of the classical cancellation: the count and the seconds the closure reports, against its",
                    "limit and against the bound it reports itself, which must be the plan's arithmetic.",
                    "",
                    *(NOT_EXERCISED_THIRD if "revision" in a else NOT_EXERCISED_SECOND),
                ]
            ),
            "",
        ]
        L += table(
            ["", "Count"],
            [
                ["steps of the main line, all accepted", g(tr["mainLine"])],
                ["trials", g(tr["trials"])],
                ["trials accepted (controls)", g(tr["trialsAccepted"])],
                ["trials refused", g(tr["trialsRefused"])],
                ["every step as the plan expects", yes(tr["everyStepAsExpected"])],
                ["steps a timing rule speaks of", g(tr["stepsUnderATimingRule"])],
                ["of which the rule requires a refusal", g(tr["stepsATimingRuleRefuses"])],
                ["every timing rule holds", yes(tr["everyTimingRuleHolds"])],
                ["generations and recorded request after each step of the main line as derived", yes(tr["generationsHold"])],
                *(
                    [
                        ["accepted calls", g(tr["acceptedSteps"])],
                        ["of which left the derived state, with the storage changed", g(tr["acceptedStepsThatLeftTheDerivedState"])],
                        ["refused calls", g(tr["refusedSteps"])],
                        [
                            "of which were reverts after which the closure reported the state it had",
                            g(tr["refusedStepsThatLeftTheStateAndStorageAsTheyWere"]),
                        ],
                        ["every step agrees with the order of checks before a signature is read", yes(tr["everyStructuralRuleHolds"])],
                        [
                            "classical cancellations as derived, within the limit and the bound the closure reports",
                            yes(tr["classicalAccountingWithinItsBound"]),
                        ],
                    ]
                    if watched
                    else []
                ),
            ],
        )
        if watched:
            L += table(
                ["Refusal the order of checks gives before any signature is read", "Steps"],
                [[k, g(n)] for k, n in tr["structuralRefusalsRequired"].items()],
            )
            L += table(
                [
                    "Classical cancellation accepted",
                    "Kind",
                    "Block time",
                    "Request initiated at",
                    "Seconds of this request",
                    "Count reported",
                    "Limit",
                    "Seconds reported",
                    "Bound reported",
                ],
                [
                    [
                        x["id"],
                        "trial" if x["trial"] else "main line",
                        g(x["at"]),
                        g(x["requestInitiatedAt"]),
                        g(x["secondsOfThisRequest"]),
                        g(x["countReported"]),
                        g(x["limit"]),
                        g(x["secondsReported"]),
                        g(x["boundReported"]),
                    ]
                    for x in tr["classicalCancellations"]
                ],
            )
        L += table(["Refusal", "Trials"], [[k, g(n)] for k, n in tr["refusalsByError"].items()])
        L += table(
            [
                "Closure",
                "Step",
                "Kind",
                "Block time",
                "What",
                "Expected",
                "Observed",
                "Timing rule",
                *(["Refusal the order of checks gives", "State"] if watched else []),
            ],
            [
                [
                    r["closure"],
                    r["id"],
                    "trial" if r["trial"] else "main line",
                    g(r["at"]),
                    r["what"],
                    r["expect"],
                    r["outcome"],
                    r["timingRule"],
                    *([r["structuralRule"], "as derived" if r["stateHolds"] else "NOT as derived"] if watched else []),
                ]
                for r in tr["steps"]
            ],
        )
    if "revision" in a:
        L += revision_sections(a["revision"])
    if "lifecycle" in a:
        L += lifecycle_sections(a, world)
    return "\n".join(L).rstrip("\n") + "\n"


def main(argv: list[str]) -> int:
    pkg, out = argv[1], argv[2]
    text = render(pkg)
    if "--check" in argv:
        with open(out, encoding="ascii") as fh:
            if fh.read() != text:
                print(f"{out} does not match the package")
                return 1
        print(f"{out} matches")
        return 0
    with open(out, "w", encoding="ascii", newline="\n") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
