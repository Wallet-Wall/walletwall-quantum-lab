# Security policy

The WalletWall organization security policy applies to this repository (repository
`Wallet-Wall/.github`, `SECURITY.md`), including its rule that sensitive details never go into a
public issue, pull request, discussion or comment. This file adds the rules specific to a
research laboratory.

## What this repository is

A defensive research laboratory: simulations, mathematical models and benchmarks with synthetic
inputs. It is not a WalletWall product, holds no keys or credentials, and no production service
depends on it.

## Research rules (binding on every contribution)

1. **Synthetic targets only.** No real wallet, address, key, person, organization or system is
   used as an input or a target, in code, tests, data or documents.
2. **No key recovery or exploitation.** No attempt to recover real private keys, to access any
   system without authorization, to exploit live systems, or to build surveillance tooling.
3. **Ephemeral keys.** Benchmark keys come from the operating system RNG, live only in memory,
   are zeroized on drop by the implementations, and are never written to an artifact or a log.
   Artifacts record key and signature sizes only.
4. **No untrusted deserialization.** Never load QPY files, pickles or other executable formats
   from untrusted sources (Qiskit advisories GHSA-6m2c-76ff-6vrf and GHSA-fpmr-m242-xm7x concern
   QPY decoding). Research artifacts are plain JSON, admitted by a strict parser.
5. **No sensational claims.** No statement that a cryptosystem "is broken" or "will fail by" a
   date; model outputs are always reported with their assumptions and limitations.
6. **Resource limits.** Default experiment limits (qubits, shots, iterations, wall time) protect
   shared machines; larger runs need an explicit opt-in flag.

## If research finds a real vulnerability

If an experiment suggests a genuine weakness in a standard, an implementation or a deployed
system:

1. Stop and keep the details private: no commit, issue, artifact or message that contains them.
2. Report it privately: GitHub private vulnerability reporting on this repository, or the
   private path described in the organization policy.
3. Coordinate disclosure with the affected maintainer (for example through the upstream
   project's security advisory process) before anything is published.
4. Publish only after the maintainer agrees or a standard coordinated-disclosure deadline passes,
   and only defensive detail.

## Reporting a problem with this repository

Follow the organization policy: open a minimal public issue asking for a private contact method,
without exploit detail, secrets or wallet information.

## Integrity of the evidence

Evidence packages carry SHA-512 manifests in the WWIP 0.1 format. A matching digest shows that
bytes equal the bytes that were committed to; it does not show who produced them, that they are
current, or that their scientific content is correct (`docs/EVIDENCE.md`).
