"""Gen-2 evidence continuity 01: whether the sealed Gen-2 conformance evidence still applies to a Vault revision.

``inventory`` derives, from the sealed packages, plans and pin locks, what each study depends on; ``store`` reads a
Git object store without writing to it; ``observe`` records what a revision holds at the paths the studies pin;
``evaluate`` turns an inventory and an observation into a report with separate dimensions for each study. Nothing
here compiles, runs or fetches upstream code to compare it, and nothing is a verifier, a selection or an admission.
"""

ID = "gen2-evidence-continuity-01"
SCHEMA = "walletwall.quantum-lab/gen2-evidence-continuity"
