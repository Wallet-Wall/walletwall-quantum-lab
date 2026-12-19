"""Gen-2 verifier conformance 01: the ML-DSA-65 verifier the experimental Generation-2 Vault closures call.

``cases`` builds the case file from the messages the closures compute (every implementation generates the keys, signs
and gives its opinion); ``analysis`` joins those opinions with the on-chain verdicts and with the sealed battery
baseline of EVM ML-DSA conformance 01. Research only: nothing here is a verifier, a selection or an admission.
"""

ID = "gen2-verifier-conformance-01"
PARAMETER_SET = "ML-DSA-65"
