# Interpretation R2: QL foundation 01 (amends R1)

**Version R2, 2026-12-05.** R2 replaces one paragraph of interpretation R1: "Code-distance
rounding, resolved" in section 3. Every other statement of R1 stands. The evidence is unchanged:
R2 adds no evidence package and changes no number. The change is recorded as C-010 in
`research/CORRECTIONS.md`.

## Replacement for R1, section 3, "Code-distance rounding, resolved"

**Code-distance rounding: what is verified and what is assumed.** Model 0.1 (the sealed artifact)
selected the distance with the estimator's closed-form formula in floating point, which can move by
one odd step at an exact boundary. Model 0.2 selects the smallest odd distance whose computed error
rate is at most the required rate times (1 - 1e-9).

*Verified, on the inputs tested.* Exact rational arithmetic over the decimal parameters shows that
all 18 sealed model 0.1 rows meet their budget exactly and are the exact minimum, so the published
numbers are unaffected; that model 0.2 reproduces the same 18 distances (artifact
`d53cf7f34a06ca34b18067072949c1ca18e34df51a1b5f379ac665a4367d56068fbf898be38e92a1a3543deed00b4aa1006c6113e6fca227324935cd41e29ba6`);
and that on 39 constructed exact and near-boundary budgets model 0.2 selected no distance that
violates the budget (at an exact boundary it is conservative by one odd step). This is empirical
coverage of those inputs. It says nothing about inputs that were not tested.

*Argued, not proven.* That no other input can make the guarded rule select a budget-violating
distance rests on an error argument. To first order, a selected distance meets its budget whenever
the relative errors of the computed error rate, the computed required rate and the guard product
together stay below the margin 1e-9. Each IEEE 754 binary64 operation used here is correctly
rounded (relative error at most 2^-53), but the error rate is evaluated with Rust's `f64::powi`,
for which the Rust documentation gives no precision guarantee. If `powi` behaves like repeated
multiplication, the combined relative error is at most about 111 x 2^-53, about 1.2e-14, for the
exponents used here (at most 26): roughly five orders of magnitude below the margin. (R1 said six;
five is the defensible figure.) The argument depends on that assumption about the platform's power
function, holds to first order only and was not machine-checked. It is an engineering argument,
not a proof.

How to make it a guarantee is recorded as R-13 in `docs/ROADMAP.md`.
