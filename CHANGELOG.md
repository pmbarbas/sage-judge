# Changelog

## 0.2.0 — experimental release

- Separate, opt-in bounded relational formal reasoning: supported, refuted, unknown, inconsistent or withheld conclusions.
- Independently checked satisfying assignments and refutation certificates; verification needs no solver.
- Pure-Python default; optional user-supplied pinned native Z3 witness provider, with local bounded refutation and explicit resource holds.
- Request-file evaluation and saved-record verification against caller-retained expected inputs.
- Preserved signed evidence admission, coverage and adjudication API; execution authority remains NONE.
- No automatic semantic mapping, new model dependency, or claim of real-world semantic accuracy or superiority.

## 0.1.0 — experimental release

- Bounded finite signed-Horn reasoning with four proof postures and independent proof-witness checking.
- Source-bound reviewed premise admission and model-independent dependency coverage.
- Advisory review on unresolved coverage or model abstention; no execution authority.
- Fail-closed refusal of reachable dependencies beyond the qualified argument scope.
- Replayable decision records, offline API/CLI, synthetic examples and reproducible standalone tests.
- Curated release documentation and distribution identity. No natural-language semantic parser or scientific superiority claim.

Distributed under the MIT licence; see LICENSE.
