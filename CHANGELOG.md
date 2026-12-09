# Changelog (`rulediff`)

## [1.0.0-rc1] - 2026-12-08

### Added
- Native acts specification (`spec/v1.md`) with vocabulary profiles (`br-bcb-v1`, `en-core-v1`, and inline genesis profiles).
- Interpretation-layer specification (`spec/interp-layer-v1.md`) for `rp.interp-layer/1` and `rp.interp-diff/1`, integrated in `Ledger` and `rp-cli` (`rp interp`).
- ISO C99 verifier (`core-v1/c/rp_interp.h`) with RFC 3339 UTC timestamp support and 12 golden vectors (`testvectors/v1/interp_golden_v1.tsv`).
- Lean 4 proofs in `spec/proofs/RpInterpLayer.lean` (8 theorems, 0 `sorry`).
- Python standard-library conformance suite (`conformance/check.py`, `361 / 361` checks).
- CI workflow for Rust tests, `rp-vectors check`, C99 (`-DNDEBUG`), Python conformance, and Lean 4.
