# RuleDiff

RuleDiff encodes legal and regulatory acts as signed diffs. Verifiers compute the rule body, semantic diffs, impact names, oracle answers, and threshold overlays from the ledger.

RuleDiff builds on [Envelope](https://github.com/dover-labs/envelope). The wire namespace is `rp` (`v1.0.0-rc1`).

## Layout

| Path | Contents |
| :--- | :--- |
| `spec/v1.md` | Native acts format, vocabulary profiles (`br-bcb-v1`, `en-core-v1`, inline), checks C1-C11, derived views, and oracle |
| `spec/interp-layer-v1.md` | Floor-preserving interpretation layers (`rp.interp-layer/1`) and threshold diffs (`rp.interp-diff/1`) |
| `spec/proofs/RpInterpLayer.lean` | 8 Lean 4 proofs for interpretation diffs (0 `sorry`) |
| `core-v1/crates/` | Rust reference crates (`rp`, `rp-cli`, `rp-vectors`) |
| `core-v1/c/` | ISO C99 `rp.interp-layer/1` verifier (`rp_interp.h`) and tests |
| `testvectors/v1/` | 9 ledger vectors (`01-timeline.json` to `09-direction.json`) and 12 interpretation golden vectors (`interp_golden_v1.tsv`) |
| `conformance/` | Python standard-library checkers for `spec/v1.md` and `spec/interp-layer-v1.md` (`361 / 361` checks) |

## Verification

Run these commands from the repository root:

```bash
cd core-v1 && cargo test --release
cargo run --release -p rp-vectors -- check ../testvectors/v1
cc -std=c99 -O3 -Wall -Wextra -Werror -DNDEBUG -Ic c/test_rp_interp.c -o /tmp/test_rp_interp && /tmp/test_rp_interp ../testvectors/v1/interp_golden_v1.tsv
cd .. && python3 conformance/check.py
lean spec/proofs/RpInterpLayer.lean
```

## Boundaries

- A native act proves what an issuer signed and when. It does not prove compliance with norms outside the ledger.
- Impact weights follow a published structural rule. They do not measure real economic cost.
- All issuers, acts, and interpretation fixtures in `testvectors/v1/` are synthetic.
- No audit covers the reference code unless `CHANGELOG.md` lists a signed audit report.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
