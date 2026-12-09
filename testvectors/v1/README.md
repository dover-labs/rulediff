# RuleDiff v1 Test Vectors

`core-v1/crates/rp-vectors` generates the ledger vector suite. Run `rp-vectors write <dir>` to write files. Run `rp-vectors check <dir>` to verify byte-for-byte parity.

All issuers (`TEST-CN`, `TEST-BCB`, `TEST-CVM`), acts, and interpretation fixtures (`rp:interp-fixture`, `fixture-gate-v1`) are synthetic. Keys derive from `sha256("rp-vectors/<name>")` and appear in `keys.json`.

## Ledger Suite (`ledgers/`)

Each ledger file uses this schema:

```
{ about, network, entries: [{ time, record, note? }],
  expect: { entries: [{ accepted, findings?, outputs }],
            snapshots: [{ at, snapshot }], diffs: [{ from, to, changes }],
            queries: [{ query, answer }] } }
```

Replay `entries` in order and reproduce every member of `expect`. A refused entry carries `reason`.

`findings` appears for every act that reaches checks and is empty when clean. `findings` is absent for other records and pre-check refusals (`spec/v1.md` sec. 5.3). `outputs` holds the `rp.report/1` of an accepted act. A refused oracle query returns `{ refused: <reason> }`.

Body findings, C11, and pending weakenings carry `ref`. `detail`, `reason`, and oracle refusal strings are free text. Conformance checks verify `code`, `path`, and `ref`.

| File | Coverage |
| :--- | :--- |
| `01-timeline.json` | Founding law, entrenchment, censuses, proposals, amendments, higher-rank takeover, snapshots, diffs with causes, and oracle queries |
| `02-checks.json` | Checks C1-C11, dual-condition failures, protected exceptions, override rings, pending weakenings, cascades, key rotation, and pre-check refusals |
| `03-hierarchy.json` | Genesis refusals, nested protected terms, board entrenchment, higher-rank takeover and release, override ranks, and oracle set-aside queries |
| `04-views.json` | Impact order, `br-bcb-v1` verbs, reach diffs, and boolean oracle queries |
| `05-coverage.json` | Peer non-binding protection, higher-act lapses, ended protections, override rings, finding order by `ref`, and lapsed-act snapshots |
| `06-peers.json` | Same-rank peers over a lower issuer, protected-object takeover refusals, backdated delays, recorded class tracking, and pending C11 races |
| `07-lapses.json` | Ordinary exceptions on new classes, pending C11 chains, peer race order, cascade lapses, and lapsed acts out of race timelines |
| `08-signatures.json` | Strict Curve25519 checks: small-order keys, non-canonical encodings, `S + L` malleability, non-zero base64 padding bits, and cofactored signatures |
| `09-direction.json` | Entrenchment `guards` (`loosening` and `any`), directional parameter moves, pending guard transitions, and guard diffs |

## Interpretation Golden Vectors (`interp_golden_v1.tsv`)

12 test cases verify `spec/interp-layer-v1.md` across Rust (`core-v1/crates/rp/src/interp.rs`), ISO C99 (`core-v1/c/test_rp_interp.c`), and Python (`conformance/check_interp.py`). All timestamps use RFC 3339 UTC.

`core-v1/crates/rp/tests/vectors.rs` replays `ledgers/` from disk. The `rp` CLI reads them directly as ledger files.
