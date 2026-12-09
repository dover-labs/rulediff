# RuleDiff v1: Interpretation Layers

Status: `v1.0.0-rc1`. Reference code: `core-v1/crates/rp/src/interp.rs` and `core-v1/c/rp_interp.h`. Formal proofs: `spec/proofs/RpInterpLayer.lean`. Vectors: `testvectors/v1/interp_golden_v1.tsv`.

This specification defines `rp.interp-layer/1` and `rp.interp-diff/1`. Both record types follow wire, canonical JSON, digest, signature, timestamp, and closed-schema rules in `spec/v1.md` sec. 2.

## 1. Purpose and Invariants

An interpretation layer separates an immutable threshold floor from time-bounded operational threshold adjustments.

1. **Immutable floor.** `rp.interp-layer/1` fixes `base_floor`. No `rp.interp-diff/1` record may lower any threshold below `base_floor`.
2. **Chained diffs.** Each `rp.interp-diff/1` increments `seq` by 1 and cites the previous record digest in `prev_diff_id`.
3. **Fail-closed expiry.** Effective threshold resolution returns `base_floor` when no diff is active or when the active diff expires.
4. **Atomic rejection.** A rejected diff does not mutate layer state.

## 2. Threshold Object

```
gate_thresholds {
  tier_a_min_margin_q8: <integer string 0..255>,
  tier_b_min_margin_q8: <integer string 0..255>,
  min_confidence_q8:    <integer string 0..255>
}
```

Closed schema. All three members are decimal integer strings without leading zeros in the range `0..=255`.

- **Well-formed:** `tier_b_min_margin_q8 <= tier_a_min_margin_q8 <= 255` and `min_confidence_q8 <= 255`.
- **Respects floor:** `proposed` respects `floor` if and only if:
  - `proposed.tier_a_min_margin_q8 >= floor.tier_a_min_margin_q8`
  - `proposed.tier_b_min_margin_q8 >= floor.tier_b_min_margin_q8`
  - `proposed.min_confidence_q8 >= floor.min_confidence_q8`
  - `proposed` is well-formed.

## 3. Records

### 3.1 Base Layer (`rp.interp-layer/1`)

```
rp.interp-layer/1 {
  schema: "rp.interp-layer/1",
  network: <string>,
  layer_id: <object id>,
  classifier_id: <string>,
  base_floor: <gate_thresholds>,
  sig: { alg: "ed25519", key_id, value }
}
```

Validation rules:
- Enforce a closed schema. Reject unknown or missing members.
- Require a non-empty `network` that matches the ledger or verifier network.
- Require `layer_id` to match `[a-z0-9][a-z0-9_.-]{0,63}` and stay unique in a ledger.
- Require a non-empty `classifier_id` string.
- Require a well-formed `base_floor`.
- Verify `sig` with strict Ed25519 (`spec/v1.md` sec. 2) against an authorized issuer key over `record_id = digest("rp", 1, "interp-layer", unsigned)`.

Initial state on accept:
- `seq = 0`
- `head_diff_id = record_id`
- `active_thresholds = base_floor`
- `expires_at = null`

### 3.2 Threshold Diff (`rp.interp-diff/1`)

```
rp.interp-diff/1 {
  schema: "rp.interp-diff/1",
  network: <string>,
  layer_id: <object id>,
  seq: <integer string>,
  prev_diff_id: <sha256 record id>,
  thresholds: <gate_thresholds>,
  expires_at: <RFC 3339 UTC timestamp>,
  rationale_digest: <string>,
  sig: { alg: "ed25519", key_id, value }
}
```

Check all rules before state mutation:
1. Enforce a closed schema. Reject unknown or missing members.
2. Require `network == state.network`.
3. Require `layer_id == state.layer_id`.
4. Verify `sig` with strict Ed25519 against an authorized key over `record_id = digest("rp", 1, "interp-diff", unsigned)`.
5. Require `seq == state.seq + 1`. Reject if `state.seq == 2^64 - 1`.
6. Require `prev_diff_id == state.head_diff_id`.
7. Require `thresholds` to be well-formed and respect `state.base_floor`.
8. Require `expires_at` to be a whole-second RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
9. Require a non-empty `rationale_digest` string.

State transition on accept:
- `state.seq = diff.seq`
- `state.head_diff_id = record_id`
- `state.active_thresholds = diff.thresholds`
- `state.expires_at = diff.expires_at`

## 4. Effective Threshold Resolution

Evaluate `state` at query timestamp `now` (whole-second RFC 3339 UTC):

- If `state.expires_at` is present and `now <= state.expires_at`, return `state.active_thresholds`.
- Otherwise, return `state.base_floor`.

## 5. Ledger and CLI Integration

- Inside a `Ledger` (`spec/v1.md` sec. 5.1), `rp.interp-layer/1` and `rp.interp-diff/1` require prior genesis. Both accept signatures from any current genesis issuer key.
- Run `rp interp <ledger.json> <layer_id> <time>` to query resolved thresholds.
- All vectors in `testvectors/v1/interp_golden_v1.tsv` use synthetic IDs (`network = "rp:interp-fixture"`, `layer_id = "fixture-gate-v1"`).

## 6. Formal Proofs

`spec/proofs/RpInterpLayer.lean` proves 8 theorems (0 `sorry`):
- `checkRespectsFloor_sound`
- `applyDiff_preserves_invariants`
- `applyChain_preserves_invariants`
- `applyDiff_rejects_network_mismatch`
- `applyDiff_rejects_weakening_tierA`
- `applyDiff_rejects_replay`
- `resolveEffective_expired_falls_back_to_base`
- `resolveEffective_always_respects_floor`
