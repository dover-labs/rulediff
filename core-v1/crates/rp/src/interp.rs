// SPDX-License-Identifier: Apache-2.0
//! Interpretation layers (`rp.interp-layer/1`) and signed threshold diffs (`rp.interp-diff/1`),
//! per `spec/interp-layer-v1.md`.
//!
//! - `rp.interp-layer/1` fixes `base_floor`.
//! - Chained `rp.interp-diff/1` records keep `base_floor <= thresholds <= 255` with sequence chaining and RFC 3339 UTC expiry.
//! - Expired or rejected diffs fail closed to `base_floor`.

use crate::{err, exact, field, get_str, int_str, record_id, sign_one, signers, valid_id, Res};
use envelope::digest::Id;
use envelope::json::{format_timestamp, obj, parse_timestamp, Value};
use envelope::keys::{PublicKey, SecretKey};
use std::collections::BTreeMap;

/// Fixed-point Q8 operational thresholds for a semantic gate classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateThresholds {
    pub tier_a_min_margin_q8: u8,
    pub tier_b_min_margin_q8: u8,
    pub min_confidence_q8: u8,
}

impl GateThresholds {
    pub fn validate(&self) -> Res<()> {
        if self.tier_a_min_margin_q8 < self.tier_b_min_margin_q8 {
            return err("tier_a_min_margin_q8 must be >= tier_b_min_margin_q8");
        }
        Ok(())
    }

    pub fn respects_floor(&self, floor: &GateThresholds) -> bool {
        self.tier_a_min_margin_q8 >= floor.tier_a_min_margin_q8
            && self.tier_b_min_margin_q8 >= floor.tier_b_min_margin_q8
            && self.min_confidence_q8 >= floor.min_confidence_q8
            && self.tier_a_min_margin_q8 >= self.tier_b_min_margin_q8
    }

    pub fn to_value(&self) -> Value {
        obj([
            ("tier_a_min_margin_q8", Value::from(self.tier_a_min_margin_q8.to_string())),
            ("tier_b_min_margin_q8", Value::from(self.tier_b_min_margin_q8.to_string())),
            ("min_confidence_q8", Value::from(self.min_confidence_q8.to_string())),
        ])
    }

    pub fn from_value(v: &Value) -> Res<Self> {
        exact(
            v,
            &["tier_a_min_margin_q8", "tier_b_min_margin_q8", "min_confidence_q8"],
            &[],
        )?;
        let parse_u8 = |k: &str| -> Res<u8> {
            let n = int_str(field(v, k)?).ok_or_else(|| format!("{k} must be an integer string"))?;
            u8::try_from(n).map_err(|_| format!("{k} out of Q8 range [0, 255]"))
        };
        let thr = Self {
            tier_a_min_margin_q8: parse_u8("tier_a_min_margin_q8")?,
            tier_b_min_margin_q8: parse_u8("tier_b_min_margin_q8")?,
            min_confidence_q8: parse_u8("min_confidence_q8")?,
        };
        thr.validate()?;
        Ok(thr)
    }
}

/// Immutable base interpretation layer (`rp.interp-layer/1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterpLayer {
    pub network: String,
    pub layer_id: String,
    pub classifier_id: String,
    pub base_floor: GateThresholds,
    pub record_digest: Id,
}

/// Active state of a verified interpretation layer plus its latest applied diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterpState {
    pub layer: InterpLayer,
    pub seq: u64,
    pub head_diff_id: Id,
    pub active_thresholds: GateThresholds,
    pub expires_at: Option<i64>,
}

/// Build and sign an immutable `rp.interp-layer/1` record.
pub fn build_signed_layer(
    network: &str,
    layer_id: &str,
    classifier_id: &str,
    base_floor: GateThresholds,
    issuer: &SecretKey,
) -> Res<Value> {
    if network.is_empty() {
        return err("network must be non-empty");
    }
    if !valid_id(layer_id) {
        return err("invalid layer_id");
    }
    if classifier_id.is_empty() {
        return err("classifier_id must be non-empty");
    }
    base_floor.validate()?;
    let unsigned = obj([
        ("schema", Value::from("rp.interp-layer/1")),
        ("network", Value::from(network)),
        ("layer_id", Value::from(layer_id)),
        ("classifier_id", Value::from(classifier_id)),
        ("base_floor", base_floor.to_value()),
    ]);
    Ok(sign_one(&unsigned, issuer))
}

/// Build and sign a chained `rp.interp-diff/1` threshold overlay record.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_diff(
    network: &str,
    layer_id: &str,
    seq: u64,
    prev_diff_id: &Id,
    thresholds: GateThresholds,
    expires_at: i64,
    rationale_digest: &str,
    regulator: &SecretKey,
) -> Res<Value> {
    if network.is_empty() {
        return err("network must be non-empty");
    }
    if !valid_id(layer_id) {
        return err("invalid layer_id");
    }
    if seq == 0 {
        return err("diff seq must be >= 1");
    }
    if rationale_digest.is_empty() {
        return err("rationale_digest must be non-empty");
    }
    thresholds.validate()?;
    let unsigned = obj([
        ("schema", Value::from("rp.interp-diff/1")),
        ("network", Value::from(network)),
        ("layer_id", Value::from(layer_id)),
        ("seq", Value::from(seq.to_string())),
        ("prev_diff_id", Value::from(prev_diff_id.as_str())),
        ("thresholds", thresholds.to_value()),
        ("expires_at", Value::from(format_timestamp(expires_at))),
        ("rationale_digest", Value::from(rationale_digest)),
    ]);
    Ok(sign_one(&unsigned, regulator))
}

impl InterpState {
    /// Verify a signed `rp.interp-layer/1` record on `expected_network` and initialize state.
    pub fn from_signed_layer(
        record: &Value,
        expected_network: &str,
        authorized_issuers: &BTreeMap<String, PublicKey>,
    ) -> Res<Self> {
        exact(
            record,
            &["schema", "network", "layer_id", "classifier_id", "base_floor", "sig"],
            &[],
        )?;
        if get_str(record, "schema")? != "rp.interp-layer/1" {
            return err("expected schema rp.interp-layer/1");
        }
        let network = get_str(record, "network")?;
        if network.is_empty() || network != expected_network {
            return err("layer network mismatch");
        }
        let layer_id = get_str(record, "layer_id")?;
        if !valid_id(layer_id) {
            return err("invalid layer_id");
        }
        let classifier_id = get_str(record, "classifier_id")?;
        if classifier_id.is_empty() {
            return err("classifier_id must be non-empty");
        }
        let base_floor = GateThresholds::from_value(field(record, "base_floor")?)?;
        let _verified = signers(record, authorized_issuers)?;
        let digest = record_id(record);

        Ok(Self {
            layer: InterpLayer {
                network: network.to_string(),
                layer_id: layer_id.to_string(),
                classifier_id: classifier_id.to_string(),
                base_floor,
                record_digest: digest.clone(),
            },
            seq: 0,
            head_diff_id: digest,
            active_thresholds: base_floor,
            expires_at: None,
        })
    }

    /// Verify and apply a signed `rp.interp-diff/1` overlay.
    ///
    /// Rejects wrong network, wrong layer_id, unauthorized signers, sequence replays,
    /// broken `prev_diff_id` links, invalid timestamps, invalid threshold ordering,
    /// or any attempt to relax immutable `base_floor`.
    pub fn apply_diff(
        &mut self,
        diff: &Value,
        authorized_regulators: &BTreeMap<String, PublicKey>,
    ) -> Res<Id> {
        exact(
            diff,
            &[
                "schema",
                "network",
                "layer_id",
                "seq",
                "prev_diff_id",
                "thresholds",
                "expires_at",
                "rationale_digest",
                "sig",
            ],
            &[],
        )?;
        if get_str(diff, "schema")? != "rp.interp-diff/1" {
            return err("expected schema rp.interp-diff/1");
        }
        if get_str(diff, "network")? != self.layer.network {
            return err("diff network mismatch");
        }
        if get_str(diff, "layer_id")? != self.layer.layer_id {
            return err("diff layer_id mismatch");
        }

        // Verify signature before mutating state.
        let _verified = signers(diff, authorized_regulators)?;

        let seq = int_str(field(diff, "seq")?).ok_or("seq must be an integer string")?;
        let expected_seq = self.seq.checked_add(1).ok_or("diff sequence overflow")?;
        if seq != expected_seq {
            return err(format!("expected diff seq {expected_seq}, got {seq}"));
        }

        let prev = get_str(diff, "prev_diff_id")?;
        if prev != self.head_diff_id.as_str() {
            return err("prev_diff_id does not chain from current head");
        }

        let proposed = GateThresholds::from_value(field(diff, "thresholds")?)?;
        if !proposed.respects_floor(&self.layer.base_floor) {
            return err("regulatory diff cannot weaken immutable base_floor invariants");
        }

        let expires_at = parse_timestamp(get_str(diff, "expires_at")?)
            .ok_or("expires_at must be a whole-second RFC 3339 UTC timestamp")?;
        let rationale = get_str(diff, "rationale_digest")?;
        if rationale.is_empty() {
            return err("rationale_digest must be non-empty");
        }

        let diff_id = record_id(diff);
        self.seq = seq;
        self.head_diff_id = diff_id.clone();
        self.active_thresholds = proposed;
        self.expires_at = Some(expires_at);
        Ok(diff_id)
    }

    /// Resolve effective classifier thresholds at `now_epoch` (Unix seconds).
    /// Fails closed to `base_floor` if no diff is active or the active diff has expired.
    pub fn effective_thresholds(&self, now_epoch: i64) -> GateThresholds {
        match self.expires_at {
            Some(exp) if now_epoch <= exp => self.active_thresholds,
            _ => self.layer.base_floor,
        }
    }

    /// Render the resolved status of this interpretation layer at `at` (Unix seconds).
    pub fn status_value(&self, at: i64) -> Value {
        let exp = match self.expires_at {
            Some(ts) => Value::from(format_timestamp(ts)),
            None => Value::Null,
        };
        obj([
            ("network", Value::from(self.layer.network.as_str())),
            ("layer_id", Value::from(self.layer.layer_id.as_str())),
            ("classifier_id", Value::from(self.layer.classifier_id.as_str())),
            ("seq", Value::from(self.seq.to_string())),
            ("head_diff_id", Value::from(self.head_diff_id.as_str())),
            ("at", Value::from(format_timestamp(at))),
            ("expires_at", exp),
            ("base_floor", self.layer.base_floor.to_value()),
            ("effective", self.effective_thresholds(at).to_value()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Ledger;
    use crate::sign_set;
    use envelope::digest::hex;

    const FIXTURE_NET: &str = "rp:interp-fixture";
    const FIXTURE_LAYER: &str = "fixture-gate-v1";

    fn key_map(sk: &SecretKey) -> BTreeMap<String, PublicKey> {
        let pk = sk.public();
        let mut m = BTreeMap::new();
        m.insert(pk.key_id(), pk);
        m
    }

    fn ts(s: &str) -> i64 {
        parse_timestamp(s).expect("valid RFC 3339 UTC timestamp")
    }

    #[test]
    fn interp_layer_applies_valid_diffs_and_falls_back_on_expiry() {
        let issuer = SecretKey::from_seed(&[11u8; 32]);
        let regulator = SecretKey::from_seed(&[22u8; 32]);
        let issuer_keys = key_map(&issuer);
        let reg_keys = key_map(&regulator);

        let base = GateThresholds {
            tier_a_min_margin_q8: 160,
            tier_b_min_margin_q8: 96,
            min_confidence_q8: 180,
        };
        let layer_rec =
            build_signed_layer(FIXTURE_NET, FIXTURE_LAYER, "sha256:classifier-demo", base, &issuer)
                .unwrap();
        let mut state =
            InterpState::from_signed_layer(&layer_rec, FIXTURE_NET, &issuer_keys).unwrap();
        assert_eq!(state.effective_thresholds(ts("2027-02-01T12:00:00Z")), base);

        let tight_1 = GateThresholds {
            tier_a_min_margin_q8: 192,
            tier_b_min_margin_q8: 120,
            min_confidence_q8: 200,
        };
        let exp_1 = ts("2027-02-01T13:00:00Z");
        let diff_1 = build_signed_diff(
            FIXTURE_NET,
            FIXTURE_LAYER,
            1,
            &state.head_diff_id,
            tight_1,
            exp_1,
            "sha256:rationale-1",
            &regulator,
        )
        .unwrap();
        let id_1 = state.apply_diff(&diff_1, &reg_keys).unwrap();
        assert_eq!(state.seq, 1);
        assert_eq!(state.effective_thresholds(ts("2027-02-01T12:30:00Z")), tight_1);
        assert_eq!(state.effective_thresholds(exp_1), tight_1);
        assert_eq!(state.effective_thresholds(exp_1 + 1), base);

        let tight_2 = GateThresholds {
            tier_a_min_margin_q8: 176,
            tier_b_min_margin_q8: 104,
            min_confidence_q8: 190,
        };
        let exp_2 = ts("2027-02-01T14:00:00Z");
        let diff_2 = build_signed_diff(
            FIXTURE_NET,
            FIXTURE_LAYER,
            2,
            &id_1,
            tight_2,
            exp_2,
            "sha256:rationale-2",
            &regulator,
        )
        .unwrap();
        state.apply_diff(&diff_2, &reg_keys).unwrap();
        assert_eq!(state.seq, 2);
        assert_eq!(state.effective_thresholds(ts("2027-02-01T13:30:00Z")), tight_2);
    }

    #[test]
    fn interp_layer_rejects_weakening_network_mismatch_replay_and_broken_chain() {
        let issuer = SecretKey::from_seed(&[33u8; 32]);
        let regulator = SecretKey::from_seed(&[44u8; 32]);
        let attacker = SecretKey::from_seed(&[55u8; 32]);
        let issuer_keys = key_map(&issuer);
        let reg_keys = key_map(&regulator);

        let base = GateThresholds {
            tier_a_min_margin_q8: 160,
            tier_b_min_margin_q8: 96,
            min_confidence_q8: 180,
        };
        let layer_rec =
            build_signed_layer(FIXTURE_NET, FIXTURE_LAYER, "sha256:classifier-demo", base, &issuer)
                .unwrap();
        // Wrong network fails closed.
        assert!(InterpState::from_signed_layer(&layer_rec, "rp:other-net", &issuer_keys).is_err());

        let mut state =
            InterpState::from_signed_layer(&layer_rec, FIXTURE_NET, &issuer_keys).unwrap();
        let exp = ts("2027-02-01T15:00:00Z");

        // 1. Weakening base_floor is rejected.
        let weakened = GateThresholds {
            tier_a_min_margin_q8: 159,
            tier_b_min_margin_q8: 96,
            min_confidence_q8: 180,
        };
        let bad_weak = build_signed_diff(
            FIXTURE_NET,
            FIXTURE_LAYER,
            1,
            &state.head_diff_id,
            weakened,
            exp,
            "sha256:weak",
            &regulator,
        )
        .unwrap();
        assert!(state.apply_diff(&bad_weak, &reg_keys).is_err());
        assert_eq!(state.seq, 0);

        // 2. Wrong network on diff is rejected.
        let valid_thr = GateThresholds {
            tier_a_min_margin_q8: 180,
            tier_b_min_margin_q8: 100,
            min_confidence_q8: 190,
        };
        let bad_net = build_signed_diff(
            "rp:other-net",
            FIXTURE_LAYER,
            1,
            &state.head_diff_id,
            valid_thr,
            exp,
            "sha256:badnet",
            &regulator,
        )
        .unwrap();
        assert!(state.apply_diff(&bad_net, &reg_keys).is_err());

        // 3. Unauthorized signer is rejected.
        let bad_sig = build_signed_diff(
            FIXTURE_NET,
            FIXTURE_LAYER,
            1,
            &state.head_diff_id,
            valid_thr,
            exp,
            "sha256:unauth",
            &attacker,
        )
        .unwrap();
        assert!(state.apply_diff(&bad_sig, &reg_keys).is_err());

        // 4. Non-RFC3339 expires_at is rejected.
        let bad_ts_unsigned = obj([
            ("schema", Value::from("rp.interp-diff/1")),
            ("network", Value::from(FIXTURE_NET)),
            ("layer_id", Value::from(FIXTURE_LAYER)),
            ("seq", Value::from("1")),
            ("prev_diff_id", Value::from(state.head_diff_id.as_str())),
            ("thresholds", valid_thr.to_value()),
            ("expires_at", Value::from("5000")),
            ("rationale_digest", Value::from("sha256:badts")),
        ]);
        let bad_ts = sign_one(&bad_ts_unsigned, &regulator);
        assert!(state.apply_diff(&bad_ts, &reg_keys).is_err());

        // 5. Apply valid diff 1, then verify replay (seq=1) and wrong prev_diff_id fail.
        let good_1 = build_signed_diff(
            FIXTURE_NET,
            FIXTURE_LAYER,
            1,
            &state.head_diff_id,
            valid_thr,
            exp,
            "sha256:good1",
            &regulator,
        )
        .unwrap();
        let layer_digest = state.layer.record_digest.clone();
        state.apply_diff(&good_1, &reg_keys).unwrap();
        assert!(state.apply_diff(&good_1, &reg_keys).is_err());

        let broken_prev = build_signed_diff(
            FIXTURE_NET,
            FIXTURE_LAYER,
            2,
            &layer_digest,
            valid_thr,
            exp + 3600,
            "sha256:broken",
            &regulator,
        )
        .unwrap();
        assert!(state.apply_diff(&broken_prev, &reg_keys).is_err());
    }

    #[test]
    fn interp_layer_integrates_with_ledger_apply() {
        let sk = SecretKey::from_seed(&[88u8; 32]);
        let pk_hex = hex(sk.public().raw());
        let t0 = ts("2027-02-01T12:00:00Z");
        let gen = sign_set(
            &obj([
                ("schema", Value::from("rp.genesis/1")),
                ("network", Value::from(FIXTURE_NET)),
                ("created_at", Value::from("2027-02-01T12:00:00Z")),
                ("profile", Value::from("en-core-v1")),
                (
                    "issuers",
                    Value::Arr(vec![obj([
                        ("id", Value::from("TEST-REG")),
                        ("name", Value::from("Test Regulator")),
                        ("rank", Value::from("1")),
                        ("instruments", Value::Arr(vec![Value::from("RULE")])),
                        ("keys", Value::Arr(vec![Value::from(pk_hex.as_str())])),
                        ("threshold", Value::from("1")),
                    ])]),
                ),
                ("census_sources", Value::Arr(vec![])),
            ]),
            &[&sk],
        );

        let mut ledger = Ledger::new(FIXTURE_NET);
        assert!(ledger.apply(t0, &gen).accepted);
        assert_eq!(ledger.profile.id, "en-core-v1");

        let base = GateThresholds {
            tier_a_min_margin_q8: 160,
            tier_b_min_margin_q8: 96,
            min_confidence_q8: 180,
        };
        let layer =
            build_signed_layer(FIXTURE_NET, FIXTURE_LAYER, "sha256:classifier-ledger", base, &sk)
                .unwrap();
        assert!(ledger.apply(t0 + 10, &layer).accepted);
        // Duplicate layer_id is refused.
        assert!(!ledger.apply(t0 + 11, &layer).accepted);

        let head = ledger.interp_layers[FIXTURE_LAYER].head_diff_id.clone();
        let tight = GateThresholds {
            tier_a_min_margin_q8: 192,
            tier_b_min_margin_q8: 120,
            min_confidence_q8: 200,
        };
        let diff = build_signed_diff(
            FIXTURE_NET,
            FIXTURE_LAYER,
            1,
            &head,
            tight,
            t0 + 3600,
            "sha256:rationale-ledger",
            &sk,
        )
        .unwrap();
        assert!(ledger.apply(t0 + 20, &diff).accepted);
        assert_eq!(
            ledger.interp_layers[FIXTURE_LAYER].effective_thresholds(t0 + 1800),
            tight
        );
        assert_eq!(
            ledger.interp_layers[FIXTURE_LAYER].effective_thresholds(t0 + 3601),
            base
        );
    }

    #[test]
    fn interp_cross_language_golden_vectors_match_c99_bit_exact() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testvectors/v1/interp_golden_v1.tsv");
        let text = std::fs::read_to_string(&path).expect("read interp_golden_v1.tsv");

        let issuer = SecretKey::from_seed(&[71u8; 32]);
        let regulator = SecretKey::from_seed(&[72u8; 32]);
        let issuer_keys = key_map(&issuer);
        let reg_keys = key_map(&regulator);
        let base = GateThresholds {
            tier_a_min_margin_q8: 160,
            tier_b_min_margin_q8: 96,
            min_confidence_q8: 180,
        };
        let diff1_thr = GateThresholds {
            tier_a_min_margin_q8: 192,
            tier_b_min_margin_q8: 120,
            min_confidence_q8: 200,
        };
        let layer_rec =
            build_signed_layer(FIXTURE_NET, FIXTURE_LAYER, "sha256:classifier-golden", base, &issuer)
                .unwrap();

        let mut count = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = trimmed.split('\t').collect();
            assert_eq!(f.len(), 14, "expected 14 columns in {}", f[0]);
            let id = f[0];

            let mut state =
                InterpState::from_signed_layer(&layer_rec, FIXTURE_NET, &issuer_keys).unwrap();
            let base_digest = state.layer.record_digest.clone();
            if f[9].ends_with("_AFTER_1") {
                let d1 = build_signed_diff(
                    FIXTURE_NET,
                    FIXTURE_LAYER,
                    1,
                    &state.head_diff_id,
                    diff1_thr,
                    ts("2027-02-01T13:00:00Z"),
                    "sha256:r1",
                    &regulator,
                )
                .unwrap();
                state.apply_diff(&d1, &reg_keys).unwrap();
            }

            let prev_id = if f[3] == "HEAD" {
                state.head_diff_id.clone()
            } else {
                base_digest
            };
            let proposed = GateThresholds {
                tier_a_min_margin_q8: f[4].parse().unwrap(),
                tier_b_min_margin_q8: f[5].parse().unwrap(),
                min_confidence_q8: f[6].parse().unwrap(),
            };
            let seq: u64 = f[2].parse().unwrap();
            let exp_at = ts(f[7]);
            let now_ep = ts(f[8]);

            let apply_ok = match build_signed_diff(
                FIXTURE_NET,
                f[1],
                seq,
                &prev_id,
                proposed,
                exp_at,
                "sha256:r-next",
                &regulator,
            ) {
                Ok(diff) => state.apply_diff(&diff, &reg_keys).is_ok(),
                Err(_) => false,
            };

            let expect_ok = f[9] == "OK" || f[9] == "OK_AFTER_1";
            assert_eq!(apply_ok, expect_ok, "apply result mismatch in {id}");
            assert_eq!(state.seq, f[10].parse::<u64>().unwrap(), "seq mismatch in {id}");

            let eff = state.effective_thresholds(now_ep);
            assert_eq!(eff.tier_a_min_margin_q8, f[11].parse::<u8>().unwrap(), "tier_a in {id}");
            assert_eq!(eff.tier_b_min_margin_q8, f[12].parse::<u8>().unwrap(), "tier_b in {id}");
            assert_eq!(eff.min_confidence_q8, f[13].parse::<u8>().unwrap(), "min_conf in {id}");
            count += 1;
        }
        assert_eq!(count, 12);
    }
}
