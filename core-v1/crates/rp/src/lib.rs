// SPDX-License-Identifier: Apache-2.0
//! RuleDiff v1 reference core: native acts (spec `../../spec/v1.md`) and interpretation layers
//! (`../../spec/interp-layer-v1.md`).
//!
//! An act is a signed list of operations on the body of rules in force. Derived outputs are
//! pure functions of the ledger:
//! - [`model`]: closed-schema checks of objects, predicates, operations, and vocabulary profiles
//! - [`body`]: consolidated rule body, act application, and checks C4-C10
//! - [`ledger`]: genesis, issuer keys, census, acts, interpretation layers, and timeline (C1-C3, C8, C11)
//! - [`views`]: semantic diff, verbs, impact names, snapshots, and the oracle
//! - [`interp`]: floor-preserving interpretation layers (`rp.interp-layer/1`) and diffs (`rp.interp-diff/1`)

pub mod body;
pub mod interp;
pub mod ledger;
pub mod model;
pub mod views;

use envelope::container::{parse_subject, Subject};
use envelope::digest::{Domain, Id};
use envelope::json::Value;
use envelope::keys::{PublicKey, SecretKey};
use envelope::profile::{Container, HookResult, Profile};
use std::collections::BTreeMap;

pub type Res<T> = Result<T, String>;

pub(crate) fn err<T>(m: impl Into<String>) -> Res<T> {
    Err(m.into())
}

/// The domain `rp/v1/` (spec sec. 2).
pub fn domain() -> Domain {
    Domain::new("rp", 1).expect("valid namespace")
}

/// `digest("rp", 1, kind, value)`.
pub fn d(kind: &str, v: &Value) -> Id {
    domain().digest(kind, v).expect("canonical value and valid kind")
}

/// A finding of the drafting checks (spec sec. 5.2). `refers` names the other object a body
/// finding is about, as `<kind>:<id>`; with `code` and `path` it identifies the finding
/// regardless of `detail` wording.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub code: String,
    pub path: String,
    pub refers: Option<String>,
    pub detail: String,
}

impl Finding {
    pub fn new(code: &str, path: impl Into<String>, detail: impl Into<String>) -> Self {
        Finding { code: code.into(), path: path.into(), refers: None, detail: detail.into() }
    }
    pub fn refer(mut self, r: impl Into<String>) -> Self {
        self.refers = Some(r.into());
        self
    }
    /// The finding's identity: code, path and reference (spec sec. 5.2).
    pub fn key(&self) -> (&str, &str, Option<&str>) {
        (&self.code, &self.path, self.refers.as_deref())
    }
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            ("code", Value::from(self.code.as_str())),
            ("path", Value::from(self.path.as_str())),
            ("detail", Value::from(self.detail.as_str())),
        ];
        if let Some(r) = &self.refers {
            m.push(("ref", Value::from(r.as_str())));
        }
        envelope::json::obj(m)
    }
}

// Records and signatures

/// The Envelope profile for `rp.*/1` records with `sig` and `sig_set`.
pub struct RpProfile;

impl Profile for RpProfile {
    fn domain(&self) -> Domain {
        domain()
    }
    fn container(&self, schema: &str) -> Option<Container> {
        schema
            .strip_prefix("rp.")
            .and_then(|s| s.strip_suffix("/1"))
            .is_some_and(|k| !k.is_empty())
            .then(Container::record)
    }
    fn check_structure(&self, _s: &str, _v: &Value) -> HookResult {
        HookResult::Pass
    }
    fn committed_record_id(&self, _r: &Value) -> Result<Id, String> {
        Err("no bundles".into())
    }
    fn check_records(&self, _b: &Value, _r: &[Value], _p: Option<&Value>) -> HookResult {
        HookResult::Pass
    }
}

/// The kind of a record schema: `rp.act/1` -> `act`.
pub fn kind_of(schema: &str) -> &str {
    schema.strip_prefix("rp.").and_then(|s| s.strip_suffix("/1")).unwrap_or(schema)
}

/// A record's id: the digest of the record without `sig` or `sig_set` (spec sec. 2).
pub fn record_id(v: &Value) -> Id {
    let schema = v.get("schema").and_then(Value::as_str).unwrap_or("");
    d(kind_of(schema), &envelope::container::unsigned_record(v, "sig", "sig_set"))
}

/// Sign a record with several keys (`sig_set`).
pub fn sign_set(unsigned: &Value, keys: &[&SecretKey]) -> Value {
    let id = record_id(unsigned);
    let mut v = envelope::container::unsigned_record(unsigned, "sig", "sig_set");
    let sigs = keys
        .iter()
        .map(|k| k.sign_id(&domain(), envelope::keys::DOMAIN_SIG, &id).to_value())
        .collect();
    v.as_obj_mut().unwrap().insert("sig_set".into(), Value::Arr(sigs));
    v
}

/// Sign a record with one key (`sig`).
pub fn sign_one(unsigned: &Value, key: &SecretKey) -> Value {
    let id = record_id(unsigned);
    let mut v = envelope::container::unsigned_record(unsigned, "sig", "sig_set");
    v.as_obj_mut().unwrap().insert(
        "sig".into(),
        key.sign_id(&domain(), envelope::keys::DOMAIN_SIG, &id).to_value(),
    );
    v
}

/// Verify every signature of a record against `keys` (key id -> key) and return the
/// signers. An unknown key, a failing signature, or a repeated signer fails.
pub fn signers(v: &Value, keys: &BTreeMap<String, PublicKey>) -> Res<Vec<String>> {
    let subj = parse_subject(&RpProfile, v).map_err(|(_, e)| e.0)?;
    let Subject::Record { id, sigs, .. } = subj else { return err("not a record") };
    if sigs.is_empty() {
        return err("the record is unsigned");
    }
    let mut out = Vec::new();
    for s in &sigs {
        let pk = keys
            .get(&s.key_id)
            .ok_or_else(|| format!("key {} is not one this record may be signed by", s.key_id))?;
        if !s.verify(pk, &domain(), envelope::keys::DOMAIN_SIG, &id) {
            return err("a signature fails");
        }
        if out.contains(&s.key_id) {
            return err("a key signed twice");
        }
        out.push(s.key_id.clone());
    }
    Ok(out)
}

// Value helpers

pub(crate) fn field<'a>(v: &'a Value, k: &str) -> Res<&'a Value> {
    v.get(k).ok_or_else(|| format!("missing member {k}"))
}

pub(crate) fn get_str<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    field(v, k)?.as_str().ok_or_else(|| format!("{k} must be a string"))
}

pub(crate) fn get_arr<'a>(v: &'a Value, k: &str) -> Res<&'a [Value]> {
    field(v, k)?.as_arr().map(|a| a.as_slice()).ok_or_else(|| format!("{k} must be an array"))
}

/// Closed schemas (spec sec. 2): every member is known; optional members may be absent.
pub(crate) fn exact(v: &Value, required: &[&str], optional: &[&str]) -> Res<()> {
    let o = v.as_obj().ok_or("must be an object")?;
    for k in o.keys() {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return err(format!("unknown member {k}"));
        }
    }
    for k in required {
        if !o.contains_key(*k) {
            return err(format!("missing member {k}"));
        }
    }
    Ok(())
}

/// An integer string below 2^64, without leading zeros (spec sec. 2).
pub fn int_str(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Object ids: `[a-z0-9][a-z0-9_.-]{0,63}` (spec sec. 2).
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && (s.as_bytes()[0].is_ascii_lowercase() || s.as_bytes()[0].is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.' || b == b'-')
}

/// Mandatory limitation statements (spec sec. 8), verbatim.
pub const LIMITATIONS: [&str; 3] = [
    "A native act proves what its issuer signed and when, not that the act is lawful under a higher norm the ledger does not hold.",
    "Impact names and weights follow a published rule; they measure structure and census counts, not the act's real cost or effect.",
    "The oracle answers what the signed rules say; a principle-tier obligation still needs a reading, which is an interpretation, not the rule.",
];
