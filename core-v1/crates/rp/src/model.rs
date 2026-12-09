// SPDX-License-Identifier: Apache-2.0
//! Closed-schema checks of objects, predicates, operations, and vocabulary profiles (spec sec. 3, sec. 4.3, sec. 6.2-6.4).
//! A failure here is a `schema` finding on the operation that carries the object.

use crate::{err, exact, field, get_arr, get_str, int_str, valid_id, Res};
use envelope::json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const TERM_KINDS: [&str; 4] = ["action", "activity", "attribute", "concept"];
pub const PARAM_KINDS: [&str; 5] = ["amount", "count", "days", "ratio_bp", "set"];
pub const OBLIGATION_KINDS: [&str; 7] = [
    "must_do",
    "must_not",
    "must_obtain",
    "must_keep",
    "must_report",
    "must_disclose",
    "must_implement",
];
pub const TIERS: [&str; 3] = ["executable", "parameterized", "principle"];
pub const EVIDENCE: [&str; 5] = ["filing", "log", "control", "attestation", "record"];
pub const OPS: [&str; 10] = [
    "put_term",
    "revoke_term",
    "put_class",
    "revoke_class",
    "put_parameter",
    "revoke_parameter",
    "put_obligation",
    "revoke_obligation",
    "entrench",
    "disentrench",
];
pub const COMPARATORS: [&str; 6] = ["<", "<=", ">", ">=", "==", "!="];

/// Default Brazilian financial-regulator profile (`br-bcb-v1`) impact domains (spec sec. 6.3).
pub const BR_BCB_V1_DOMAINS: [(&str, &str); 12] = [
    ("autorizacao", "AUTORIZAÇÃO"),
    ("capital", "CAPITAL E RESERVAS"),
    ("pld_ft", "PLD-FT"),
    ("reporte", "REPORTE REGULATÓRIO"),
    ("governanca", "GOVERNANÇA E PESSOAS"),
    ("custodia", "CUSTÓDIA E SEGREGAÇÃO"),
    ("tributacao", "TRIBUTAÇÃO"),
    ("protecao_cliente", "PROTEÇÃO AO CLIENTE"),
    ("privacidade", "PRIVACIDADE E DADOS"),
    ("seguranca", "SEGURANÇA E TECNOLOGIA"),
    ("sancoes", "SANÇÕES E PENALIDADES"),
    ("prazos", "PRAZOS"),
];

/// English core profile (`en-core-v1`) impact domains (spec sec. 6.3).
pub const EN_CORE_V1_DOMAINS: [(&str, &str); 12] = [
    ("licensing", "LICENSING"),
    ("capital", "CAPITAL AND RESERVES"),
    ("aml_cft", "AML-CFT"),
    ("reporting", "REGULATORY REPORTING"),
    ("governance", "GOVERNANCE"),
    ("custody", "CUSTODY AND SEGREGATION"),
    ("taxation", "TAXATION"),
    ("consumer_protection", "CONSUMER PROTECTION"),
    ("privacy", "PRIVACY AND DATA"),
    ("security", "SECURITY AND TECHNOLOGY"),
    ("sanctions", "SANCTIONS AND PENALTIES"),
    ("deadlines", "DEADLINES"),
];

/// Wire verbs and fallback impact labels for a vocabulary profile (spec sec. 6.2, sec. 6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerbTable {
    pub forbid: String,
    pub require: String,
    pub revoke: String,
    pub condition: String,
    pub set: String,
    pub extend_deadline: String,
    pub shorten_deadline: String,
    pub raise: String,
    pub lower: String,
    pub widen_set: String,
    pub structural: String,
    pub editorial: String,
}

impl VerbTable {
    pub fn br_bcb_v1() -> Self {
        Self {
            forbid: "VEDA".into(),
            require: "EXIGE".into(),
            revoke: "REVOGA".into(),
            condition: "CONDICIONA".into(),
            set: "FIXA".into(),
            extend_deadline: "PRORROGA".into(),
            shorten_deadline: "ANTECIPA".into(),
            raise: "ELEVA".into(),
            lower: "REDUZ".into(),
            widen_set: "AMPLIA".into(),
            structural: "ESTRUTURAL".into(),
            editorial: "EDITORIAL".into(),
        }
    }

    pub fn en_core_v1() -> Self {
        Self {
            forbid: "PROHIBITS".into(),
            require: "REQUIRES".into(),
            revoke: "REVOKES".into(),
            condition: "CONDITIONS".into(),
            set: "SETS".into(),
            extend_deadline: "EXTENDS".into(),
            shorten_deadline: "ADVANCES".into(),
            raise: "RAISES".into(),
            lower: "LOWERS".into(),
            widen_set: "WIDENS".into(),
            structural: "STRUCTURAL".into(),
            editorial: "EDITORIAL".into(),
        }
    }

    pub fn from_value(v: &Value) -> Res<Self> {
        exact(
            v,
            &[
                "forbid",
                "require",
                "revoke",
                "condition",
                "set",
                "extend_deadline",
                "shorten_deadline",
                "raise",
                "lower",
                "widen_set",
                "structural",
                "editorial",
            ],
            &[],
        )?;
        let req = |k: &str| -> Res<String> {
            let s = get_str(v, k)?;
            if s.is_empty() {
                return err(format!("verbs.{k} must be non-empty"));
            }
            Ok(s.to_string())
        };
        Ok(Self {
            forbid: req("forbid")?,
            require: req("require")?,
            revoke: req("revoke")?,
            condition: req("condition")?,
            set: req("set")?,
            extend_deadline: req("extend_deadline")?,
            shorten_deadline: req("shorten_deadline")?,
            raise: req("raise")?,
            lower: req("lower")?,
            widen_set: req("widen_set")?,
            structural: req("structural")?,
            editorial: req("editorial")?,
        })
    }
}

/// Vocabulary profile that maps impact domains and wire verbs (spec sec. 6.2-6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VocabularyProfile {
    pub id: String,
    pub domains: BTreeMap<String, String>,
    pub verbs: VerbTable,
}

impl Default for VocabularyProfile {
    fn default() -> Self {
        Self::br_bcb_v1()
    }
}

impl VocabularyProfile {
    /// Named profile `br-bcb-v1` (Brazilian financial-regulator vocabulary; default when omitted in genesis).
    pub fn br_bcb_v1() -> Self {
        Self {
            id: "br-bcb-v1".into(),
            domains: BR_BCB_V1_DOMAINS
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            verbs: VerbTable::br_bcb_v1(),
        }
    }

    /// Named profile `en-core-v1` (domain-neutral English regulatory vocabulary).
    pub fn en_core_v1() -> Self {
        Self {
            id: "en-core-v1".into(),
            domains: EN_CORE_V1_DOMAINS
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            verbs: VerbTable::en_core_v1(),
        }
    }

    /// Parse a genesis `profile` value: a built-in profile name or an inline closed-schema profile object.
    pub fn from_value(v: &Value) -> Res<Self> {
        if let Some(name) = v.as_str() {
            return match name {
                "br-bcb-v1" => Ok(Self::br_bcb_v1()),
                "en-core-v1" => Ok(Self::en_core_v1()),
                _ => err(format!("unknown vocabulary profile {name:?}")),
            };
        }
        exact(v, &["id", "domains", "verbs"], &[])?;
        let id = get_str(v, "id")?;
        if !valid_id(id) {
            return err(format!("profile id {id:?} is not a valid id"));
        }
        let dom_obj = field(v, "domains")?
            .as_obj()
            .ok_or("profile.domains must be an object")?;
        if dom_obj.is_empty() {
            return err("profile.domains must not be empty");
        }
        let mut domains = BTreeMap::new();
        for (k, dv) in dom_obj {
            if !valid_id(k) {
                return err(format!("domain id {k:?} is not a valid id"));
            }
            let disp = dv
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("domain {k:?} display name must be a non-empty string"))?;
            domains.insert(k.clone(), disp.to_string());
        }
        let verbs = VerbTable::from_value(field(v, "verbs")?)?;
        Ok(Self { id: id.to_string(), domains, verbs })
    }

    pub fn has_domain(&self, id: &str) -> bool {
        self.domains.contains_key(id)
    }

    pub fn domain_display(&self, id: &str) -> &str {
        self.domains.get(id).map(String::as_str).unwrap_or("?")
    }
}

/// Display name for a domain under the default `br-bcb-v1` profile.
pub fn domain_display(id: &str) -> &'static str {
    BR_BCB_V1_DOMAINS.iter().find(|d| d.0 == id).map(|d| d.1).unwrap_or("?")
}

/// The four object kinds, in the order the spec lists them (sec. 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Term,
    Class,
    Parameter,
    Obligation,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Term, Kind::Class, Kind::Parameter, Kind::Obligation];
    pub fn name(self) -> &'static str {
        match self {
            Kind::Term => "term",
            Kind::Class => "class",
            Kind::Parameter => "parameter",
            Kind::Obligation => "obligation",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == s)
    }
}

fn one_of(v: &Value, k: &str, set: &[&str]) -> Res<()> {
    let s = get_str(v, k)?;
    if !set.contains(&s) {
        return err(format!("{k} {s:?} is not one of {}", set.join(", ")));
    }
    Ok(())
}

fn id_member(v: &Value, k: &str) -> Res<String> {
    let s = get_str(v, k)?;
    if !valid_id(s) {
        return err(format!("{k} {s:?} is not a valid id"));
    }
    Ok(s.to_string())
}

pub fn check_term(v: &Value) -> Res<()> {
    exact(v, &["id", "kind", "label", "text"], &["unit"])?;
    id_member(v, "id")?;
    one_of(v, "kind", &TERM_KINDS)?;
    get_str(v, "label")?;
    get_str(v, "text")?;
    let attr = get_str(v, "kind")? == "attribute";
    match (attr, v.get("unit")) {
        (true, Some(u)) if u.as_str().is_some_and(|s| !s.is_empty()) => Ok(()),
        (true, _) => err("an attribute has a unit"),
        (false, None) => Ok(()),
        (false, Some(_)) => err("only an attribute has a unit"),
    }
}

pub fn check_class(v: &Value) -> Res<()> {
    exact(v, &["id", "label", "text"], &["parent"])?;
    id_member(v, "id")?;
    get_str(v, "label")?;
    get_str(v, "text")?;
    if v.get("parent").is_some() {
        id_member(v, "parent")?;
    }
    Ok(())
}

/// A parameter's shape under `profile`. Whether its value fits its kind is C10, checked in the body.
pub fn check_parameter_with_profile(v: &Value, profile: &VocabularyProfile) -> Res<()> {
    exact(v, &["id", "kind", "unit", "value", "domain", "text"], &[])?;
    id_member(v, "id")?;
    one_of(v, "kind", &PARAM_KINDS)?;
    get_str(v, "unit")?;
    get_str(v, "text")?;
    let d = get_str(v, "domain")?;
    if !profile.has_domain(d) {
        return err(format!("domain {d:?} is not an impact domain"));
    }
    field(v, "value")?;
    Ok(())
}

/// A parameter's shape under the default `br-bcb-v1` profile.
pub fn check_parameter(v: &Value) -> Res<()> {
    check_parameter_with_profile(v, &VocabularyProfile::br_bcb_v1())
}

/// C10: does a parameter's value fit its kind?
pub fn value_fits(kind: &str, value: &Value) -> bool {
    if kind == "set" {
        let Some(a) = value.as_arr() else { return false };
        let strs: Option<Vec<&str>> = a.iter().map(Value::as_str).collect();
        return strs.is_some_and(|s| s.windows(2).all(|w| w[0] < w[1]));
    }
    int_str(value).is_some()
}

pub fn numeric(kind: &str) -> bool {
    matches!(kind, "amount" | "count" | "days" | "ratio_bp")
}

pub fn check_pred(p: &Value) -> Res<()> {
    if p.as_str() == Some("always") {
        return Ok(());
    }
    let o = p.as_obj().ok_or("a predicate is \"always\" or an object")?;
    if o.contains_key("all") || o.contains_key("any") {
        let key = if o.contains_key("all") { "all" } else { "any" };
        exact(p, &[key], &[])?;
        let members = get_arr(p, key)?;
        if members.is_empty() {
            return err(format!("{key} has at least one member"));
        }
        return members.iter().try_for_each(check_pred);
    }
    if o.contains_key("not") {
        exact(p, &["not"], &[])?;
        return check_pred(field(p, "not")?);
    }
    if o.contains_key("activity") {
        exact(p, &["activity"], &[])?;
        id_member(p, "activity")?;
        return Ok(());
    }
    if o.contains_key("attr") {
        if o.contains_key("param") {
            exact(p, &["attr", "op", "param"], &[])?;
            id_member(p, "param")?;
        } else {
            exact(p, &["attr", "op", "value"], &[])?;
            int_str(field(p, "value")?).ok_or("value is an integer string")?;
        }
        id_member(p, "attr")?;
        one_of(p, "op", &COMPARATORS)?;
        return Ok(());
    }
    err("unknown predicate")
}

/// References a predicate makes: (attributes, activities, parameters).
pub fn pred_refs(p: &Value, out: &mut (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>)) {
    let Some(o) = p.as_obj() else { return };
    for key in ["all", "any"] {
        if let Some(a) = o.get(key).and_then(Value::as_arr) {
            a.iter().for_each(|x| pred_refs(x, out));
        }
    }
    if let Some(x) = o.get("not") {
        pred_refs(x, out);
    }
    if let Some(a) = o.get("activity").and_then(Value::as_str) {
        out.1.insert(a.into());
    }
    if let Some(a) = o.get("attr").and_then(Value::as_str) {
        out.0.insert(a.into());
    }
    if let Some(a) = o.get("param").and_then(Value::as_str) {
        out.2.insert(a.into());
    }
}

pub fn check_obligation_with_profile(v: &Value, profile: &VocabularyProfile) -> Res<()> {
    exact(
        v,
        &["id", "kind", "action", "subject", "applies_if", "tier", "domain", "evidence", "text"],
        &["deadline", "choice", "overrides"],
    )?;
    id_member(v, "id")?;
    one_of(v, "kind", &OBLIGATION_KINDS)?;
    id_member(v, "action")?;
    id_member(v, "subject")?;
    check_pred(field(v, "applies_if")?)?;
    one_of(v, "tier", &TIERS)?;
    let d = get_str(v, "domain")?;
    if !profile.has_domain(d) {
        return err(format!("domain {d:?} is not an impact domain"));
    }
    one_of(v, "evidence", &EVIDENCE)?;
    get_str(v, "text")?;
    if let Some(dl) = v.get("deadline") {
        let o = dl.as_obj().ok_or("deadline is an object")?;
        if o.len() != 1 || !(o.contains_key("within_days") || o.contains_key("every_days")) {
            return err("deadline is { within_days } or { every_days }");
        }
        let key = if o.contains_key("within_days") { "within_days" } else { "every_days" };
        id_member(dl, key)?;
    }
    if let Some(c) = v.get("choice") {
        exact(c, &["min", "max"], &[])?;
        id_member(c, "min")?;
        id_member(c, "max")?;
    }
    if let Some(ov) = v.get("overrides") {
        let a = ov.as_arr().ok_or("overrides is an array")?;
        let mut seen = BTreeSet::new();
        for x in a {
            let s = x.as_str().filter(|s| valid_id(s)).ok_or("overrides lists obligation ids")?;
            if !seen.insert(s) {
                return err("overrides lists an obligation twice");
            }
        }
        if a.is_empty() {
            return err("overrides, when present, is not empty");
        }
    }
    Ok(())
}

pub fn check_obligation(v: &Value) -> Res<()> {
    check_obligation_with_profile(v, &VocabularyProfile::br_bcb_v1())
}

/// The deadline parameter of an obligation, if any.
pub fn deadline_param(ob: &Value) -> Option<String> {
    let dl = ob.get("deadline")?;
    dl.get("within_days")
        .or_else(|| dl.get("every_days"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Every parameter an obligation references: deadline, choice and predicate.
pub fn obligation_params(ob: &Value) -> BTreeSet<String> {
    let mut refs = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    if let Some(p) = ob.get("applies_if") {
        pred_refs(p, &mut refs);
    }
    let mut out = refs.2;
    if let Some(p) = deadline_param(ob) {
        out.insert(p);
    }
    if let Some(c) = ob.get("choice") {
        for k in ["min", "max"] {
            if let Some(s) = c.get(k).and_then(Value::as_str) {
                out.insert(s.into());
            }
        }
    }
    out
}

/// Parse an operation under `profile`. Returns (op name, kind, id, object if a put).
pub fn parse_op_with_profile(op: &Value, profile: &VocabularyProfile) -> Res<(String, Kind, String, Option<Value>)> {
    let name = get_str(op, "op")?.to_string();
    if !OPS.contains(&name.as_str()) {
        return err(format!("unknown op {name:?}"));
    }
    if let Some(kind) = name.strip_prefix("put_") {
        let member = kind;
        exact(op, &["op", member], &[])?;
        let obj = field(op, member)?.clone();
        let k = Kind::parse(kind).unwrap();
        match k {
            Kind::Term => check_term(&obj)?,
            Kind::Class => check_class(&obj)?,
            Kind::Parameter => check_parameter_with_profile(&obj, profile)?,
            Kind::Obligation => check_obligation_with_profile(&obj, profile)?,
        }
        let id = get_str(&obj, "id")?.to_string();
        return Ok((name, k, id, Some(obj)));
    }
    if let Some(kind) = name.strip_prefix("revoke_") {
        exact(op, &["op", "id"], &[])?;
        let id = id_member(op, "id")?;
        return Ok((name.clone(), Kind::parse(kind).unwrap(), id, None));
    }
    exact(op, &["op", "target"], if name == "entrench" { &["guards"] } else { &[] })?;
    let t = field(op, "target")?;
    exact(t, &["kind", "id"], &[])?;
    let k = Kind::parse(get_str(t, "kind")?).ok_or("target.kind is term, class, parameter or obligation")?;
    let id = id_member(t, "id")?;
    if let Some(g) = op.get("guards") {
        if k != Kind::Obligation || !matches!(g.as_str(), Some("loosening" | "any")) {
            return err("guards is \"loosening\" or \"any\", on an obligation's entrenchment");
        }
    }
    Ok((name, k, id, None))
}

/// Parse an operation under the default `br-bcb-v1` profile.
pub fn parse_op(op: &Value) -> Res<(String, Kind, String, Option<Value>)> {
    parse_op_with_profile(op, &VocabularyProfile::br_bcb_v1())
}
