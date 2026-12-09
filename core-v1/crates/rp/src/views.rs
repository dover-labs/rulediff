// SPDX-License-Identifier: Apache-2.0
//! Derived views (spec sec. 6): semantic diff, verbs, impact names, snapshots, dated diffs,
//! and the oracle. Each view is a pure function of the ledger.

use crate::body::{forbids, Body};
use crate::ledger::{op_target, Ledger};
use crate::model::{deadline_param, numeric, obligation_params, Kind, VocabularyProfile};
use crate::{d, int_str};
use envelope::json::{format_timestamp, obj, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub kind: String,
    pub id: String,
    pub change: &'static str,
    pub fields: Vec<(String, Value, Value)>,
    pub substantive: bool,
    pub verb: Option<String>,
    pub domain: Option<String>,
    pub subjects: Vec<String>,
    /// Tier weight per subject; kept for impact naming, not serialized.
    pub tiers: BTreeMap<String, u64>,
    pub causes: Option<Vec<String>>,
}

impl Change {
    pub fn to_value(&self) -> Value {
        let mut m = BTreeMap::new();
        m.insert("kind".to_string(), Value::from(self.kind.as_str()));
        m.insert("id".into(), Value::from(self.id.as_str()));
        m.insert("change".into(), Value::from(self.change));
        m.insert(
            "fields".into(),
            Value::Arr(
                self.fields
                    .iter()
                    .map(|(p, b, a)| {
                        obj([
                            ("path", Value::from(p.as_str())),
                            ("before", b.clone()),
                            ("after", a.clone()),
                        ])
                    })
                    .collect(),
            ),
        );
        m.insert("substantive".into(), Value::Bool(self.substantive));
        if let Some(v) = &self.verb {
            m.insert("verb".into(), Value::from(v.as_str()));
        }
        if let Some(dm) = &self.domain {
            m.insert("domain".into(), Value::from(dm.as_str()));
        }
        if self.verb.is_some() {
            m.insert(
                "subjects".into(),
                Value::Arr(self.subjects.iter().map(|s| Value::from(s.as_str())).collect()),
            );
        }
        if let Some(c) = &self.causes {
            m.insert(
                "causes".into(),
                Value::Arr(c.iter().map(|s| Value::from(s.as_str())).collect()),
            );
        }
        Value::Obj(m)
    }
}

fn tier_weight(t: &str) -> u64 {
    match t {
        "executable" => 3,
        "parameterized" => 2,
        _ => 1,
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn param_users(body: &Body, param: &str) -> (BTreeMap<String, u64>, bool) {
    let mut subjects = BTreeMap::new();
    let mut deadline = false;
    for (_, e) in body.iter(Kind::Obligation) {
        if obligation_params(&e.obj).contains(param) {
            let w = tier_weight(s(&e.obj, "tier"));
            let x = subjects.entry(s(&e.obj, "subject").to_string()).or_insert(0);
            *x = (*x).max(w);
            if deadline_param(&e.obj).as_deref() == Some(param) {
                deadline = true;
            }
        }
    }
    (subjects, deadline)
}

/// Semantic diff between two bodies under `profile` (spec sec. 6.1, sec. 6.2).
pub fn diff_with_profile(before: &Body, after: &Body, profile: &VocabularyProfile) -> Vec<Change> {
    let mut out = Vec::new();
    for k in Kind::ALL {
        let ids: BTreeSet<&String> =
            before.iter(k).map(|x| x.0).chain(after.iter(k).map(|x| x.0)).collect();
        for id in ids {
            let (b, a) = (before.obj(k, id), after.obj(k, id));
            let (change, fields) = match (b, a) {
                (None, Some(_)) => ("created", vec![]),
                (Some(_), None) => ("revoked", vec![]),
                (Some(bv), Some(av)) => {
                    let keys: BTreeSet<&String> =
                        bv.as_obj().unwrap().keys().chain(av.as_obj().unwrap().keys()).collect();
                    let mut f: Vec<(String, Value, Value)> = keys
                        .into_iter()
                        .filter(|key| bv.get(key) != av.get(key))
                        .map(|key| {
                            (
                                key.clone(),
                                bv.get(key).cloned().unwrap_or(Value::Null),
                                av.get(key).cloned().unwrap_or(Value::Null),
                            )
                        })
                        .collect();
                    let (bo, ao) = (&before.get(k, id).unwrap().owner, &after.get(k, id).unwrap().owner);
                    if bo != ao {
                        f.push(("owner".into(), Value::from(bo.as_str()), Value::from(ao.as_str())));
                        f.sort_by(|x, y| x.0.cmp(&y.0));
                    }
                    if f.is_empty() {
                        continue;
                    }
                    ("changed", f)
                }
                _ => continue,
            };
            let editorial =
                |f: &str| f == "label" || (f == "text" && matches!(k, Kind::Obligation | Kind::Parameter));
            let substantive = change != "changed" || fields.iter().any(|f| !editorial(&f.0));
            let mut c = Change {
                kind: k.name().into(),
                id: id.clone(),
                change,
                fields,
                substantive,
                verb: None,
                domain: None,
                subjects: vec![],
                tiers: BTreeMap::new(),
                causes: None,
            };
            if substantive {
                verb_of(&mut c, k, b, a, after, before, profile);
            }
            out.push(c);
        }
    }
    // Reach changes (spec sec. 6.1).
    for (id, e) in after.iter(Kind::Obligation) {
        if before.obj(Kind::Obligation, id).is_none() {
            continue;
        }
        let o = &e.obj;
        let (mut rb, mut ra) = (before.reach(id, o), after.reach(id, o));
        for r in [&mut rb, &mut ra] {
            for s in r.exceptions.values_mut() {
                s.as_obj_mut().unwrap().remove("parameters");
            }
        }
        if rb.classes == ra.classes && rb.terms == ra.terms && rb.exceptions == ra.exceptions {
            continue;
        }
        let mut fields = Vec::new();
        let (cb, ca): (BTreeSet<&String>, BTreeSet<&String>) =
            (rb.classes.keys().collect(), ra.classes.keys().collect());
        let moved: BTreeSet<String> = cb.symmetric_difference(&ca).map(|c| c.to_string()).collect();
        if !moved.is_empty() {
            let ids = |s: &BTreeSet<&String>| Value::Arr(s.iter().map(|c| Value::from(c.as_str())).collect());
            fields.push(("classes".to_string(), ids(&cb), ids(&ca)));
        }
        let mut subjects: BTreeSet<String> = moved;
        for c in cb.intersection(&ca) {
            if rb.classes[*c] != ra.classes[*c] {
                fields.push((format!("class:{c}"), rb.classes[*c].clone(), ra.classes[*c].clone()));
                subjects.insert(c.to_string());
            }
        }
        let action = s(o, "action");
        let mut only_action = true;
        for (t, v) in &rb.terms {
            if ra.terms.get(t) != Some(v) {
                fields.push((
                    format!("term:{t}"),
                    v.clone(),
                    ra.terms.get(t).cloned().unwrap_or(Value::Null),
                ));
                subjects.insert(s(o, "subject").to_string());
                only_action &= t == action;
            }
        }
        let ex: BTreeSet<&String> = rb.exceptions.keys().chain(ra.exceptions.keys()).collect();
        let mut exception_changed = false;
        for x in ex {
            let (vb, va) = (rb.exceptions.get(x), ra.exceptions.get(x));
            if vb != va {
                exception_changed = true;
                for v in [vb, va].into_iter().flatten() {
                    subjects.insert(v.get("object").map(|ob| s(ob, "subject")).unwrap_or("").to_string());
                }
                fields.push((
                    format!("exception:{x}"),
                    vb.cloned().unwrap_or(Value::Null),
                    va.cloned().unwrap_or(Value::Null),
                ));
            }
        }
        let class_changed = fields.iter().any(|f| f.0 == "classes" || f.0.starts_with("class:"));
        let w = tier_weight(s(o, "tier"));
        out.push(Change {
            kind: "reach".into(),
            id: id.clone(),
            change: "changed",
            fields,
            substantive: true,
            verb: Some(if only_action && !class_changed && !exception_changed {
                profile.verbs.set.clone()
            } else {
                profile.verbs.condition.clone()
            }),
            domain: Some(s(o, "domain").into()),
            tiers: subjects.iter().map(|c| (c.clone(), w)).collect(),
            subjects: subjects.into_iter().collect(),
            causes: None,
        });
    }
    // Entrenchment changes: substantive, without a verb.
    let all: BTreeSet<&(Kind, String)> =
        before.entrenched.iter().chain(after.entrenched.iter()).collect();
    for e in all {
        let (inb, ina) = (before.entrenched.contains(e), after.entrenched.contains(e));
        if inb != ina {
            out.push(Change {
                kind: "entrenchment".into(),
                id: format!("{}:{}", e.0.name(), e.1),
                change: if ina { "created" } else { "revoked" },
                fields: vec![],
                substantive: true,
                verb: None,
                domain: None,
                subjects: vec![],
                tiers: BTreeMap::new(),
                causes: None,
            });
        } else if inb && before.guard_any.contains(e) != after.guard_any.contains(e) {
            let g = |b: &Body| Value::from(if b.guard_any.contains(e) { "any" } else { "loosening" });
            out.push(Change {
                kind: "entrenchment".into(),
                id: format!("{}:{}", e.0.name(), e.1),
                change: "changed",
                fields: vec![("guards".into(), g(before), g(after))],
                substantive: true,
                verb: None,
                domain: None,
                subjects: vec![],
                tiers: BTreeMap::new(),
                causes: None,
            });
        }
    }
    out
}

/// Semantic diff under the default `br-bcb-v1` profile.
pub fn diff(before: &Body, after: &Body) -> Vec<Change> {
    diff_with_profile(before, after, &VocabularyProfile::br_bcb_v1())
}

fn verb_of(
    c: &mut Change,
    k: Kind,
    b: Option<&Value>,
    a: Option<&Value>,
    after: &Body,
    before: &Body,
    profile: &VocabularyProfile,
) {
    let verbs = &profile.verbs;
    match k {
        Kind::Obligation => {
            let o = a.or(b).unwrap();
            c.domain = Some(s(o, "domain").into());
            c.subjects = vec![s(o, "subject").into()];
            c.tiers = BTreeMap::from([(s(o, "subject").to_string(), tier_weight(s(o, "tier")))]);
            let by_kind = |o: &Value| {
                if forbids(s(o, "kind")) {
                    verbs.forbid.clone()
                } else {
                    verbs.require.clone()
                }
            };
            let changed = |f: &str| c.fields.iter().any(|x| x.0 == f);
            c.verb = Some(match c.change {
                "created" => by_kind(o),
                "revoked" => verbs.revoke.clone(),
                _ if changed("kind") || changed("action") => by_kind(o),
                _ if changed("subject")
                    || changed("applies_if")
                    || changed("choice")
                    || changed("overrides") =>
                {
                    verbs.condition.clone()
                }
                _ => verbs.set.clone(),
            });
        }
        Kind::Parameter => {
            let o = a.or(b).unwrap();
            c.domain = Some(s(o, "domain").into());
            let body = if c.change == "revoked" { before } else { after };
            let (users, deadline) = param_users(body, &c.id);
            c.subjects = users.keys().cloned().collect();
            c.tiers = users;
            c.verb = Some(match c.change {
                "created" => verbs.set.clone(),
                "revoked" => verbs.revoke.clone(),
                _ => {
                    let (bv, av) = (b.unwrap().get("value").unwrap(), a.unwrap().get("value").unwrap());
                    if numeric(s(o, "kind")) {
                        match (int_str(bv), int_str(av)) {
                            (Some(x), Some(y)) if y > x => {
                                if deadline {
                                    verbs.extend_deadline.clone()
                                } else {
                                    verbs.raise.clone()
                                }
                            }
                            (Some(x), Some(y)) if y < x => {
                                if deadline {
                                    verbs.shorten_deadline.clone()
                                } else {
                                    verbs.lower.clone()
                                }
                            }
                            _ => verbs.set.clone(),
                        }
                    } else {
                        let set = |v: &Value| {
                            v.as_arr()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_string)
                                        .collect::<BTreeSet<_>>()
                                })
                                .unwrap_or_default()
                        };
                        let (x, y) = (set(bv), set(av));
                        if y.is_superset(&x) && y != x {
                            verbs.widen_set.clone()
                        } else if y.is_subset(&x) && y != x {
                            verbs.lower.clone()
                        } else {
                            verbs.set.clone()
                        }
                    }
                }
            });
        }
        _ => {}
    }
}

/// Compute impact name of an act under `profile` (spec sec. 6.4).
pub fn name_with_profile(
    act_id: &str,
    changes: &[Change],
    census: &BTreeMap<String, u64>,
    profile: &VocabularyProfile,
) -> String {
    let mut pairs: BTreeMap<(String, String, String), u128> = BTreeMap::new();
    for c in changes {
        let Some(verb) = &c.verb else { continue };
        let domain = c.domain.clone().unwrap_or_default();
        let newness: u128 = if c.change == "created" { 2 } else { 1 };
        if c.subjects.is_empty() {
            let entry = pairs.entry((verb.clone(), domain, String::new())).or_default();
            *entry = entry.saturating_add(newness);
            continue;
        }
        for sub in &c.subjects {
            let count = census.get(sub).copied().unwrap_or(1) as u128;
            let tier = c.tiers.get(sub).copied().unwrap_or(1) as u128;
            let w = count.saturating_mul(tier).saturating_mul(newness);
            let entry = pairs.entry((verb.clone(), domain.clone(), sub.clone())).or_default();
            *entry = entry.saturating_add(w);
        }
    }
    if pairs.is_empty() {
        let fallback = if changes.iter().any(|c| c.substantive) {
            &profile.verbs.structural
        } else {
            &profile.verbs.editorial
        };
        return format!("{act_id}: {fallback}");
    }
    let mut v: Vec<((String, String, String), u128)> = pairs.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let parts: Vec<String> = v
        .into_iter()
        .map(|((verb, dom, sub), _)| {
            let d = profile.domain_display(&dom);
            if sub.is_empty() {
                format!("{verb} {d}")
            } else {
                format!("{verb} {d} ({})", sub.to_uppercase().replace('_', " "))
            }
        })
        .collect();
    format!("{act_id}: {}", parts.join("; "))
}

/// Impact name of an act under the default `br-bcb-v1` profile.
pub fn name(
    act_id: &str,
    changes: &[Change],
    _before: &Body,
    _after: &Body,
    census: &BTreeMap<String, u64>,
) -> String {
    name_with_profile(act_id, changes, census, &VocabularyProfile::br_bcb_v1())
}

/// Build snapshot at `t` (spec sec. 6.5).
pub fn snapshot(l: &Ledger, t: i64) -> Value {
    let (body, lapsed) = l.replay_to(t);
    snapshot_from_body(l, t, &body, lapsed)
}

fn snapshot_from_body(l: &Ledger, t: i64, body: &Body, lapsed: Vec<String>) -> Value {
    let mut v = body.to_value();
    v.as_obj_mut()
        .unwrap()
        .insert("lapsed".into(), Value::Arr(lapsed.into_iter().map(Value::from).collect()));
    let mut due: Vec<(i64, String, String)> = Vec::new();
    for a in l.in_force(t) {
        for i in a
            .record
            .get("purpose")
            .and_then(|p| p.get("indicators"))
            .and_then(Value::as_arr)
            .into_iter()
            .flatten()
        {
            let r = i
                .get("review_at")
                .and_then(Value::as_str)
                .and_then(envelope::json::parse_timestamp)
                .unwrap_or(i64::MAX);
            if r <= t {
                due.push((r, a.act_id.clone(), s(i, "id").into()));
            }
        }
    }
    due.sort();
    let m = v.as_obj_mut().unwrap();
    m.insert("at".into(), Value::from(format_timestamp(t)));
    m.insert(
        "purposes_due".into(),
        Value::Arr(
            due.into_iter()
                .map(|(r, a, i)| {
                    obj([
                        ("act_id", Value::from(a)),
                        ("indicator", Value::from(i)),
                        ("review_at", Value::from(format_timestamp(r))),
                    ])
                })
                .collect(),
        ),
    );
    let digest = d("snapshot", &v);
    v.as_obj_mut().unwrap().insert("digest".into(), Value::from(digest.as_str()));
    v
}

fn reach_targets(c: &Change) -> BTreeSet<(Kind, String)> {
    let mut out = BTreeSet::new();
    for (p, b, a) in &c.fields {
        if p == "classes" {
            let set = |v: &Value| {
                v.as_arr()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<BTreeSet<_>>()
            };
            for x in set(b).symmetric_difference(&set(a)) {
                out.insert((Kind::Class, x.clone()));
            }
        } else if let Some(x) = p.strip_prefix("class:") {
            out.insert((Kind::Class, x.to_string()));
        } else if let Some(x) = p.strip_prefix("term:") {
            out.insert((Kind::Term, x.to_string()));
        } else if let Some(x) = p.strip_prefix("exception:") {
            out.insert((Kind::Obligation, x.to_string()));
            for (key, kind) in [
                ("classes", Kind::Class),
                ("terms", Kind::Term),
                ("parameters", Kind::Parameter),
            ] {
                let (mb, ma) = (b.get(key).and_then(Value::as_obj), a.get(key).and_then(Value::as_obj));
                let ids: BTreeSet<&String> = mb
                    .into_iter()
                    .flat_map(|m| m.keys())
                    .chain(ma.into_iter().flat_map(|m| m.keys()))
                    .collect();
                for id in ids {
                    if mb.and_then(|m| m.get(id)) != ma.and_then(|m| m.get(id)) {
                        out.insert((kind, id.clone()));
                    }
                }
            }
        }
    }
    out
}

/// Compute diff between bodies at two dates with causes (spec sec. 6.1).
pub fn diff_between(l: &Ledger, t1: i64, t2: i64) -> Vec<Change> {
    let (b, (a, lapsed)) = (l.body_at(t1), l.replay_to(t2));
    let mut out = diff_with_profile(&b, &a, &l.profile);
    type OpSummary<'a> = (Option<&'a str>, Option<(Kind, String)>);
    let active_acts: Vec<(&str, Vec<OpSummary<'_>>)> = l
        .timeline
        .iter()
        .filter(|x| x.in_force_from > t1 && x.in_force_from <= t2 && !lapsed.contains(&x.act_id))
        .map(|x| {
            let ops = x
                .record
                .get("ops")
                .and_then(Value::as_arr)
                .into_iter()
                .flatten()
                .map(|op| (op.get("op").and_then(Value::as_str), op_target(op, &l.profile)))
                .collect();
            (x.act_id.as_str(), ops)
        })
        .collect();
    for c in out.iter_mut() {
        let targets = (c.kind == "reach").then(|| reach_targets(c));
        let causes: Vec<String> = active_acts
            .iter()
            .filter(|(_, ops)| {
                ops.iter().any(|(op_name, target)| {
                    if c.kind == "entrenchment" {
                        target.as_ref().is_some_and(|(k, id)| format!("{}:{id}", k.name()) == c.id)
                    } else if c.kind == "reach" {
                        let protect = matches!(*op_name, Some("entrench" | "disentrench"));
                        if protect {
                            target.as_ref().is_some_and(|(k, id)| *k == Kind::Obligation && *id == c.id)
                        } else {
                            target
                                .as_ref()
                                .is_some_and(|t| targets.as_ref().is_some_and(|ts| ts.contains(t)))
                        }
                    } else {
                        target.as_ref().is_some_and(|(k, id)| k.name() == c.kind && *id == c.id)
                            && !matches!(*op_name, Some("entrench" | "disentrench"))
                    }
                })
            })
            .map(|(act_id, _)| (*act_id).to_string())
            .collect();
        c.causes = Some(causes);
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tri {
    True,
    False,
    Unknown,
}

/// Three-valued evaluation of a predicate against a profile (spec sec. 3.5).
pub fn eval(
    p: &Value,
    body: &Body,
    activities: &BTreeSet<String>,
    attrs: &BTreeMap<String, u64>,
    missing: &mut BTreeSet<String>,
) -> Tri {
    if p.as_str() == Some("always") {
        return Tri::True;
    }
    let Some(o) = p.as_obj() else { return Tri::Unknown };
    if let Some(a) = o.get("all").and_then(Value::as_arr) {
        let r: Vec<Tri> = a.iter().map(|x| eval(x, body, activities, attrs, missing)).collect();
        return if r.contains(&Tri::False) {
            Tri::False
        } else if r.contains(&Tri::Unknown) {
            Tri::Unknown
        } else {
            Tri::True
        };
    }
    if let Some(a) = o.get("any").and_then(Value::as_arr) {
        let r: Vec<Tri> = a.iter().map(|x| eval(x, body, activities, attrs, missing)).collect();
        return if r.contains(&Tri::True) {
            Tri::True
        } else if r.contains(&Tri::Unknown) {
            Tri::Unknown
        } else {
            Tri::False
        };
    }
    if let Some(x) = o.get("not") {
        return match eval(x, body, activities, attrs, missing) {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::Unknown => Tri::Unknown,
        };
    }
    if let Some(a) = o.get("activity").and_then(Value::as_str) {
        return if activities.contains(a) { Tri::True } else { Tri::False };
    }
    let attr = s(p, "attr");
    let Some(&x) = attrs.get(attr) else {
        missing.insert(attr.to_string());
        return Tri::Unknown;
    };
    let rhs = match o.get("param").and_then(Value::as_str) {
        Some(pid) => body.obj(Kind::Parameter, pid).and_then(|pv| pv.get("value")).and_then(int_str),
        None => o.get("value").and_then(int_str),
    };
    let Some(y) = rhs else { return Tri::Unknown };
    let r = match s(p, "op") {
        "<" => x < y,
        "<=" => x <= y,
        ">" => x > y,
        ">=" => x >= y,
        "==" => x == y,
        _ => x != y,
    };
    if r { Tri::True } else { Tri::False }
}

/// Oracle (spec sec. 6.6). `q = { at, class, activities, attrs }`.
pub fn oracle(l: &Ledger, q: &Value) -> Result<Value, String> {
    crate::exact(q, &["at", "class", "activities", "attrs"], &[])?;
    let t = envelope::json::parse_timestamp(crate::get_str(q, "at")?).ok_or("at is a timestamp")?;
    let class = crate::get_str(q, "class")?.to_string();
    let mut activities = BTreeSet::new();
    for item in crate::get_arr(q, "activities")? {
        let act = item.as_str().ok_or("activities are strings")?;
        activities.insert(act.to_string());
    }
    let mut attrs = BTreeMap::new();
    for (k, v) in crate::field(q, "attrs")?.as_obj().ok_or("attrs is an object")? {
        attrs.insert(k.clone(), int_str(v).ok_or("attribute values are integer strings")?);
    }
    let (body, lapsed) = l.replay_to(t);
    if body.get(Kind::Class, &class).is_none() {
        return Err(format!("class {class} is not in force at {}", format_timestamp(t)));
    }
    let snap = snapshot_from_body(l, t, &body, lapsed);
    let mut scope: BTreeSet<String> = BTreeSet::from([class.clone()]);
    scope.extend(body.ancestors(&class).unwrap_or_default());
    let mut own: BTreeMap<&String, (Tri, BTreeSet<String>)> = BTreeMap::new();
    for (id, e) in body.iter(Kind::Obligation) {
        if scope.contains(s(&e.obj, "subject")) {
            let mut missing = BTreeSet::new();
            let r = eval(
                e.obj.get("applies_if").unwrap_or(&Value::Null),
                &body,
                &activities,
                &attrs,
                &mut missing,
            );
            own.insert(id, (r, missing));
        }
    }
    let mut applicable = Vec::new();
    let mut undetermined = Vec::new();
    let mut set_aside = Vec::new();
    for (id, (r, missing)) in &own {
        if *r == Tri::False {
            continue;
        }
        let mut by_true = Vec::new();
        let mut by_unknown = BTreeSet::new();
        let mut missing = missing.clone();
        for (xid, (xr, xm)) in &own {
            let lists = body
                .obj(Kind::Obligation, xid)
                .and_then(|o| o.get("overrides"))
                .and_then(Value::as_arr)
                .is_some_and(|a| a.iter().any(|y| y.as_str() == Some(id.as_str())));
            if !lists {
                continue;
            }
            if body.entrenched.contains(&(Kind::Obligation, id.to_string()))
                && !body
                    .excepted
                    .get(id.as_str())
                    .and_then(|m| m.get(xid.as_str()))
                    .is_some_and(|c| c.contains(&class))
            {
                continue;
            }
            match xr {
                Tri::True => by_true.push(Value::from(xid.as_str())),
                Tri::Unknown => {
                    by_unknown.insert(xid.to_string());
                    missing.extend(xm.iter().cloned());
                }
                Tri::False => {}
            }
        }
        if !by_true.is_empty() {
            set_aside.push(obj([
                ("obligation_id", Value::from(id.as_str())),
                ("by", Value::Arr(by_true)),
            ]));
        } else if *r == Tri::Unknown || !by_unknown.is_empty() {
            let mut m = vec![
                ("obligation_id", Value::from(id.as_str())),
                ("missing", Value::Arr(missing.into_iter().map(Value::from).collect())),
            ];
            if !by_unknown.is_empty() {
                m.push((
                    "may_be_set_aside_by",
                    Value::Arr(by_unknown.into_iter().map(Value::from).collect()),
                ));
            }
            undetermined.push(obj(m));
        } else {
            let e = body.get(Kind::Obligation, id).unwrap();
            let params: BTreeMap<String, Value> = obligation_params(&e.obj)
                .into_iter()
                .filter_map(|p| {
                    body.obj(Kind::Parameter, &p)
                        .and_then(|pv| pv.get("value"))
                        .map(|v| (p, v.clone()))
                })
                .collect();
            applicable.push(obj([
                ("obligation", e.obj.clone()),
                ("parameters", Value::Obj(params)),
            ]));
        }
    }
    Ok(obj([
        ("at", Value::from(format_timestamp(t))),
        ("as_of", Value::from(format_timestamp(l.now))),
        ("final", Value::Bool(t <= l.now)),
        ("snapshot_digest", snap.get("digest").cloned().unwrap()),
        ("applicable", Value::Arr(applicable)),
        ("undetermined", Value::Arr(undetermined)),
        ("set_aside", Value::Arr(set_aside)),
    ]))
}
