// SPDX-License-Identifier: Apache-2.0
//! The body of rules, applying an act's operations, and checks C4-C10 (spec sec. 5).

use crate::model::{
    deadline_param, numeric, obligation_params, parse_op_with_profile, pred_refs, value_fits, Kind,
    VocabularyProfile,
};
use crate::{int_str, Finding};
use envelope::json::{obj, Value};
use std::collections::{BTreeMap, BTreeSet};

/// An object in the body, with its owner (the issuer that created or took it over),
/// the last act that put it, and its owner's rank (spec sec. 5.1 item 3, sec. 6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub obj: Value,
    pub owner: String,
    pub act: String,
    pub level: u64,
}

/// An issuer's entrenchment rule (spec sec. 4.1): the share of a fixed membership that must
/// vote for, and the shortest wait between entry and effect (seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entrenchment {
    pub majority_bp: u64,
    pub delay: i64,
    pub members: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Body {
    pub maps: BTreeMap<Kind, BTreeMap<String, Entry>>,
    pub entrenched: BTreeSet<(Kind, String)>,
    /// For each entrenched obligation, the classes each of its exceptions sets it aside
    /// for, as recorded at their last protected change (spec sec. 5.1 item 5).
    pub excepted: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// Entrenched obligations guarded against any read change (`guards: "any"`);
    /// all others guard against loosening only (spec sec. 5.1 item 5).
    pub guard_any: BTreeSet<(Kind, String)>,
}

/// The act being applied, as the checks see it.
pub struct ActView<'a> {
    pub act_id: &'a str,
    pub issuer: &'a str,
    pub rank: u64,
    pub ops: &'a [Value],
    pub has_rule: bool,
    pub meets: &'a dyn Fn(&str) -> bool,
    pub profile: &'a VocabularyProfile,
}

pub(crate) fn path_of(k: Kind, id: &str) -> String {
    format!("{}:{id}", k.name())
}

/// What decides where an obligation binds, beyond its own object (spec sec. 5.1 item 5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// Every class the obligation binds (its subject and descendants) -> text.
    pub classes: BTreeMap<String, Value>,
    /// Every term it reads (action, activities, attributes) -> term without label.
    pub terms: BTreeMap<String, Value>,
    /// Every parameter it reads -> value.
    pub params: BTreeMap<String, Value>,
    /// Every obligation listing it in `overrides` -> exception surface.
    pub exceptions: BTreeMap<String, Value>,
}

impl Reach {
    /// Objects referenced in the reach: classes, terms, parameters, exceptions, and their reach objects.
    pub fn objects(&self) -> BTreeSet<(Kind, String)> {
        let mut out = BTreeSet::new();
        out.extend(self.classes.keys().map(|x| (Kind::Class, x.clone())));
        out.extend(self.terms.keys().map(|x| (Kind::Term, x.clone())));
        out.extend(self.params.keys().map(|x| (Kind::Parameter, x.clone())));
        for (e, s) in &self.exceptions {
            out.insert((Kind::Obligation, e.clone()));
            for (key, kind) in [
                ("classes", Kind::Class),
                ("terms", Kind::Term),
                ("parameters", Kind::Parameter),
            ] {
                out.extend(
                    s.get(key)
                        .and_then(Value::as_obj)
                        .into_iter()
                        .flat_map(|m| m.keys())
                        .map(|x| (kind, x.clone())),
                );
            }
        }
        out
    }

    /// Whether going from `self` to `after` weakens the obligation (spec sec. 5.1 item 5).
    /// When `object` is `Some`, parameter moves strictly in the stricter direction do not weaken.
    pub fn weakened_by(&self, after: &Reach, object: Option<&Value>) -> bool {
        let duty: BTreeSet<&String> = self.classes.keys().collect();
        let within = |s: &Value| -> Option<Value> {
            let mut s = s.clone();
            let cs = s.as_obj_mut().and_then(|m| m.get_mut("classes")).and_then(Value::as_obj_mut)?;
            cs.retain(|c, _| duty.contains(c));
            (!cs.is_empty()).then_some(s)
        };
        let params = match object {
            None => self.params != after.params,
            Some(o) => self.params.keys().chain(after.params.keys()).any(|p| {
                match (self.params.get(p), after.params.get(p)) {
                    (Some(b), Some(a)) => {
                        a != b && !stricter_way(o, p).is_some_and(|up| moves(b, a, up))
                    }
                    _ => true,
                }
            }),
        };
        self.classes.iter().any(|(c, t)| after.classes.get(c) != Some(t))
            || self.terms != after.terms
            || params
            || after.exceptions.iter().any(|(e, s)| match within(s) {
                None => false,
                now => {
                    let was = self.exceptions.get(e).and_then(within);
                    was != now && !(object.is_some() && narrowed(was.as_ref(), now.as_ref()))
                }
            })
    }
}

/// Direction (`true` = up, `false` = down) that makes an obligation stricter for parameter `p`.
fn stricter_way(o: &Value, p: &str) -> Option<bool> {
    let mut ways: Vec<Option<bool>> = Vec::new();
    for k in ["within_days", "every_days"] {
        if o.get("deadline").and_then(|d| d.get(k)).and_then(Value::as_str) == Some(p) {
            ways.push(Some(false));
        }
    }
    for (k, up) in [("min", true), ("max", false)] {
        if o.get("choice").and_then(|c| c.get(k)).and_then(Value::as_str) == Some(p) {
            ways.push(Some(up));
        }
    }
    if let Some(a) = o.get("applies_if") {
        widens(a, p, true, &mut ways);
    }
    agree(&ways)
}

/// Direction that narrows an exception's applicability for parameter `p`.
fn narrowing_way(x: &Value, p: &str) -> Option<bool> {
    let read = |k: &str| {
        x.get(k).and_then(Value::as_obj).is_some_and(|m| m.values().any(|v| v.as_str() == Some(p)))
    };
    if read("deadline") || read("choice") {
        return None;
    }
    let mut ways = Vec::new();
    widens(x.get("applies_if")?, p, false, &mut ways);
    agree(&ways)
}

fn agree(ways: &[Option<bool>]) -> Option<bool> {
    let first = (*ways.first()?)?;
    ways.iter().all(|w| *w == Some(first)).then_some(first)
}

fn widens(pred: &Value, p: &str, positive: bool, out: &mut Vec<Option<bool>>) {
    let Some(o) = pred.as_obj() else { return };
    for key in ["all", "any"] {
        if let Some(a) = o.get(key).and_then(Value::as_arr) {
            a.iter().for_each(|x| widens(x, p, positive, out));
        }
    }
    if let Some(n) = o.get("not") {
        widens(n, p, !positive, out);
    }
    if o.get("param").and_then(Value::as_str) == Some(p) {
        let way = match o.get("op").and_then(Value::as_str) {
            Some(">" | ">=") => Some(false),
            Some("<" | "<=") => Some(true),
            _ => None,
        };
        out.push(way.map(|w| if positive { w } else { !w }));
    }
}

fn moves(b: &Value, a: &Value, up: bool) -> bool {
    match (int_str(b), int_str(a)) {
        (Some(b), Some(a)) => if up { a > b } else { a < b },
        _ => false,
    }
}

fn narrowed(was: Option<&Value>, now: Option<&Value>) -> bool {
    let (Some(w), Some(n)) = (was, now) else { return false };
    let same = |k: &str| w.get(k) == n.get(k);
    if !(same("object") && same("classes") && same("terms")) {
        return false;
    }
    let (Some(pw), Some(pn), Some(x)) = (
        w.get("parameters").and_then(Value::as_obj),
        n.get("parameters").and_then(Value::as_obj),
        n.get("object"),
    ) else {
        return false;
    };
    pw.keys().chain(pn.keys()).all(|p| match (pw.get(p), pn.get(p)) {
        (Some(b), Some(a)) => a == b || narrowing_way(x, p).is_some_and(|up| moves(b, a, up)),
        _ => false,
    })
}

/// Entrenched obligations weakened without authority (spec sec. 5.1 item 5).
/// Returns `(obligation_id, owner)`.
pub fn weakened(
    without: &Body,
    with: &Body,
    issuer: &str,
    act_rank: u64,
    meets: &dyn Fn(&str) -> bool,
    guard_any: &BTreeSet<(Kind, String)>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (oid, e) in without.iter(Kind::Obligation) {
        if !without.entrenched.contains(&(Kind::Obligation, oid.clone()))
            || with.obj(Kind::Obligation, oid) != Some(&e.obj)
        {
            continue;
        }
        let (rb, ra) = (without.reach(oid, &e.obj), with.reach(oid, &e.obj));
        let loosening_only = !guard_any.contains(&(Kind::Obligation, oid.clone()));
        if !rb.weakened_by(&ra, loosening_only.then_some(&e.obj)) {
            continue;
        }
        let permitted = if e.owner == issuer {
            meets(&e.owner)
        } else {
            act_rank >= e.level
        };
        if !permitted {
            out.push((oid.clone(), e.owner.clone()));
        }
    }
    out
}

impl Body {
    /// Return every class under `class` at any depth.
    pub fn descendants(&self, class: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::from([class.to_string()]);
        let mut frontier = vec![class.to_string()];
        while let Some(c) = frontier.pop() {
            for (id, e) in self.iter(Kind::Class) {
                if e.obj.get("parent").and_then(Value::as_str) == Some(c.as_str())
                    && seen.insert(id.clone())
                {
                    out.push(id.clone());
                    frontier.push(id.clone());
                }
            }
        }
        out
    }

    /// Remove an object with its protection and exception records.
    pub fn remove(&mut self, k: Kind, id: &str) {
        if let Some(m) = self.maps.get_mut(&k) {
            m.remove(id);
        }
        self.entrenched.remove(&(k, id.to_string()));
        self.guard_any.remove(&(k, id.to_string()));
        if k == Kind::Obligation {
            self.excepted.remove(id);
            for m in self.excepted.values_mut() {
                m.remove(id);
            }
            self.excepted.retain(|_, m| !m.is_empty());
        }
    }

    pub fn map(&self, k: Kind) -> Option<&BTreeMap<String, Entry>> {
        self.maps.get(&k)
    }

    pub fn get(&self, k: Kind, id: &str) -> Option<&Entry> {
        self.maps.get(&k).and_then(|m| m.get(id))
    }

    pub fn obj(&self, k: Kind, id: &str) -> Option<&Value> {
        self.get(k, id).map(|e| &e.obj)
    }

    pub fn iter(&self, k: Kind) -> impl Iterator<Item = (&String, &Entry)> {
        self.maps.get(&k).into_iter().flat_map(|m| m.iter())
    }

    /// Apply an act's operations in order (spec sec. 5.1 item 3). Returns operation and reach
    /// findings (C4 targets, C5, C9, C10, schema); an operation with a finding is skipped.
    pub fn apply(&mut self, act: &ActView) -> Vec<Finding> {
        let before = self.clone();
        let mut out = Vec::new();
        let mut touched: BTreeSet<(Kind, String, bool)> = BTreeSet::new();
        let mut puts: BTreeMap<(Kind, String), u64> = BTreeMap::new();
        let mut entrenches: BTreeSet<(Kind, String)> = BTreeSet::new();
        for (i, op) in act.ops.iter().enumerate() {
            let path = format!("ops[{i}]");
            let (name, kind, id, put) = match parse_op_with_profile(op, act.profile) {
                Ok(x) => x,
                Err(e) => {
                    out.push(Finding::new("schema", path, e));
                    continue;
                }
            };
            let entrenchment_op = name == "entrench" || name == "disentrench";
            if !touched.insert((kind, id.clone(), entrenchment_op)) {
                out.push(Finding::new(
                    "duplicate",
                    path,
                    format!("{} is already targeted by this act", path_of(kind, &id)),
                ));
                continue;
            }
            let existing = self.get(kind, &id).cloned();
            let word = if name.starts_with("put_") {
                "put"
            } else if name.starts_with("revoke_") {
                "revoke"
            } else {
                name.as_str()
            };
            let level = act.rank;
            if let Some(e) = &existing {
                if e.owner != act.issuer && level <= e.level {
                    out.push(Finding::new(
                        "owner",
                        path,
                        format!(
                            "{} belongs to {}, which {} does not outrank",
                            path_of(kind, &id),
                            e.owner,
                            act.issuer
                        ),
                    ));
                    continue;
                }
            }
            if word != "entrench"
                && word != "disentrench"
                && existing.as_ref().is_some_and(|e| e.owner != act.issuer)
            {
                if let Some((oid, owner)) = before
                    .held_by_peer(kind, &id, act.issuer, level)
                    .or_else(|| self.held_by_peer(kind, &id, act.issuer, level))
                {
                    out.push(
                        Finding::new(
                            "entrenched",
                            path,
                            format!(
                                "{} is in the reach of obligation {oid}, entrenched by {owner}, a peer; only a higher level takes it over",
                                path_of(kind, &id)
                            ),
                        )
                        .refer(format!("obligation:{oid}")),
                    );
                    continue;
                }
            }
            let entrenched = self.entrenched.contains(&(kind, id.clone()));
            let owner = existing
                .as_ref()
                .map(|e| e.owner.clone())
                .unwrap_or_else(|| act.issuer.to_string());
            match name.as_str() {
                n if n.starts_with("put_") => {
                    let obj = put.unwrap();
                    if kind == Kind::Parameter {
                        let pk = obj.get("kind").and_then(Value::as_str).unwrap_or("");
                        if let Some(e) = &existing {
                            if e.obj.get("kind") != obj.get("kind")
                                || e.obj.get("unit") != obj.get("unit")
                            {
                                out.push(Finding::new(
                                    "parameter",
                                    path,
                                    format!("{} keeps its kind and unit", path_of(kind, &id)),
                                ));
                                continue;
                            }
                        }
                        if !value_fits(pk, obj.get("value").unwrap_or(&Value::Null)) {
                            out.push(Finding::new(
                                "parameter",
                                path,
                                format!("the value of {} does not fit kind {pk}", path_of(kind, &id)),
                            ));
                            continue;
                        }
                    }
                    if entrenched && owner == act.issuer && !(act.meets)(&owner) {
                        out.push(Finding::new(
                            "entrenched",
                            path,
                            format!("{} is entrenched by {}; its rule is not met", path_of(kind, &id), owner),
                        ));
                        continue;
                    }
                    if owner != act.issuer {
                        self.entrenched.remove(&(kind, id.clone()));
                        self.guard_any.remove(&(kind, id.clone()));
                    }
                    puts.insert((kind, id.clone()), level);
                    self.maps.entry(kind).or_default().insert(
                        id,
                        Entry {
                            obj,
                            owner: act.issuer.to_string(),
                            act: act.act_id.to_string(),
                            level,
                        },
                    );
                }
                n if n.starts_with("revoke_") => {
                    if existing.is_none() {
                        out.push(Finding::new(
                            "undefined",
                            path,
                            format!("{} does not exist", path_of(kind, &id)),
                        ));
                        continue;
                    }
                    if entrenched && owner == act.issuer && !(act.meets)(&owner) {
                        out.push(Finding::new(
                            "entrenched",
                            path,
                            format!("{} is entrenched by {}; its rule is not met", path_of(kind, &id), owner),
                        ));
                        continue;
                    }
                    self.maps.get_mut(&kind).unwrap().remove(&id);
                    self.entrenched.remove(&(kind, id.clone()));
                    self.guard_any.remove(&(kind, id.clone()));
                }
                "entrench" => {
                    if existing.is_none() {
                        out.push(Finding::new(
                            "undefined",
                            path,
                            format!("{} does not exist", path_of(kind, &id)),
                        ));
                        continue;
                    }
                    if owner != act.issuer {
                        out.push(Finding::new(
                            "owner",
                            path,
                            format!("{} belongs to {}; only its owner entrenches it", path_of(kind, &id), owner),
                        ));
                        continue;
                    }
                    if !act.has_rule {
                        out.push(Finding::new(
                            "entrenched",
                            path,
                            format!("{owner} has no entrenchment rule"),
                        ));
                        continue;
                    }
                    if !(act.meets)(&owner) {
                        out.push(Finding::new(
                            "entrenched",
                            path,
                            format!("entrenching {} needs an enactment meeting {}'s rule", path_of(kind, &id), owner),
                        ));
                        continue;
                    }
                    self.entrenched.insert((kind, id.clone()));
                    entrenches.insert((kind, id.clone()));
                    match op.get("guards").and_then(Value::as_str) {
                        Some("any") => {
                            self.guard_any.insert((kind, id.clone()));
                        }
                        Some(_) => {
                            self.guard_any.remove(&(kind, id.clone()));
                        }
                        None if !entrenched => {
                            self.guard_any.remove(&(kind, id.clone()));
                        }
                        None => {}
                    }
                }
                _ => {
                    // disentrench
                    if existing.is_none() || !entrenched {
                        out.push(Finding::new(
                            "undefined",
                            path,
                            format!("{} is not entrenched", path_of(kind, &id)),
                        ));
                        continue;
                    }
                    if owner != act.issuer {
                        out.push(Finding::new(
                            "owner",
                            path,
                            format!("{} belongs to {}; only its owner disentrenches it", path_of(kind, &id), owner),
                        ));
                        continue;
                    }
                    if !(act.meets)(&owner) {
                        out.push(Finding::new(
                            "entrenched",
                            path,
                            format!("{} is entrenched by {}; its rule is not met", path_of(kind, &id), owner),
                        ));
                        continue;
                    }
                    self.entrenched.remove(&(kind, id.clone()));
                    self.guard_any.remove(&(kind, id.clone()));
                }
            }
        }
        self.record_exceptions(&before, act.issuer, &puts, &entrenches, act.meets);
        for (oid, owner) in weakened(&before, self, act.issuer, act.rank, act.meets, &before.guard_any) {
            out.push(Finding::new(
                "entrenched",
                path_of(Kind::Obligation, &oid),
                weakening(&oid, &owner, None),
            ));
        }
        out
    }

    /// The reach of obligation `id`, with object `o`, in this body (spec sec. 5.1 item 5).
    pub fn reach(&self, id: &str, o: &Value) -> Reach {
        let mut r = self.own_reach(o);
        let recorded = self
            .entrenched
            .contains(&(Kind::Obligation, id.to_string()))
            .then(|| self.excepted.get(id));
        for (eid, e) in self.iter(Kind::Obligation) {
            if lists(&e.obj, id) {
                let mut er = self.own_reach(&e.obj);
                if let Some(rec) = recorded {
                    er.classes.retain(|c, _| rec.and_then(|m| m.get(eid)).is_some_and(|s| s.contains(c)));
                    if er.classes.is_empty() {
                        continue;
                    }
                }
                r.exceptions.insert(
                    eid.clone(),
                    obj([
                        ("object", surface(&e.obj)),
                        ("classes", Value::Obj(er.classes)),
                        ("terms", Value::Obj(er.terms)),
                        ("parameters", Value::Obj(er.params)),
                    ]),
                );
            }
        }
        r
    }

    /// An entrenched obligation of a peer (another owner at `level`) whose reach names the object.
    fn held_by_peer(&self, kind: Kind, id: &str, issuer: &str, level: u64) -> Option<(String, String)> {
        let key = (kind, id.to_string());
        self.iter(Kind::Obligation)
            .filter(|(oid, e)| {
                e.owner != issuer
                    && e.level == level
                    && self.entrenched.contains(&(Kind::Obligation, (*oid).clone()))
            })
            .find(|(oid, e)| self.reach(oid, &e.obj).objects().contains(&key))
            .map(|(oid, e)| (oid.clone(), e.owner.clone()))
    }

    fn class_set(&self, class: &str) -> BTreeSet<String> {
        let mut s: BTreeSet<String> = self.descendants(class).into_iter().collect();
        if self.get(Kind::Class, class).is_some() {
            s.insert(class.to_string());
        }
        s
    }

    fn record_exceptions(
        &mut self,
        before: &Body,
        issuer: &str,
        puts: &BTreeMap<(Kind, String), u64>,
        entrenches: &BTreeSet<(Kind, String)>,
        meets: &dyn Fn(&str) -> bool,
    ) {
        let mut rec = std::mem::take(&mut self.excepted);
        rec.retain(|d, _| self.entrenched.contains(&(Kind::Obligation, d.clone())));
        for (d, m) in rec.iter_mut() {
            m.retain(|e, _| self.obj(Kind::Obligation, e).is_some_and(|o| lists(o, d)));
        }
        let ds: Vec<String> = self
            .entrenched
            .iter()
            .filter(|(k, _)| *k == Kind::Obligation)
            .map(|(_, d)| d.clone())
            .collect();
        for d in ds {
            let key = (Kind::Obligation, d.clone());
            let whole = entrenches.contains(&key) || puts.contains_key(&key);
            let may_weaken = |level: u64| match before
                .get(Kind::Obligation, &d)
                .filter(|_| before.entrenched.contains(&key))
            {
                Some(b) => (b.owner == issuer && meets(&b.owner)) || level > b.level,
                None => true,
            };
            let Some(o) = self.obj(Kind::Obligation, &d) else { continue };
            let bound = self.class_set(o.get("subject").and_then(Value::as_str).unwrap_or(""));
            let exceptions: Vec<(String, Value)> = self
                .iter(Kind::Obligation)
                .filter(|(_, e)| lists(&e.obj, &d))
                .map(|(eid, e)| (eid.clone(), e.obj.clone()))
                .collect();
            for (eid, eo) in exceptions {
                let subject = eo.get("subject").and_then(Value::as_str).unwrap_or("");
                let reworded = before
                    .obj(Kind::Obligation, &eid)
                    .is_some_and(|b| lists(b, &d) && surface(b) == surface(&eo));
                let both: BTreeSet<String> = self.class_set(subject).intersection(&bound).cloned().collect();
                let put = puts.get(&(Kind::Obligation, eid.clone()));
                if whole || put.is_some_and(|l| may_weaken(*l) || !reworded) {
                    let mut both = both;
                    if !whole && !put.is_some_and(|l| may_weaken(*l)) {
                        let earlier = before
                            .obj(Kind::Obligation, &d)
                            .filter(|_| before.entrenched.contains(&key))
                            .map(|b| before.class_set(b.get("subject").and_then(Value::as_str).unwrap_or("")))
                            .unwrap_or_default();
                        both.retain(|c| earlier.contains(c));
                    }
                    rec.entry(d.clone()).or_default().insert(eid, both);
                } else if let Some(s) = rec.get_mut(&d).and_then(|m| m.get_mut(&eid)) {
                    s.retain(|c| both.contains(c));
                }
            }
        }
        for m in rec.values_mut() {
            m.retain(|_, s| !s.is_empty());
        }
        rec.retain(|_, m| !m.is_empty());
        self.excepted = rec;
    }

    fn own_reach(&self, o: &Value) -> Reach {
        let subject = o.get("subject").and_then(Value::as_str).unwrap_or("");
        let mut r = Reach::default();
        for (cid, e) in self.iter(Kind::Class) {
            if cid == subject || self.ancestors(cid).is_some_and(|a| a.iter().any(|x| x == subject)) {
                r.classes.insert(cid.clone(), e.obj.get("text").cloned().unwrap_or(Value::Null));
            }
        }
        let mut refs = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        pred_refs(o.get("applies_if").unwrap_or(&Value::Null), &mut refs);
        let mut ids: BTreeSet<String> = refs.0.into_iter().chain(refs.1).collect();
        ids.insert(o.get("action").and_then(Value::as_str).unwrap_or("").to_string());
        for t in ids {
            let v = self.obj(Kind::Term, &t).map(|x| {
                let mut x = x.clone();
                x.as_obj_mut().unwrap().remove("label");
                x
            });
            r.terms.insert(t, v.unwrap_or(Value::Null));
        }
        for p in obligation_params(o) {
            let v = self
                .obj(Kind::Parameter, &p)
                .and_then(|x| x.get("value"))
                .cloned()
                .unwrap_or(Value::Null);
            r.params.insert(p, v);
        }
        r
    }

    /// Whole-body checks after an act: C4 (references, kinds, units, cycles), C5 overrides,
    /// C6 (conflicts), and C7 (tiers), ordered per spec sec. 5.2.
    pub fn validate(&self) -> Vec<Finding> {
        let mut out: Vec<(Kind, String, Finding)> = Vec::new();
        let mut push = |k: Kind, id: &str, code: &str, detail: String, refers: Option<String>| {
            let mut f = Finding::new(code, path_of(k, id), detail);
            f.refers = refers;
            out.push((k, id.to_string(), f))
        };
        let term_kind = |id: &str| {
            self.obj(Kind::Term, id)
                .and_then(|t| t.get("kind"))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        for (id, e) in self.iter(Kind::Class) {
            if let Some(p) = e.obj.get("parent").and_then(Value::as_str) {
                if self.get(Kind::Class, p).is_none() {
                    push(
                        Kind::Class,
                        id,
                        "undefined",
                        format!("parent class {p} does not exist"),
                        Some(format!("class:{p}")),
                    );
                } else if self.ancestors(id).is_none() {
                    push(Kind::Class, id, "cycle", "its parent chain loops".into(), None);
                }
            }
        }
        for (id, e) in self.iter(Kind::Obligation) {
            let o = &e.obj;
            let s = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            if self.get(Kind::Class, &s("subject")).is_none() {
                push(
                    Kind::Obligation,
                    id,
                    "undefined",
                    format!("subject class {} does not exist", s("subject")),
                    Some(format!("class:{}", s("subject"))),
                );
            }
            match term_kind(&s("action")) {
                None => push(
                    Kind::Obligation,
                    id,
                    "undefined",
                    format!("action {} is not a term", s("action")),
                    Some(format!("term:{}", s("action"))),
                ),
                Some(k) if k != "action" => push(
                    Kind::Obligation,
                    id,
                    "kind",
                    format!("{} is a term of kind {k}, not an action", s("action")),
                    Some(format!("term:{}", s("action"))),
                ),
                _ => {}
            }
            let mut refs = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
            pred_refs(o.get("applies_if").unwrap_or(&Value::Null), &mut refs);
            for a in &refs.0 {
                match term_kind(a) {
                    None => push(
                        Kind::Obligation,
                        id,
                        "undefined",
                        format!("attribute {a} is not a term"),
                        Some(format!("term:{a}")),
                    ),
                    Some(k) if k != "attribute" => push(
                        Kind::Obligation,
                        id,
                        "kind",
                        format!("{a} is a term of kind {k}, not an attribute"),
                        Some(format!("term:{a}")),
                    ),
                    _ => {}
                }
            }
            for a in &refs.1 {
                match term_kind(a) {
                    None => push(
                        Kind::Obligation,
                        id,
                        "undefined",
                        format!("activity {a} is not a term"),
                        Some(format!("term:{a}")),
                    ),
                    Some(k) if k != "activity" => push(
                        Kind::Obligation,
                        id,
                        "kind",
                        format!("{a} is a term of kind {k}, not an activity"),
                        Some(format!("term:{a}")),
                    ),
                    _ => {}
                }
            }
            for p in &refs.2 {
                match self.obj(Kind::Parameter, p) {
                    None => push(
                        Kind::Obligation,
                        id,
                        "undefined",
                        format!("parameter {p} does not exist"),
                        Some(format!("parameter:{p}")),
                    ),
                    Some(pv) if !numeric(pv.get("kind").and_then(Value::as_str).unwrap_or("")) => {
                        push(
                            Kind::Obligation,
                            id,
                            "kind",
                            format!("parameter {p} is not numeric"),
                            Some(format!("parameter:{p}")),
                        )
                    }
                    _ => {}
                }
            }
            for (attr, param) in comparisons(o.get("applies_if").unwrap_or(&Value::Null)) {
                let au = self.obj(Kind::Term, &attr).and_then(|t| t.get("unit"));
                let pu = self.obj(Kind::Parameter, &param).and_then(|t| t.get("unit"));
                if let (Some(au), Some(pu)) = (au, pu) {
                    if au != pu {
                        push(
                            Kind::Obligation,
                            id,
                            "unit",
                            format!("attribute {attr} and parameter {param} have different units"),
                            Some(format!("parameter:{param}")),
                        );
                    }
                }
            }
            if let Some(p) = deadline_param(o) {
                match self.obj(Kind::Parameter, &p) {
                    None => push(
                        Kind::Obligation,
                        id,
                        "undefined",
                        format!("deadline parameter {p} does not exist"),
                        Some(format!("parameter:{p}")),
                    ),
                    Some(pv) if pv.get("kind").and_then(Value::as_str) != Some("days") => push(
                        Kind::Obligation,
                        id,
                        "kind",
                        format!("deadline parameter {p} is not of kind days"),
                        Some(format!("parameter:{p}")),
                    ),
                    _ => {}
                }
            }
            if let Some(c) = o.get("choice") {
                let (mn, mx) = (
                    c.get("min").and_then(Value::as_str).unwrap_or(""),
                    c.get("max").and_then(Value::as_str).unwrap_or(""),
                );
                match (self.obj(Kind::Parameter, mn), self.obj(Kind::Parameter, mx)) {
                    (Some(a), Some(b)) => {
                        let (ka, kb) = (
                            a.get("kind").and_then(Value::as_str).unwrap_or(""),
                            b.get("kind").and_then(Value::as_str).unwrap_or(""),
                        );
                        if ka != kb || !numeric(ka) {
                            push(
                                Kind::Obligation,
                                id,
                                "kind",
                                format!("choice parameters {mn} and {mx} are not of one numeric kind"),
                                Some(format!("parameter:{mn}")),
                            );
                        } else if int_str(a.get("value").unwrap_or(&Value::Null))
                            > int_str(b.get("value").unwrap_or(&Value::Null))
                        {
                            push(
                                Kind::Obligation,
                                id,
                                "tier",
                                format!("choice min {mn} exceeds max {mx}"),
                                Some(format!("parameter:{mn}")),
                            );
                        }
                    }
                    _ => {
                        let miss = if self.obj(Kind::Parameter, mn).is_none() { mn } else { mx };
                        push(
                            Kind::Obligation,
                            id,
                            "undefined",
                            format!("choice parameter {miss} does not exist"),
                            Some(format!("parameter:{miss}")),
                        );
                    }
                }
            }
            if let Some(ov) = o.get("overrides").and_then(Value::as_arr) {
                for x in ov.iter().filter_map(Value::as_str) {
                    match self.get(Kind::Obligation, x) {
                        None => push(
                            Kind::Obligation,
                            id,
                            "undefined",
                            format!("overridden obligation {x} does not exist"),
                            Some(format!("obligation:{x}")),
                        ),
                        Some(t) if t.owner != e.owner && t.level >= e.level => push(
                            Kind::Obligation,
                            id,
                            "owner",
                            format!("overridden obligation {x} belongs to {}, which {} does not outrank", t.owner, e.owner),
                            Some(format!("obligation:{x}")),
                        ),
                        _ => {}
                    }
                }
            }
            let has_choice = o.get("choice").is_some();
            let has_deadline = o.get("deadline").is_some();
            match s("tier").as_str() {
                "executable" if has_choice => push(
                    Kind::Obligation,
                    id,
                    "tier",
                    "an executable obligation has no choice".into(),
                    None,
                ),
                "executable" if s("kind") == "must_report" && !has_deadline => push(
                    Kind::Obligation,
                    id,
                    "tier",
                    "an executable report has a deadline".into(),
                    None,
                ),
                "parameterized" if !has_choice => push(
                    Kind::Obligation,
                    id,
                    "tier",
                    "a parameterized obligation has a choice".into(),
                    None,
                ),
                "principle" if has_choice || has_deadline => push(
                    Kind::Obligation,
                    id,
                    "tier",
                    "a principle has neither choice nor deadline".into(),
                    None,
                ),
                _ => {}
            }
        }
        // C6: override cycles.
        let edges: BTreeMap<&String, Vec<String>> = self
            .iter(Kind::Obligation)
            .map(|(id, e)| {
                (
                    id,
                    e.obj
                        .get("overrides")
                        .and_then(Value::as_arr)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .filter(|x| self.get(Kind::Obligation, x).is_some())
                        .map(str::to_string)
                        .collect(),
                )
            })
            .collect();
        let reachable = |from: &String| -> BTreeSet<String> {
            let mut seen = BTreeSet::new();
            let mut stack: Vec<String> = edges.get(from).cloned().unwrap_or_default();
            while let Some(n) = stack.pop() {
                if seen.insert(n.clone()) {
                    stack.extend(edges.get(&n).cloned().unwrap_or_default());
                }
            }
            seen
        };
        let reach_of: BTreeMap<&String, BTreeSet<String>> =
            edges.keys().map(|n| (*n, reachable(n))).collect();
        let mut reported = BTreeSet::new();
        for (n, r) in &reach_of {
            if !r.contains(*n) || reported.contains(*n) {
                continue;
            }
            let ring: BTreeSet<String> = r
                .iter()
                .filter(|m| reach_of.get(m).is_some_and(|rm| rm.contains(*n)))
                .cloned()
                .collect();
            reported.extend(ring.iter().cloned());
            let top = ring.iter().max().unwrap();
            let target = edges[top].iter().filter(|x| ring.contains(*x)).min().unwrap();
            let names: Vec<&str> = ring.iter().map(String::as_str).collect();
            push(
                Kind::Obligation,
                top,
                "conflict",
                format!("obligations {} override one another in a ring", names.join(", ")),
                Some(format!("obligation:{target}")),
            );
        }
        // C6: opposite duties without override.
        let obs: Vec<(&String, &Entry)> = self.iter(Kind::Obligation).collect();
        for (i, (id1, e1)) in obs.iter().enumerate() {
            for (id2, e2) in obs.iter().skip(i + 1) {
                let g = |e: &Entry, k: &str| e.obj.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                if g(e1, "action") != g(e2, "action")
                    || (g(e1, "kind") == "must_not") == (g(e2, "kind") == "must_not")
                {
                    continue;
                }
                if !self.on_one_chain(&g(e1, "subject"), &g(e2, "subject")) {
                    continue;
                }
                let lists = |e: &Entry, other: &str| {
                    e.obj
                        .get("overrides")
                        .and_then(Value::as_arr)
                        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(other)))
                };
                if lists(e1, id2) || lists(e2, id1) {
                    continue;
                }
                push(
                    Kind::Obligation,
                    id2,
                    "conflict",
                    format!(
                        "opposite duty to obligation {id1} on action {}, and neither overrides the other",
                        g(e1, "action")
                    ),
                    Some(format!("obligation:{id1}")),
                );
            }
        }
        out.sort_by(|a, b| {
            (a.0, &a.1, &a.2.code, &a.2.refers, &a.2.detail).cmp(&(
                b.0,
                &b.1,
                &b.2.code,
                &b.2.refers,
                &b.2.detail,
            ))
        });
        out.into_iter().map(|x| x.2).collect()
    }

    /// Ancestors nearest first; `None` if the chain loops or breaks.
    pub fn ancestors(&self, class: &str) -> Option<Vec<String>> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::from([class.to_string()]);
        let mut cur = class.to_string();
        while let Some(p) = self
            .obj(Kind::Class, &cur)
            .and_then(|c| c.get("parent"))
            .and_then(Value::as_str)
        {
            if !seen.insert(p.to_string()) {
                return None;
            }
            self.get(Kind::Class, p)?;
            out.push(p.to_string());
            cur = p.to_string();
        }
        Some(out)
    }

    /// Whether two classes lie on one parent chain.
    pub fn on_one_chain(&self, a: &str, b: &str) -> bool {
        a == b
            || self.ancestors(a).is_some_and(|x| x.iter().any(|c| c == b))
            || self.ancestors(b).is_some_and(|x| x.iter().any(|c| c == a))
    }

    /// Canonical form of the body, as a snapshot shows it (spec sec. 6.5).
    pub fn to_value(&self) -> Value {
        let mut m = BTreeMap::new();
        for k in Kind::ALL {
            let entries: BTreeMap<String, Value> = self
                .iter(k)
                .map(|(id, e)| {
                    (
                        id.clone(),
                        obj([
                            ("object", e.obj.clone()),
                            ("owner", Value::from(e.owner.as_str())),
                            ("act", Value::from(e.act.as_str())),
                        ]),
                    )
                })
                .collect();
            let key = match k {
                Kind::Term => "terms",
                Kind::Class => "classes",
                Kind::Parameter => "parameters",
                Kind::Obligation => "obligations",
            };
            m.insert(key.to_string(), Value::Obj(entries));
        }
        m.insert(
            "entrenched".into(),
            Value::Arr(self.entrenched.iter().map(|(k, id)| Value::from(path_of(*k, id))).collect()),
        );
        let excepted = self.excepted.iter().map(|(d, m)| {
            (
                d.clone(),
                Value::Obj(
                    m.iter()
                        .map(|(e, s)| (e.clone(), Value::Arr(s.iter().map(|c| Value::from(c.as_str())).collect())))
                        .collect(),
                ),
            )
        });
        m.insert("excepted".into(), Value::Obj(excepted.collect()));
        let guards: BTreeMap<String, Value> = self
            .guard_any
            .iter()
            .filter(|k| self.entrenched.contains(*k))
            .map(|(k, id)| (path_of(*k, id), Value::from("any")))
            .collect();
        if !guards.is_empty() {
            m.insert("guards".into(), Value::Obj(guards));
        }
        Value::Obj(m)
    }
}

/// The `(attribute, parameter)` pairs a predicate compares.
pub fn comparisons(p: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    fn walk(p: &Value, out: &mut Vec<(String, String)>) {
        let Some(o) = p.as_obj() else { return };
        for key in ["all", "any"] {
            if let Some(a) = o.get(key).and_then(Value::as_arr) {
                a.iter().for_each(|x| walk(x, out));
            }
        }
        if let Some(x) = o.get("not") {
            walk(x, out);
        }
        if let (Some(a), Some(p)) = (
            o.get("attr").and_then(Value::as_str),
            o.get("param").and_then(Value::as_str),
        ) {
            out.push((a.to_string(), p.to_string()));
        }
    }
    walk(p, &mut out);
    out
}

/// Whether an obligation kind forbids.
pub fn forbids(kind: &str) -> bool {
    kind == "must_not"
}

fn lists(o: &Value, id: &str) -> bool {
    o.get("overrides")
        .and_then(Value::as_arr)
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(id)))
}

fn surface(o: &Value) -> Value {
    let mut o = o.clone();
    for k in ["text", "overrides"] {
        o.as_obj_mut().unwrap().remove(k);
    }
    o
}

/// Detail of a weakening finding; `once` names the later act it appears after.
pub fn weakening(oid: &str, owner: &str, once: Option<&str>) -> String {
    let lead = once.map(|a| format!("once {a} takes effect, ")).unwrap_or_default();
    format!("{lead}the act weakens obligation {oid}, entrenched by {owner}, without its rule")
}
