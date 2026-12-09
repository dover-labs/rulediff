// SPDX-License-Identifier: Apache-2.0
//! The ledger: genesis, issuer keys, census, acts, interpretation layers, timeline,
//! and act-level checks C1-C3, C8, and C11 (spec sec. 4, sec. 5; interp-layer-v1).

use crate::body::{weakened, ActView, Body, Entrenchment};
use crate::interp::InterpState;
use crate::model::{parse_op_with_profile, Kind, VocabularyProfile};
use crate::views;
use crate::{err, exact, field, get_arr, get_str, int_str, record_id, signers, valid_id, Finding, Res};
use envelope::json::{format_timestamp, obj, parse_timestamp, Value};
use envelope::keys::PublicKey;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct Issuer {
    pub id: String,
    pub name: String,
    pub rank: u64,
    pub instruments: Vec<String>,
    pub keys: BTreeMap<String, PublicKey>,
    pub threshold: usize,
    pub entrenchment: Option<Entrenchment>,
}

/// An enacted act in the timeline.
#[derive(Clone, Debug)]
pub struct Act {
    pub act_id: String,
    pub issuer: String,
    /// Time the act entered the ledger: entrenchment delays run from it (spec sec. 5.2 C9).
    pub entered_at: i64,
    pub published_at: i64,
    pub in_force_from: i64,
    pub record: Value,
    /// Entry sequence index in the ledger.
    pub seq: usize,
}

impl Act {
    pub fn key(&self) -> (i64, i64, String) {
        (self.in_force_from, self.published_at, self.act_id.clone())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub accepted: bool,
    pub reason: String,
    /// Drafting check findings for an act (accepted or refused).
    pub findings: Option<Vec<Finding>>,
    /// Records produced by the entry (`rp.report/1`).
    pub outputs: Vec<Value>,
}

#[derive(Clone, Default)]
pub struct Ledger {
    pub network: String,
    pub profile: VocabularyProfile,
    pub genesis_at: Option<i64>,
    pub issuers: BTreeMap<String, Issuer>,
    pub census_keys: BTreeMap<String, PublicKey>,
    /// Latest census: class -> count, and its `at` (spec sec. 4.4).
    pub census: BTreeMap<String, u64>,
    pub census_at: Option<i64>,
    /// Enacted acts in timeline order (spec sec. 5.1 item 2).
    pub timeline: Vec<Act>,
    pub now: i64,
    pub entry_times: Vec<i64>,
    pub outcomes: Vec<Outcome>,
    /// Verified interpretation layers keyed by `layer_id` (spec/interp-layer-v1.md).
    pub interp_layers: BTreeMap<String, InterpState>,
}

/// ISO 8601 duration in seconds, with Y = 365 days and M = 30 days (spec sec. 2).
pub fn duration(s: &str) -> Option<i64> {
    let rest = s.strip_prefix('P')?;
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };
    let mut total = 0i64;
    let mut any = false;
    let mut eat = |part: &str, units: &[(char, i64)]| -> Option<()> {
        let mut num = String::new();
        let mut idx = 0;
        for c in part.chars() {
            if c.is_ascii_digit() {
                num.push(c);
                continue;
            }
            let pos = units.iter().position(|u| u.0 == c)?;
            if pos < idx || num.is_empty() {
                return None;
            }
            idx = pos + 1;
            total = total.checked_add(num.parse::<i64>().ok()?.checked_mul(units[pos].1)?)?;
            num.clear();
            any = true;
        }
        num.is_empty().then_some(())
    };
    eat(date, &[('Y', 365 * 86400), ('M', 30 * 86400), ('D', 86400)])?;
    if let Some(t) = time {
        if t.is_empty() {
            return None;
        }
        eat(t, &[('H', 3600), ('M', 60), ('S', 1)])?;
    }
    any.then_some(total)
}

fn ts(v: &Value, k: &str) -> Res<i64> {
    parse_timestamp(get_str(v, k)?).ok_or_else(|| format!("{k} is not a timestamp"))
}

fn int(v: &Value, k: &str) -> Res<u64> {
    int_str(field(v, k)?).ok_or_else(|| format!("{k} is not an integer string"))
}

fn issuer_id_ok(s: &str) -> bool {
    (2..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

fn instrument_ok(s: &str) -> bool {
    (1..=16).contains(&s.len())
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn keys_of(v: &Value, k: &str) -> Res<BTreeMap<String, PublicKey>> {
    let mut m = BTreeMap::new();
    for x in get_arr(v, k)? {
        let pk = PublicKey::from_hex(x.as_str().ok_or("keys are hex public keys")?)
            .ok_or("invalid public key")?;
        if m.insert(pk.key_id(), pk).is_some() {
            return err("a key is listed twice");
        }
    }
    if m.is_empty() {
        return err(format!("{k} is not empty"));
    }
    Ok(m)
}

impl Ledger {
    pub fn new(network: &str) -> Self {
        Ledger { network: network.into(), ..Default::default() }
    }

    fn rank(&self, issuer: &str) -> u64 {
        self.issuers.get(issuer).map(|i| i.rank).unwrap_or(0)
    }

    fn has_entrenchment_rule(&self, issuer: &str) -> bool {
        self.issuers.get(issuer).and_then(|i| i.entrenchment).is_some()
    }

    fn all_issuer_keys(&self) -> BTreeMap<String, PublicKey> {
        let mut keys = BTreeMap::new();
        for iss in self.issuers.values() {
            keys.extend(iss.keys.clone());
        }
        keys
    }

    /// Apply one ledger entry. A refused entry changes nothing.
    pub fn apply(&mut self, time: i64, record: &Value) -> Outcome {
        let o = if self.genesis_at.is_some() && time < self.now {
            Outcome {
                accepted: false,
                reason: "ledger time runs backwards".into(),
                findings: None,
                outputs: vec![],
            }
        } else {
            self.dispatch(time, record)
        };
        if o.accepted {
            self.now = time;
            self.entry_times.push(time);
        }
        self.outcomes.push(o.clone());
        o
    }

    fn dispatch(&mut self, time: i64, v: &Value) -> Outcome {
        let refuse = |r: String| Outcome { accepted: false, reason: r, findings: None, outputs: vec![] };
        let schema = v.get("schema").and_then(Value::as_str).unwrap_or("");
        if schema != "rp.genesis/1" && self.genesis_at.is_none() {
            return refuse("no genesis yet".into());
        }
        if v.get("network").and_then(Value::as_str) != Some(self.network.as_str()) {
            return refuse("network is not the ledger's".into());
        }
        let r = match schema {
            "rp.genesis/1" => self.on_genesis(time, v),
            "rp.issuer-keys/1" => self.on_issuer_keys(time, v),
            "rp.census/1" => self.on_census(time, v),
            "rp.act/1" => return self.on_act(time, v),
            "rp.interp-layer/1" => self.on_interp_layer(v),
            "rp.interp-diff/1" => self.on_interp_diff(v),
            other => err(format!("unknown schema {other}")),
        };
        match r {
            Ok(()) => Outcome { accepted: true, reason: String::new(), findings: None, outputs: vec![] },
            Err(e) => refuse(e),
        }
    }

    fn on_interp_layer(&mut self, v: &Value) -> Res<()> {
        let keys = self.all_issuer_keys();
        let state = InterpState::from_signed_layer(v, &self.network, &keys)?;
        if self.interp_layers.contains_key(&state.layer.layer_id) {
            return err(format!("interp layer {} already exists", state.layer.layer_id));
        }
        self.interp_layers.insert(state.layer.layer_id.clone(), state);
        Ok(())
    }

    fn on_interp_diff(&mut self, v: &Value) -> Res<()> {
        let lid = get_str(v, "layer_id")?;
        let keys = self.all_issuer_keys();
        let state = self
            .interp_layers
            .get_mut(lid)
            .ok_or_else(|| format!("unknown interp layer {lid}"))?;
        state.apply_diff(v, &keys)?;
        Ok(())
    }

    fn on_genesis(&mut self, time: i64, v: &Value) -> Res<()> {
        exact(
            v,
            &["schema", "network", "created_at", "issuers", "census_sources", "sig_set"],
            &["profile"],
        )?;
        if self.genesis_at.is_some() {
            return err("genesis is already set");
        }
        let profile = match v.get("profile") {
            Some(pv) => VocabularyProfile::from_value(pv)?,
            None => VocabularyProfile::br_bcb_v1(),
        };
        let at = ts(v, "created_at")?;
        if at > time {
            return err("created_at is after the entry's time");
        }
        let mut issuers = BTreeMap::new();
        let mut all_keys = BTreeMap::new();
        for x in get_arr(v, "issuers")? {
            exact(
                x,
                &["id", "name", "rank", "instruments", "keys", "threshold"],
                &["entrenchment"],
            )?;
            let id = get_str(x, "id")?.to_string();
            if !issuer_id_ok(&id) {
                return err(format!("issuer id {id:?} is not [A-Z][A-Z0-9-]{{1,31}}"));
            }
            let mut instruments = Vec::new();
            for i in get_arr(x, "instruments")? {
                let s = i
                    .as_str()
                    .filter(|s| instrument_ok(s))
                    .ok_or("instruments match [A-Z][A-Z0-9]{0,15}")?;
                if instruments.iter().any(|y| y == s) {
                    return err("an instrument is listed twice");
                }
                instruments.push(s.to_string());
            }
            if instruments.is_empty() {
                return err("an issuer has at least one instrument");
            }
            let keys = keys_of(x, "keys")?;
            let threshold = usize::try_from(int(x, "threshold")?)
                .ok()
                .filter(|&t| t > 0 && t <= keys.len())
                .ok_or("threshold is between 1 and the number of keys")?;
            let entrenchment = match x.get("entrenchment") {
                None => None,
                Some(e) => {
                    exact(e, &["majority_bp", "delay", "members"], &[])?;
                    let m = int(e, "majority_bp")?;
                    if m == 0 || m > 10_000 {
                        return err("majority_bp is between 1 and 10000");
                    }
                    let members = int(e, "members")?;
                    if members == 0 {
                        return err("members is at least 1");
                    }
                    Some(Entrenchment {
                        majority_bp: m,
                        delay: duration(get_str(e, "delay")?).ok_or("delay is an ISO 8601 duration")?,
                        members,
                    })
                }
            };
            if keys.keys().any(|k| all_keys.contains_key(k)) {
                return err("a key belongs to one issuer only");
            }
            all_keys.extend(keys.clone());
            let iss = Issuer {
                id: id.clone(),
                name: get_str(x, "name")?.into(),
                rank: int(x, "rank")?,
                instruments,
                keys,
                threshold,
                entrenchment,
            };
            if issuers.insert(id, iss).is_some() {
                return err("an issuer is listed twice");
            }
        }
        if issuers.is_empty() {
            return err("genesis lists at least one issuer");
        }
        let census_keys = if get_arr(v, "census_sources")?.is_empty() {
            BTreeMap::new()
        } else {
            keys_of(v, "census_sources")?
        };
        if census_keys.keys().any(|k| all_keys.contains_key(k)) {
            return err("a census source key is not an issuer key");
        }
        let s = signers(v, &all_keys)?;
        for i in issuers.values() {
            if s.iter().filter(|k| i.keys.contains_key(*k)).count() < i.threshold {
                return err(format!("genesis lacks the threshold of issuer {}", i.id));
            }
        }
        self.profile = profile;
        self.issuers = issuers;
        self.census_keys = census_keys;
        self.genesis_at = Some(at);
        Ok(())
    }

    fn on_issuer_keys(&mut self, time: i64, v: &Value) -> Res<()> {
        exact(v, &["schema", "network", "issuer", "keys", "threshold", "at", "sig_set"], &[])?;
        let id = get_str(v, "issuer")?;
        let cur = self.issuers.get(id).ok_or("unknown issuer")?.clone();
        if ts(v, "at")? > time {
            return err("at is after the entry's time");
        }
        let keys = keys_of(v, "keys")?;
        let threshold = usize::try_from(int(v, "threshold")?)
            .ok()
            .filter(|&t| t > 0 && t <= keys.len())
            .ok_or("threshold is between 1 and the number of keys")?;
        if self.issuers.values().any(|o| o.id != id && keys.keys().any(|k| o.keys.contains_key(k)))
            || keys.keys().any(|k| self.census_keys.contains_key(k))
        {
            return err("a key belongs to one issuer only, and never to a census source");
        }
        let mut both = cur.keys.clone();
        both.extend(keys.clone());
        let s = signers(v, &both)?;
        if s.iter().filter(|k| cur.keys.contains_key(*k)).count() < cur.threshold {
            return err("signed by fewer than the current threshold of current keys");
        }
        if s.iter().filter(|k| keys.contains_key(*k)).count() < threshold {
            return err("signed by fewer than the new threshold of new keys");
        }
        let i = self.issuers.get_mut(id).unwrap();
        i.keys = keys;
        i.threshold = threshold;
        Ok(())
    }

    fn on_census(&mut self, time: i64, v: &Value) -> Res<()> {
        exact(v, &["schema", "network", "at", "counts", "source", "sig"], &[])?;
        let at = ts(v, "at")?;
        if at > time {
            return err("at is after the entry's time");
        }
        if self.census_at.is_some_and(|p| at < p) {
            return err("at is before the current census's");
        }
        let src = get_str(v, "source")?;
        let pk = self.census_keys.get(src).ok_or("source is not a census source")?.clone();
        let s = signers(v, &BTreeMap::from([(src.to_string(), pk)]))?;
        if s != vec![src.to_string()] {
            return err("a census is signed by its source");
        }
        let mut counts = BTreeMap::new();
        for (k, x) in field(v, "counts")?.as_obj().ok_or("counts is an object")? {
            if !valid_id(k) {
                return err("counts are keyed by class ids");
            }
            counts.insert(k.clone(), int_str(x).ok_or("counts are integer strings")?);
        }
        self.census = counts;
        self.census_at = Some(at);
        Ok(())
    }

    // Acts

    fn on_act(&mut self, time: i64, v: &Value) -> Outcome {
        let refuse = |r: String| Outcome { accepted: false, reason: r, findings: None, outputs: vec![] };
        let mut act = match self.parse_act(v) {
            Ok(a) => a,
            Err(e) => return refuse(e),
        };
        act.entered_at = time;
        act.seq = self.outcomes.len();
        let status = get_str(v, "status").unwrap_or("").to_string();
        let (findings, lapses) = self.check(&act, time);
        if (status == "enacted" && !findings.is_empty())
            || findings.iter().any(|f| f.code == "signature")
        {
            let f = &findings[0];
            return Outcome {
                accepted: false,
                reason: format!("{} at {}: {}", f.code, f.path, f.detail),
                findings: Some(findings),
                outputs: vec![],
            };
        }
        let report = self.report(&act, &status, &findings, &lapses);
        if status == "enacted" {
            self.timeline.push(act);
            self.timeline.sort_by_key(Act::key);
        }
        Outcome {
            accepted: true,
            reason: String::new(),
            findings: Some(findings),
            outputs: vec![report],
        }
    }

    fn parse_act(&self, v: &Value) -> Res<Act> {
        exact(
            v,
            &[
                "schema",
                "network",
                "act_id",
                "issuer",
                "instrument",
                "number",
                "year",
                "status",
                "published_at",
                "in_force_from",
                "ops",
                "sig_set",
            ],
            &["purpose", "enactment", "text"],
        )?;
        let status = get_str(v, "status")?;
        if status != "proposed" && status != "enacted" {
            return err("status is proposed or enacted");
        }
        int(v, "number")?;
        int(v, "year")?;
        get_str(v, "instrument")?;
        get_arr(v, "ops")?;
        if let Some(t) = v.get("text") {
            t.as_str().ok_or("text is a string")?;
        }
        if let Some(p) = v.get("purpose") {
            exact(p, &["objective", "indicators"], &[])?;
            get_str(p, "objective")?;
            for i in get_arr(p, "indicators")? {
                exact(i, &["id", "metric", "source", "baseline", "target", "direction", "review_at"], &[])?;
                let id = get_str(i, "id")?;
                if !valid_id(id) {
                    return err("indicator ids are ids");
                }
                for k in ["metric", "source", "baseline", "target"] {
                    get_str(i, k)?;
                }
                if !matches!(get_str(i, "direction")?, "increase" | "decrease") {
                    return err("direction is increase or decrease");
                }
                ts(i, "review_at")?;
            }
        }
        if let Some(e) = v.get("enactment") {
            exact(e, &["body", "members", "votes_for", "votes_against", "abstentions", "record_ref"], &[])?;
            get_str(e, "body")?;
            get_str(e, "record_ref")?;
            let (m, f, a, ab) = (
                int(e, "members")?,
                int(e, "votes_for")?,
                int(e, "votes_against")?,
                int(e, "abstentions")?,
            );
            if m == 0 || f.checked_add(a).and_then(|x| x.checked_add(ab)).is_none_or(|x| x > m) {
                return err("votes total at most the members");
            }
        }
        Ok(Act {
            act_id: get_str(v, "act_id")?.into(),
            issuer: get_str(v, "issuer")?.into(),
            entered_at: 0,
            published_at: ts(v, "published_at")?,
            in_force_from: ts(v, "in_force_from")?,
            record: v.clone(),
            seq: 0,
        })
    }

    /// Whether `act` meets `owner`'s entrenchment rule (spec sec. 5.2 C9).
    fn meets_entrenchment(&self, act: &Act, owner: &str) -> bool {
        let Some(r) = self.issuers.get(owner).and_then(|i| i.entrenchment) else {
            return false;
        };
        let Some(e) = act.record.get("enactment") else { return false };
        let (Some(m), Some(f)) = (e.get("members").and_then(int_str), e.get("votes_for").and_then(int_str)) else {
            return false;
        };
        m == r.members
            && (f as u128) * 10_000 >= (m as u128) * (r.majority_bp as u128)
            && (act.in_force_from as i128) - (act.entered_at as i128) >= (r.delay as i128)
    }

    fn step(&self, body: &mut Body, act: &Act) -> Vec<Finding> {
        let rank = self.rank(&act.issuer);
        let has_rule = self.has_entrenchment_rule(&act.issuer);
        let meets = |owner: &str| self.meets_entrenchment(act, owner);
        let ops = act.record.get("ops").and_then(Value::as_arr).map(|a| a.as_slice()).unwrap_or(&[]);
        let view = ActView {
            act_id: &act.act_id,
            issuer: &act.issuer,
            rank,
            ops,
            has_rule,
            meets: &meets,
            profile: &self.profile,
        };
        let mut f = body.apply(&view);
        f.extend(body.validate());
        f
    }

    fn replay(&self, body: &mut Body, act: &Act) -> bool {
        let saved = body.clone();
        if self.step(body, act).is_empty() {
            true
        } else {
            *body = saved;
            false
        }
    }

    pub fn around(&self, x: &Act) -> (Body, Body) {
        let before = self.body_before(&x.key());
        let mut after = before.clone();
        self.replay(&mut after, x);
        (before, after)
    }

    pub fn body_before(&self, key: &(i64, i64, String)) -> Body {
        let mut b = Body::default();
        for a in self.timeline.iter().filter(|a| a.key() < *key) {
            self.replay(&mut b, a);
        }
        b
    }

    pub fn body_at(&self, t: i64) -> Body {
        self.replay_to(t).0
    }

    pub fn replay_to(&self, t: i64) -> (Body, Vec<String>) {
        let mut b = Body::default();
        let mut lapsed = Vec::new();
        for a in self.timeline.iter().filter(|a| a.in_force_from <= t) {
            if !self.replay(&mut b, a) {
                lapsed.push(a.act_id.clone());
            }
        }
        (b, lapsed)
    }

    /// Run all checks on an act entering at `time` (spec sec. 5.2).
    pub fn check(&self, act: &Act, time: i64) -> (Vec<Finding>, Vec<String>) {
        let v = &act.record;
        let mut out = Vec::new();
        let a = |code: &str, detail: String| Finding::new(code, "act", detail);
        // C1
        let instrument = get_str(v, "instrument").unwrap_or("");
        match self.issuers.get(&act.issuer) {
            None => return (vec![a("signature", format!("unknown issuer {}", act.issuer))], vec![]),
            Some(i) => {
                if !i.instruments.iter().any(|x| x == instrument) {
                    out.push(a("signature", format!("{} does not issue {instrument}", i.id)));
                }
                match signers(v, &i.keys) {
                    Err(e) => out.push(a("signature", e)),
                    Ok(s) if s.len() < i.threshold => {
                        out.push(a("signature", format!("{} of {} required signatures", s.len(), i.threshold)))
                    }
                    _ => {}
                }
            }
        }
        // C2
        let number = get_str(v, "number").unwrap_or("");
        let year = get_str(v, "year").unwrap_or("");
        let want = format!("{}-{instrument}-{number}-{year}", act.issuer);
        if act.act_id != want {
            out.push(a("act_id", format!("act_id is {want}")));
        }
        if format_timestamp(act.published_at).get(..4) != Some(year) {
            out.push(a("act_id", "year is the year of published_at".into()));
        }
        if self.timeline.iter().any(|x| x.act_id == act.act_id) {
            out.push(a("act_id", format!("{} is already enacted", act.act_id)));
        }
        // C3
        if act.published_at > time {
            out.push(a("time", "published_at is after the entry's time".into()));
        }
        if act.in_force_from <= time {
            out.push(a(
                "time",
                "in_force_from is not after the entry's time: the past and the present are frozen".into(),
            ));
        }
        // C8
        let ops = v.get("ops").and_then(Value::as_arr).map(|a| a.as_slice()).unwrap_or(&[]);
        let touches_obligations = ops
            .iter()
            .any(|o| matches!(o.get("op").and_then(Value::as_str), Some("put_obligation" | "revoke_obligation")));
        if touches_obligations {
            match v.get("purpose") {
                None => out.push(a("purpose", "an act that changes obligations declares its purpose".into())),
                Some(p) => {
                    let inds = p.get("indicators").and_then(Value::as_arr).cloned().unwrap_or_default();
                    if inds.is_empty() {
                        out.push(a("purpose", "a purpose has at least one indicator".into()));
                    }
                    let mut seen = BTreeSet::new();
                    for i in &inds {
                        let id = i.get("id").and_then(Value::as_str).unwrap_or("");
                        if !seen.insert(id.to_string()) {
                            out.push(a("purpose", format!("indicator {id} is listed twice")));
                        }
                        if i.get("review_at")
                            .and_then(Value::as_str)
                            .and_then(parse_timestamp)
                            .is_some_and(|r| r <= act.in_force_from)
                        {
                            out.push(a(
                                "purpose",
                                format!("indicator {id} is due for review no later than the act takes effect"),
                            ));
                        }
                    }
                }
            }
        }
        // C4-C10 at candidate position, then C11 and pending reach checks.
        let key = act.key();
        let mut body = self.body_before(&key);
        let mut base = body.clone();
        let mut without = body.clone();
        let act_rank = self.rank(&act.issuer);
        let takeovers: Vec<(usize, (Kind, String), u64)> = {
            let ops = act.record.get("ops").and_then(Value::as_arr).cloned().unwrap_or_default();
            ops.iter()
                .enumerate()
                .filter_map(|(i, op)| {
                    let (name, kind, id, _) = parse_op_with_profile(op, &self.profile).ok()?;
                    if !(name.starts_with("put_") || name.starts_with("revoke_")) {
                        return None;
                    }
                    let _e = body.get(kind, &id).filter(|e| e.owner != act.issuer)?;
                    Some((i, (kind, id), act_rank))
                })
                .collect()
        };
        let entrenched_at_start = body.entrenched.clone();
        let guards_at_start = body.guard_any.clone();
        out.extend(self.step(&mut body, act));
        let meets = |owner: &str| self.meets_entrenchment(act, owner);
        let reported: BTreeSet<String> = out
            .iter()
            .filter(|f| f.code == "entrenched" && f.path.starts_with("obligation:"))
            .map(|f| f.path.clone())
            .collect();
        let (mut c11, mut pending) = (None, None);
        let mut lapses = Vec::new();
        let mut raced = None;
        for later in self.timeline.iter().filter(|x| x.key() > key) {
            let on_base = self.replay(&mut base, later);
            if !on_base {
                self.replay(&mut without, later);
                continue;
            }
            let without_before = without.clone();
            let whole = self.replay(&mut without, later);
            let present: BTreeSet<(String, String, Option<String>)> = body
                .validate()
                .into_iter()
                .map(|f| (f.code, f.path, f.refers))
                .collect();
            let saved = body.clone();
            let later_rank = self.rank(&later.issuer);
            let f = self.step(&mut body, later);
            let new: Vec<&Finding> = f
                .iter()
                .filter(|x| !present.contains(&(x.code.clone(), x.path.clone(), x.refers.clone())))
                .collect();
            if let Some(first) = new.first() {
                body = saved;
                if later_rank < act_rank {
                    without = without_before;
                    lapses.push(later.act_id.clone());
                } else if c11.is_none() {
                    c11 = Some(
                        Finding::new(
                            "breaks_pending",
                            "act",
                            format!("{} would fail {} at {}: {}", later.act_id, first.code, first.path, first.detail),
                        )
                        .refer(format!("act:{}", later.act_id)),
                    );
                }
            } else if !whole {
                body = saved;
            }
            let lapsed_now = lapses.last() == Some(&later.act_id);
            if raced.is_none() && whole && !lapsed_now {
                let protected: Vec<String> = without
                    .entrenched
                    .iter()
                    .filter(|(k, _)| *k == Kind::Obligation)
                    .map(|(_, id)| id.clone())
                    .collect();
                'race: for oid in &protected {
                    let Some(e) = without.get(Kind::Obligation, oid) else { continue };
                    if e.owner == act.issuer {
                        continue;
                    }
                    let objects = without.reach(oid, &e.obj).objects();
                    for (i, obj, level) in &takeovers {
                        if *level == e.level
                            && objects.contains(obj)
                            && !out.iter().any(|f| f.path == format!("ops[{i}]"))
                        {
                            raced = Some(
                                Finding::new(
                                    "entrenched",
                                    format!("ops[{i}]"),
                                    format!(
                                        "{} is in the reach of obligation {oid}, entrenched, once {} takes effect at {}; a peer of its owner may not take it over first",
                                        crate::body::path_of(obj.0, &obj.1),
                                        later.act_id,
                                        format_timestamp(later.in_force_from)
                                    ),
                                )
                                .refer(format!("obligation:{oid}")),
                            );
                            break 'race;
                        }
                    }
                }
            }
            if pending.is_none() {
                if let Some((oid, owner)) =
                    weakened(&without, &body, &act.issuer, act_rank, &meets, &guards_at_start)
                        .into_iter()
                        .find(|(oid, _)| {
                            !reported.contains(&format!("obligation:{oid}"))
                                && entrenched_at_start.contains(&(Kind::Obligation, oid.clone()))
                        })
                {
                    pending = Some(
                        Finding::new(
                            "entrenched",
                            format!("obligation:{oid}"),
                            crate::body::weakening(&oid, &owner, Some(&later.act_id)),
                        )
                        .refer(format!("act:{}", later.act_id)),
                    );
                }
            }
            if c11.is_some() && pending.is_some() {
                break;
            }
        }
        out.extend(raced);
        out.extend(c11);
        out.extend(pending);
        (out, lapses)
    }

    fn report(&self, act: &Act, status: &str, findings: &[Finding], lapses: &[String]) -> Value {
        let key = act.key();
        let before = self.body_before(&key);
        let mut after = before.clone();
        self.step(&mut after, act);
        let changes = views::diff_with_profile(&before, &after, &self.profile);
        let name = views::name_with_profile(&act.act_id, &changes, &self.census, &self.profile);
        obj([
            ("schema", Value::from("rp.report/1")),
            ("act_id", Value::from(act.act_id.as_str())),
            ("act_digest", Value::from(record_id(&act.record).as_str())),
            ("status", Value::from(status)),
            ("in_force_from", Value::from(format_timestamp(act.in_force_from))),
            ("findings", Value::Arr(findings.iter().map(Finding::to_value).collect())),
            ("lapses", Value::Arr(lapses.iter().map(|x| Value::from(x.as_str())).collect())),
            ("changes", Value::Arr(changes.iter().map(|c| c.to_value()).collect())),
            ("name", Value::from(name)),
        ])
    }

    pub fn in_force(&self, t: i64) -> impl Iterator<Item = &Act> {
        self.timeline.iter().filter(move |a| a.in_force_from <= t)
    }
}

/// Target `(kind, id)` of an operation under `profile` (used by views for causes).
pub fn op_target(op: &Value, profile: &VocabularyProfile) -> Option<(Kind, String)> {
    parse_op_with_profile(op, profile).ok().map(|(_, k, id, _)| (k, id))
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    use crate::sign_set;
    use envelope::digest::hex;
    use envelope::keys::SecretKey;

    fn ts(s: &str) -> i64 {
        parse_timestamp(s).unwrap()
    }

    #[test]
    fn custom_vocabulary_profile_enforces_domains_and_emits_profile_verbs() {
        let sk = SecretKey::from_seed(&[91u8; 32]);
        let pk_hex = hex(sk.public().raw());
        let t0 = ts("2027-02-01T12:00:00Z");

        let custom_profile = obj([
            ("id", Value::from("energy-grid-v1")),
            (
                "domains",
                obj([
                    ("emissions", Value::from("EMISSIONS")),
                    ("grid_safety", Value::from("GRID SAFETY")),
                ]),
            ),
            (
                "verbs",
                obj([
                    ("forbid", Value::from("BANS")),
                    ("require", Value::from("MANDATES")),
                    ("revoke", Value::from("REPEALS")),
                    ("condition", Value::from("SCOPES")),
                    ("set", Value::from("SETS")),
                    ("extend_deadline", Value::from("EXTENDS")),
                    ("shorten_deadline", Value::from("SHORTENS")),
                    ("raise", Value::from("RAISES")),
                    ("lower", Value::from("LOWERS")),
                    ("widen_set", Value::from("EXPANDS")),
                    ("structural", Value::from("STRUCTURAL")),
                    ("editorial", Value::from("EDITORIAL")),
                ]),
            ),
        ]);

        let gen = sign_set(
            &obj([
                ("schema", Value::from("rp.genesis/1")),
                ("network", Value::from("rp:energy")),
                ("created_at", Value::from("2027-02-01T12:00:00Z")),
                ("profile", custom_profile),
                (
                    "issuers",
                    Value::Arr(vec![obj([
                        ("id", Value::from("GRID-AUTH")),
                        ("name", Value::from("Grid Authority")),
                        ("rank", Value::from("1")),
                        ("instruments", Value::Arr(vec![Value::from("ORD")])),
                        ("keys", Value::Arr(vec![Value::from(pk_hex.as_str())])),
                        ("threshold", Value::from("1")),
                    ])]),
                ),
                ("census_sources", Value::Arr(vec![])),
            ]),
            &[&sk],
        );

        let mut ledger = Ledger::new("rp:energy");
        assert!(ledger.apply(t0, &gen).accepted);
        assert_eq!(ledger.profile.id, "energy-grid-v1");

        // Domain outside custom profile fails schema.
        let bad_act = sign_set(
            &obj([
                ("schema", Value::from("rp.act/1")),
                ("network", Value::from("rp:energy")),
                ("act_id", Value::from("GRID-AUTH-ORD-1-2027")),
                ("issuer", Value::from("GRID-AUTH")),
                ("instrument", Value::from("ORD")),
                ("number", Value::from("1")),
                ("year", Value::from("2027")),
                ("status", Value::from("enacted")),
                ("published_at", Value::from("2027-02-01T12:00:10Z")),
                ("in_force_from", Value::from("2027-02-02T12:00:00Z")),
                (
                    "ops",
                    Value::Arr(vec![obj([
                        ("op", Value::from("put_parameter")),
                        (
                            "parameter",
                            obj([
                                ("id", Value::from("cap")),
                                ("kind", Value::from("count")),
                                ("unit", Value::from("tons")),
                                ("value", Value::from("100")),
                                ("domain", Value::from("privacidade")),
                                ("text", Value::from("Out-of-profile domain.")),
                            ]),
                        ),
                    ])]),
                ),
            ]),
            &[&sk],
        );
        let bad_out = ledger.apply(t0 + 10, &bad_act);
        assert!(!bad_out.accepted);
        assert_eq!(bad_out.findings.unwrap()[0].code, "schema");

        // Domain inside custom profile succeeds and emits profile verb + display name.
        let good_act = sign_set(
            &obj([
                ("schema", Value::from("rp.act/1")),
                ("network", Value::from("rp:energy")),
                ("act_id", Value::from("GRID-AUTH-ORD-2-2027")),
                ("issuer", Value::from("GRID-AUTH")),
                ("instrument", Value::from("ORD")),
                ("number", Value::from("2")),
                ("year", Value::from("2027")),
                ("status", Value::from("enacted")),
                ("published_at", Value::from("2027-02-01T12:00:20Z")),
                ("in_force_from", Value::from("2027-02-02T12:00:00Z")),
                (
                    "purpose",
                    obj([
                        ("objective", Value::from("Limit venting.")),
                        (
                            "indicators",
                            Value::Arr(vec![obj([
                                ("id", Value::from("vent-events")),
                                ("metric", Value::from("Events")),
                                ("source", Value::from("Telemetry")),
                                ("baseline", Value::from("10")),
                                ("target", Value::from("0")),
                                ("direction", Value::from("decrease")),
                                ("review_at", Value::from("2028-02-01T12:00:00Z")),
                            ])]),
                        ),
                    ]),
                ),
                (
                    "ops",
                    Value::Arr(vec![
                        obj([
                            ("op", Value::from("put_class")),
                            (
                                "class",
                                obj([
                                    ("id", Value::from("plant")),
                                    ("label", Value::from("Plant")),
                                    ("text", Value::from("Power plant.")),
                                ]),
                            ),
                        ]),
                        obj([
                            ("op", Value::from("put_term")),
                            (
                                "term",
                                obj([
                                    ("id", Value::from("vent_methane")),
                                    ("kind", Value::from("action")),
                                    ("label", Value::from("Vent methane")),
                                    ("text", Value::from("Uncontrolled methane venting.")),
                                ]),
                            ),
                        ]),
                        obj([
                            ("op", Value::from("put_obligation")),
                            (
                                "obligation",
                                obj([
                                    ("id", Value::from("grid.no-vent")),
                                    ("kind", Value::from("must_not")),
                                    ("action", Value::from("vent_methane")),
                                    ("subject", Value::from("plant")),
                                    ("applies_if", Value::from("always")),
                                    ("tier", Value::from("executable")),
                                    ("domain", Value::from("emissions")),
                                    ("evidence", Value::from("log")),
                                    ("text", Value::from("A plant must not vent methane.")),
                                ]),
                            ),
                        ]),
                    ]),
                ),
            ]),
            &[&sk],
        );
        let ok_out = ledger.apply(t0 + 20, &good_act);
        assert!(ok_out.accepted);
        let rep = &ok_out.outputs[0];
        assert_eq!(
            rep.get("name").and_then(Value::as_str),
            Some("GRID-AUTH-ORD-2-2027: BANS EMISSIONS (PLANT)")
        );

        // Oracle rejects non-string activities (spec sec. 6.6).
        let bad_query = obj([
            ("at", Value::from("2027-02-03T12:00:00Z")),
            ("class", Value::from("plant")),
            ("activities", Value::Arr(vec![Value::Int(1)])),
            ("attrs", Value::Obj(BTreeMap::new())),
        ]);
        assert!(views::oracle(&ledger, &bad_query).is_err());

        // Large u64 census counts do not overflow impact weight calculation.
        let mut large_census = BTreeMap::new();
        large_census.insert("plant".to_string(), u64::MAX);
        let before = Body::default();
        let after = ledger.body_at(ts("2027-02-03T12:00:00Z"));
        let changes = views::diff_with_profile(&before, &after, &ledger.profile);
        assert_eq!(
            views::name_with_profile("GRID-AUTH-ORD-2-2027", &changes, &large_census, &ledger.profile),
            "GRID-AUTH-ORD-2-2027: BANS EMISSIONS (PLANT)"
        );
    }
}
