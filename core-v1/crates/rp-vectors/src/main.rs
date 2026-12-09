// SPDX-License-Identifier: Apache-2.0
//! RuleDiff v1 test-vector generator and checker.
//!
//! rp-vectors write <dir> write testvectors/v1 into <dir>
//! rp-vectors check <dir> regenerate and compare byte for byte
//!
//! Every scenario is a ledger with times. The issuers are synthetic (`TEST-*`): the
//! acts illustrate the format and are not anyone's law. The generator replays each
//! ledger and asserts the intended outcome of every entry, and for every act meant to
//! show a check, that the check's code is among its findings (first, when refused).

mod pretty;
mod coverage;

use envelope::digest::{hex, sha256};
use envelope::json::{format_timestamp, obj, parse_timestamp, Value};
use envelope::keys::SecretKey;
use rp::ledger::Ledger;
use rp::{sign_one, sign_set};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const NET: &str = "rp:vectors";
const DAY: i64 = 86400;

fn s(x: &str) -> Value {
    Value::from(x)
}
fn arr<I: IntoIterator<Item = Value>>(i: I) -> Value {
    Value::Arr(i.into_iter().collect())
}
fn ts(t: i64) -> Value {
    s(&format_timestamp(t))
}
fn t0() -> i64 {
    parse_timestamp("2027-02-01T12:00:00Z").unwrap()
}
fn set_member(v: &mut Value, k: &str, x: Value) {
    v.as_obj_mut().unwrap().insert(k.into(), x);
}

// Keys

const NAMES: [&str; 11] = ["cn1", "cn2", "cn3", "bcb1", "bcb2", "bcb3", "cvm1", "census1", "intruder", "bcb4", "sen1"];

struct Keys(BTreeMap<&'static str, SecretKey>);

impl Keys {
    fn new() -> Self {
        Keys(NAMES.iter().map(|n| (*n, SecretKey::from_seed(&sha256(format!("rp-vectors/{n}").as_bytes())))).collect())
    }
    fn sk(&self, n: &str) -> &SecretKey {
        &self.0[n]
    }
    fn sks(&self, names: &[&str]) -> Vec<&SecretKey> {
        names.iter().map(|n| self.sk(n)).collect()
    }
    fn pk(&self, n: &str) -> String {
        hex(self.0[n].public().raw())
    }
    fn kid(&self, n: &str) -> String {
        self.0[n].public().key_id()
    }
    fn to_value(&self) -> Value {
        Value::Obj(self.0.iter().map(|(n, k)| (n.to_string(), obj([("public_hex", s(&hex(k.public().raw()))), ("key_id", s(&k.public().key_id()))]))).collect())
    }
}

// Ledgers

struct Entry {
    time: i64,
    record: Value,
    note: Option<&'static str>,
    ok: bool,
    code: Option<&'static str>,
}

#[derive(Default)]
struct L {
    entries: Vec<Entry>,
}

impl L {
    fn push(&mut self, t: i64, v: Value, ok: bool, note: &'static str) {
        self.entries.push(Entry { time: t, record: v, note: Some(note), ok, code: None });
    }
    /// An act meant to show `code`: among its findings, and first when it is refused.
    fn push_code(&mut self, t: i64, v: Value, ok: bool, code: &'static str, note: &'static str) {
        self.entries.push(Entry { time: t, record: v, note: Some(note), ok, code: Some(code) });
    }
}

#[derive(Default)]
struct Views {
    snapshots: Vec<i64>,
    diffs: Vec<(i64, i64)>,
    queries: Vec<Value>,
}

struct Built {
    name: &'static str,
    about: &'static str,
    ledger: L,
    views: Views,
}

// Records

struct IssuerSpec<'a> {
    id: &'a str,
    name: &'a str,
    rank: &'a str,
    instruments: &'a [&'a str],
    keys: &'a [&'a str],
    threshold: &'a str,
    entrenchment: Option<(&'a str, &'a str, &'a str)>,
}

fn issuers() -> Vec<IssuerSpec<'static>> {
    vec![
        IssuerSpec { id: "TEST-CN", name: "Congresso (teste)", rank: "3", instruments: &["LEI"], keys: &["cn1", "cn2", "cn3"], threshold: "2", entrenchment: Some(("6000", "P90D", "100")) },
        IssuerSpec { id: "TEST-BCB", name: "Banco Central (teste)", rank: "1", instruments: &["RES", "CIRC"], keys: &["bcb1", "bcb2", "bcb3"], threshold: "2", entrenchment: None },
        IssuerSpec { id: "TEST-CVM", name: "Comissão de Valores (teste)", rank: "1", instruments: &["RES"], keys: &["cvm1"], threshold: "1", entrenchment: Some(("8000", "P30D", "5")) },
    ]
}

fn genesis_of(k: &Keys, list: &[IssuerSpec]) -> Value {
    genesis_signed(k, list, &["cn1", "cn2", "bcb1", "bcb2", "cvm1"])
}

fn genesis_signed(k: &Keys, list: &[IssuerSpec], signers: &[&str]) -> Value {
    sign_set(&unsigned_genesis(k, list), &k.sks(signers))
}

fn unsigned_genesis(k: &Keys, list: &[IssuerSpec]) -> Value {
    let iss = list.iter().map(|i| {
        let mut v = obj([
            ("id", s(i.id)),
            ("name", s(i.name)),
            ("rank", s(i.rank)),
            ("instruments", arr(i.instruments.iter().map(|x| s(x)))),
            ("keys", arr(i.keys.iter().map(|x| s(&k.pk(x))))),
            ("threshold", s(i.threshold)),
        ]);
        if let Some((m, d, n)) = i.entrenchment {
            set_member(&mut v, "entrenchment", obj([("majority_bp", s(m)), ("delay", s(d)), ("members", s(n))]));
        }
        v
    });
    obj([("schema", s("rp.genesis/1")), ("network", s(NET)), ("created_at", ts(t0())), ("issuers", arr(iss)), ("census_sources", arr([s(&k.pk("census1"))]))])
}

fn genesis(k: &Keys) -> Value {
    genesis_of(k, &issuers())
}

fn term(id: &str, kind: &str, label: &str, text: &str, unit: Option<&str>) -> Value {
    let mut v = obj([("id", s(id)), ("kind", s(kind)), ("label", s(label)), ("text", s(text))]);
    if let Some(u) = unit {
        set_member(&mut v, "unit", s(u));
    }
    obj([("op", s("put_term")), ("term", v)])
}

fn class(id: &str, label: &str, text: &str, parent: Option<&str>) -> Value {
    let mut v = obj([("id", s(id)), ("label", s(label)), ("text", s(text))]);
    if let Some(p) = parent {
        set_member(&mut v, "parent", s(p));
    }
    obj([("op", s("put_class")), ("class", v)])
}

fn param(id: &str, kind: &str, unit: &str, value: Value, domain: &str, text: &str) -> Value {
    obj([("op", s("put_parameter")), ("parameter", obj([("id", s(id)), ("kind", s(kind)), ("unit", s(unit)), ("value", value), ("domain", s(domain)), ("text", s(text))]))])
}

fn strs(xs: &[&str]) -> Value {
    arr(xs.iter().map(|x| s(x)))
}

/// `put_obligation`. `extra` adds `deadline`, `choice` or `overrides`.
#[allow(clippy::too_many_arguments)]
fn obl(id: &str, kind: &str, action: &str, subject: &str, applies_if: Value, tier: &str, domain: &str, evidence: &str, text: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut v = obj([
        ("id", s(id)),
        ("kind", s(kind)),
        ("action", s(action)),
        ("subject", s(subject)),
        ("applies_if", applies_if),
        ("tier", s(tier)),
        ("domain", s(domain)),
        ("evidence", s(evidence)),
        ("text", s(text)),
    ]);
    for (key, x) in extra {
        set_member(&mut v, key, x);
    }
    obj([("op", s("put_obligation")), ("obligation", v)])
}

fn revoke(kind: &str, id: &str) -> Value {
    obj([("op", s(&format!("revoke_{kind}"))), ("id", s(id))])
}

fn entrench(op: &str, kind: &str, id: &str) -> Value {
    obj([("op", s(op)), ("target", obj([("kind", s(kind)), ("id", s(id))]))])
}

fn activity(a: &str) -> Value {
    obj([("activity", s(a))])
}
fn cmp_param(attr: &str, op: &str, p: &str) -> Value {
    obj([("attr", s(attr)), ("op", s(op)), ("param", s(p))])
}
fn cmp_value(attr: &str, op: &str, v: &str) -> Value {
    obj([("attr", s(attr)), ("op", s(op)), ("value", s(v))])
}
fn not(p: Value) -> Value {
    obj([("not", p)])
}

fn indicator(id: &str, review_at: i64) -> Value {
    obj([
        ("id", s(id)),
        ("metric", s("Volume of reports filed per quarter")),
        ("source", s("issuer statistics")),
        ("baseline", s("0")),
        ("target", s("1000")),
        ("direction", s("increase")),
        ("review_at", ts(review_at)),
    ])
}

fn purpose(objective: &str, ind: &str, review_at: i64) -> Value {
    obj([("objective", s(objective)), ("indicators", arr([indicator(ind, review_at)]))])
}

fn enactment(members: &str, votes_for: &str) -> Value {
    obj([("body", s("Plenário (teste)")), ("members", s(members)), ("votes_for", s(votes_for)), ("votes_against", s("0")), ("abstentions", s("0")), ("record_ref", s("vote-record-test"))])
}

#[derive(Clone)]
struct ActSpec<'a> {
    issuer: &'a str,
    instrument: &'a str,
    number: &'a str,
    status: &'a str,
    published: i64,
    in_force: i64,
    purpose: Option<Value>,
    enactment: Option<Value>,
    ops: Vec<Value>,
    signers: &'a [&'a str],
}

impl<'a> ActSpec<'a> {
    fn new(issuer: &'a str, instrument: &'a str, number: &'a str, published: i64, in_force: i64, ops: Vec<Value>) -> Self {
        let signers: &[&str] = match issuer {
            "TEST-CN" => CN,
            "TEST-SEN" => SEN,
            "TEST-BCB" => BCB,
            _ => CVM,
        };
        ActSpec { issuer, instrument, number, status: "enacted", published, in_force, purpose: None, enactment: None, ops, signers }
    }
    fn purpose(mut self, review_at: i64) -> Self {
        self.purpose = Some(purpose("Test purpose.", "ind", review_at));
        self
    }
    fn enact(mut self, members: &str, votes: &str) -> Self {
        self.enactment = Some(enactment(members, votes));
        self
    }
    fn proposed(mut self) -> Self {
        self.status = "proposed";
        self
    }
    fn signed(mut self, signers: &'a [&'a str]) -> Self {
        self.signers = signers;
        self
    }
}

fn unsigned_act(a: &ActSpec) -> Value {
    let year = &format_timestamp(a.published)[..4];
    let mut v = obj([
        ("schema", s("rp.act/1")),
        ("network", s(NET)),
        ("act_id", s(&format!("{}-{}-{}-{year}", a.issuer, a.instrument, a.number))),
        ("issuer", s(a.issuer)),
        ("instrument", s(a.instrument)),
        ("number", s(a.number)),
        ("year", s(year)),
        ("status", s(a.status)),
        ("published_at", ts(a.published)),
        ("in_force_from", ts(a.in_force)),
        ("ops", Value::Arr(a.ops.clone())),
    ]);
    if let Some(p) = &a.purpose {
        set_member(&mut v, "purpose", p.clone());
    }
    if let Some(e) = &a.enactment {
        set_member(&mut v, "enactment", e.clone());
    }
    v
}

fn act(k: &Keys, a: ActSpec) -> Value {
    sign_set(&unsigned_act(&a), &k.sks(a.signers))
}

/// An act altered after building, then signed.
fn act_with(k: &Keys, a: ActSpec, f: impl FnOnce(&mut Value)) -> Value {
    let mut v = unsigned_act(&a);
    f(&mut v);
    sign_set(&v, &k.sks(a.signers))
}

fn census(k: &Keys, at: i64, counts: &[(&str, &str)]) -> Value {
    sign_one(&obj([("schema", s("rp.census/1")), ("network", s(NET)), ("at", ts(at)), ("counts", Value::Obj(counts.iter().map(|(c, n)| (c.to_string(), s(n))).collect())), ("source", s(&k.kid("census1")))]), k.sk("census1"))
}

fn query(at: i64, class: &str, activities: &[&str], attrs: &[(&str, &str)]) -> Value {
    obj([("at", ts(at)), ("class", s(class)), ("activities", strs(activities)), ("attrs", Value::Obj(attrs.iter().map(|(a, v)| (a.to_string(), s(v))).collect()))])
}

const CN: &[&str] = &["cn1", "cn2"];
const BCB: &[&str] = &["bcb1", "bcb2"];
const CVM: &[&str] = &["cvm1"];
const SEN: &[&str] = &["sen1"];

/// The founding law: subject classes and a duty on customer data.
fn founding_law(k: &Keys, t: i64) -> Value {
    act(
        k,
        ActSpec::new(
            "TEST-CN",
            "LEI",
            "1",
            t,
            t + DAY,
            vec![
                class("instituicao_financeira", "Instituição financeira", "Any institution the regulator authorizes to operate.", None),
                class("credor_autorizado", "Credor autorizado", "An institution authorized to lend.", Some("instituicao_financeira")),
                term("compartilhar_dados_sem_consentimento", "action", "Compartilhar dados sem consentimento", "Passing a customer's personal data to a third party without the customer's consent.", None),
                obl(
                    "cn.sigilo",
                    "must_not",
                    "compartilhar_dados_sem_consentimento",
                    "instituicao_financeira",
                    s("always"),
                    "executable",
                    "privacidade",
                    "log",
                    "A financial institution does not pass a customer's personal data to a third party without the customer's consent.",
                    vec![],
                ),
            ],
        )
        .enact("100", "51")
        .purpose(t + 365 * DAY)
        .with_purpose(purpose("Customer data stays with the customer unless the customer consents.", "consent-complaints", t + 365 * DAY)),
    )
}

impl<'a> ActSpec<'a> {
    fn with_purpose(mut self, p: Value) -> Self {
        self.purpose = Some(p);
        self
    }
}

/// The congress entrenches the data duty: exactly 60% of its fixed membership and exactly
/// the 90 days its rule requires.
fn entrenching_law(k: &Keys, t: i64) -> Value {
    act(k, ActSpec::new("TEST-CN", "LEI", "2", t, t + 90 * DAY, vec![entrench("entrench", "obligation", "cn.sigilo")]).enact("100", "60"))
}

/// The regulator's credit-reporting resolution.
fn credit_resolution(k: &Keys, t: i64, status: &str) -> Value {
    let mut a = ActSpec::new(
        "TEST-BCB",
        "RES",
        "1",
        t,
        t + 10 * DAY,
        vec![
            term("concessao_credito", "activity", "Concessão de crédito", "Granting credit to a customer.", None),
            term("carteira_credito", "attribute", "Carteira de crédito", "The institution's outstanding credit portfolio, in reais.", Some("BRL")),
            term("reportar_operacao_credito", "action", "Reportar operação de crédito", "Filing a report of a credit operation with the supervisor.", None),
            term("manter_politica_risco", "action", "Manter política de risco de crédito", "Keeping a credit-risk policy adequate to the institution's portfolio.", None),
            term("revisar_modelo_risco", "action", "Revisar modelo de risco", "Reviewing the credit-risk model.", None),
            param("limite_reporte_credito", "amount", "BRL", s("1000000"), "reporte", "The portfolio from which an institution reports credit operations."),
            param("prazo_reporte_credito", "days", "days", s("10"), "prazos", "Days to file a credit-operation report."),
            param("revisao_modelo_min", "days", "days", s("30"), "governanca", "The shortest interval between model reviews."),
            param("revisao_modelo_max", "days", "days", s("180"), "governanca", "The longest interval between model reviews."),
            obl(
                "bcb.reporte-credito",
                "must_report",
                "reportar_operacao_credito",
                "credor_autorizado",
                obj([("all", arr([activity("concessao_credito"), cmp_param("carteira_credito", ">=", "limite_reporte_credito")]))]),
                "executable",
                "reporte",
                "filing",
                "An authorized lender whose portfolio reaches the limit reports each credit operation within the deadline.",
                vec![("deadline", obj([("within_days", s("prazo_reporte_credito"))]))],
            ),
            obl("bcb.politica-risco", "must_implement", "manter_politica_risco", "credor_autorizado", activity("concessao_credito"), "principle", "governanca", "control", "An authorized lender keeps a credit-risk policy adequate to the size and risk of its portfolio.", vec![]),
            obl(
                "bcb.revisao-modelo",
                "must_do",
                "revisar_modelo_risco",
                "credor_autorizado",
                activity("concessao_credito"),
                "parameterized",
                "governanca",
                "record",
                "An authorized lender reviews its credit-risk model at an interval it declares, within the bounds.",
                vec![("choice", obj([("min", s("revisao_modelo_min")), ("max", s("revisao_modelo_max"))]))],
            ),
        ],
    )
    .with_purpose(purpose("Large credit exposures are visible to the supervisor within days.", "reports-filed", t + 400 * DAY));
    a.status = if status == "proposed" { "proposed" } else { "enacted" };
    act(k, a)
}

// 01: a law, its entrenchment, a resolution, an amendment, a higher norm, the views

fn scenario_timeline(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    l.push(t, genesis(k), true, "genesis: a congress (rank 3; entrenchment by 60% of 100 members and 90 days), a central bank and a securities regulator (rank 1; the regulator's board entrenches by 80% of 5 and 30 days), and one census source");
    l.push(t + 60, founding_law(k, t + 60), true, "TEST-CN-LEI-1-2027 creates two subject classes and a duty not to share customer data without consent");
    l.push(t + 90, entrenching_law(k, t + 90), true, "TEST-CN-LEI-2-2027 entrenches the duty: exactly 60 of 100 members and exactly 90 days, the least its rule allows");
    l.push(t + 120, census(k, t + 120, &[("credor_autorizado", "40"), ("instituicao_financeira", "150")]), true, "the census: 40 authorized lenders and 150 financial institutions");
    l.push(t + 180, credit_resolution(k, t + 180, "proposed"), true, "the credit resolution as a proposal: its report is its impact assessment, and it changes nothing");
    l.push(t + 240, credit_resolution(k, t + 240, "enacted"), true, "TEST-BCB-RES-1-2027 enacted, in force in 10 days: terms, four parameters, and three obligations of the three tiers");
    let t2 = t + 30 * DAY;
    let amend = ActSpec::new(
        "TEST-BCB",
        "RES",
        "2",
        t2,
        t2 + 5 * DAY,
        vec![
            param("limite_reporte_credito", "amount", "BRL", s("1500000"), "reporte", "The portfolio from which an institution reports credit operations."),
            param("prazo_reporte_credito", "days", "days", s("5"), "prazos", "Days to file a credit-operation report."),
            revoke("obligation", "bcb.politica-risco"),
            obl(
                "bcb.revisao-modelo",
                "must_do",
                "revisar_modelo_risco",
                "credor_autorizado",
                activity("concessao_credito"),
                "parameterized",
                "governanca",
                "record",
                "An authorized lender reviews its credit-risk model at a declared interval within the bounds set by this resolution.",
                vec![("choice", obj([("min", s("revisao_modelo_min")), ("max", s("revisao_modelo_max"))]))],
            ),
        ],
    )
    .with_purpose(purpose("Concentrate supervision on larger portfolios, sooner.", "reports-filed-large", t2 + 400 * DAY))
    .signed(&["bcb2", "bcb3"]);
    l.push(t2, act(k, amend), true, "TEST-BCB-RES-2-2027 raises the limit, shortens the deadline, revokes the principle-tier duty and only rewords the model-review duty");
    l.push(t2 + 30, census(k, t2 + 30, &[("credor_autorizado", "45"), ("instituicao_financeira", "150")]), true, "a new census replaces the first: 45 authorized lenders");
    l.push(t2 + 31, census(k, t + 100, &[("credor_autorizado", "44")]), false, "refused: a census dated before the census it would replace");
    l.push(t2 + 32, census(k, t2 + 3600, &[("credor_autorizado", "46")]), false, "refused: a census dated after the moment it enters the ledger");
    let higher = ActSpec::new("TEST-CN", "LEI", "3", t2 + 60, t2 + 10 * DAY, vec![param("prazo_reporte_credito", "days", "days", s("7"), "prazos", "Days to file a credit-operation report.")]).enact("100", "51");
    l.push(t2 + 60, act(k, higher), true, "the congress, which outranks the central bank, sets the regulator's deadline to 7 days by law, and takes ownership of it");
    let t3 = t2 + 20 * DAY;
    let reclaim = ActSpec::new("TEST-BCB", "RES", "3", t3, t3 + DAY, vec![param("prazo_reporte_credito", "days", "days", s("10"), "prazos", "Days to file a credit-operation report.")]);
    l.push_code(t3, act(k, reclaim), false, "owner", "refused (owner): the central bank cannot put back the deadline the law now fixes");
    let views = Views {
        snapshots: vec![t + 2 * DAY, t + 11 * DAY, t2 + 11 * DAY, t + 60 + 365 * DAY, t + 401 * DAY],
        diffs: vec![(t + 2 * DAY, t + 91 * DAY), (t + 11 * DAY, t2 + 11 * DAY)],
        queries: vec![
            query(t + 11 * DAY, "credor_autorizado", &["concessao_credito"], &[("carteira_credito", "1200000")]),
            query(t2 + 11 * DAY, "credor_autorizado", &["concessao_credito"], &[("carteira_credito", "1200000")]),
            query(t2 + 11 * DAY, "credor_autorizado", &["concessao_credito"], &[]),
            query(t2 + 11 * DAY, "instituicao_financeira", &[], &[]),
            query(t2 + 60, "credor_autorizado", &["concessao_credito"], &[("carteira_credito", "1200000")]),
        ],
    };
    Built {
        name: "01-timeline",
        about: "A founding law and, by a separate act meeting the congress's rule exactly, its entrenchment; a census; a regulation proposed then enacted; an amendment; a higher-rank law over the regulator's parameter, which transfers ownership; the regulator refused when it tries to take it back; snapshots (one exactly at a review date), dated diffs with causes, and oracle queries.",
        ledger: l,
        views,
    }
}

// 02: every drafting check, and the ledger-level refusals

fn scenario_checks(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    l.push(t, genesis(k), true, "genesis");
    l.push(t + 60, founding_law(k, t + 60), true, "the founding law");
    l.push(t + 90, entrenching_law(k, t + 90), true, "its entrenchment, in force from day 90");
    l.push(t + 120, credit_resolution(k, t + 120, "enacted"), true, "the credit resolution");
    let tc = t + 100 * DAY;
    let mut n = 0;
    // A fresh central-bank act at entry time tc + n, in force a day later.
    let mut at = || {
        n += 1;
        tc + n
    };
    let bcb = |num: &'static str, time: i64, ops: Vec<Value>| ActSpec::new("TEST-BCB", "RES", num, time, time + DAY, ops);
    let cn = |num: &'static str, time: i64, delay: i64, ops: Vec<Value>| ActSpec::new("TEST-CN", "LEI", num, time, time + delay, ops).purpose(time + delay + 400 * DAY);
    let p1 = |id: &str| vec![param(id, "count", "units", s("1"), "prazos", "A test parameter.")];
    let simple = |id: &str, action: &str, kind: &str, extra: Vec<(&str, Value)>| obl(id, kind, action, "credor_autorizado", s("always"), "executable", "protecao_cliente", "log", "Test obligation.", extra);

    // C1
    let x = at();
    l.push_code(x, act(k, bcb("10", x, p1("p.c1")).signed(&["bcb1"])), false, "signature", "refused (signature): one of the two signatures the central bank needs");
    let x = at();
    l.push_code(x, act(k, ActSpec { instrument: "LEI", ..bcb("11", x, p1("p.c1b")) }.signed(&["bcb1"])), false, "signature", "refused (signature), twice: the central bank does not issue laws, and one signature is below its threshold");
    let x = at();
    l.push_code(x, act(k, bcb("12", x, p1("p.c1c")).signed(&["bcb1", "intruder"])), false, "signature", "refused (signature): a key that is not the issuer's signed");
    let x = at();
    let mut forged = act(k, bcb("13", x, p1("p.c1d")));
    {
        let Some(Value::Arr(sigs)) = forged.as_obj_mut().unwrap().get_mut("sig_set") else { unreachable!() };
        let sig = sigs[1].as_obj_mut().unwrap();
        let v = sig.get("value").unwrap().as_str().unwrap().to_string();
        let flipped = match v.strip_prefix('A') {
            Some(rest) => format!("B{rest}"),
            None => format!("A{}", &v[1..]),
        };
        sig.insert("value".into(), s(&flipped));
    }
    l.push_code(x, forged, false, "signature", "refused (signature): one of the issuer's own keys, with a signature value that does not verify");
    let x = at();
    l.push_code(x, act(k, cn("90", x, DAY, vec![revoke("obligation", "cn.sigilo")]).proposed().signed(&["intruder", "bcb1"])), false, "signature", "refused (signature): a proposal is checked like any act, but one not signed by its issuer never enters the ledger");
    // C2
    let x = at();
    l.push_code(x, act_with(k, bcb("14", x, p1("p.c2")), |v| set_member(v, "act_id", s("TEST-BCB-RES-99-2027"))), false, "act_id", "refused (act_id): the id does not match issuer, instrument, number and year");
    let x = at();
    l.push_code(x, act(k, bcb("1", x, p1("p.c2b"))), false, "act_id", "refused (act_id): TEST-BCB-RES-1-2027 is already enacted");
    let x = at();
    l.push_code(
        x,
        act_with(k, bcb("15", x, p1("p.c2c")), |v| {
            set_member(v, "year", s("2026"));
            set_member(v, "act_id", s("TEST-BCB-RES-99-2026"));
        }),
        false,
        "act_id",
        "refused (act_id), twice: the id's number is not the act's, and the year 2026 is not the year it was published",
    );
    // C3
    let x = at();
    l.push_code(x, act(k, ActSpec { in_force: x - 1, ..bcb("16", x, p1("p.c3")) }), false, "time", "refused (time): in force before the moment it enters the ledger");
    let x = at();
    l.push_code(x, act(k, ActSpec { in_force: x, ..bcb("17", x, p1("p.c3b")) }), false, "time", "refused (time): in force at the very second it enters: the present is frozen too");
    let x = at();
    l.push_code(x, act(k, ActSpec { published: x + 3600, in_force: x, ..bcb("18", x, p1("p.c3c")) }), false, "time", "refused (time), twice: published an hour after it enters the ledger, and in force at the second it enters");
    // schema, in a proposal
    let x = at();
    let mut broken = simple("bcb.quebrada", "reportar_operacao_credito", "must_report", vec![("deadline", obj([("within_days", s("prazo_reporte_credito"))]))]);
    set_member(broken.as_obj_mut().unwrap().get_mut("obligation").unwrap(), "weight", s("3"));
    l.push_code(x, act(k, bcb("19", x, vec![broken]).proposed().purpose(x + 400 * DAY)), true, "schema", "a proposal with an unknown member in an obligation is accepted: its report lists the schema finding");
    // C4
    let x = at();
    l.push_code(x, act(k, bcb("20", x, vec![simple("bcb.indefinida", "acao_inexistente", "must_do", vec![])]).purpose(x + 400 * DAY)), false, "undefined", "refused (undefined): the obligation's action is not a defined term");
    let x = at();
    l.push_code(x, act(k, bcb("21", x, vec![simple("bcb.acao-atividade", "concessao_credito", "must_do", vec![])]).purpose(x + 400 * DAY)), false, "kind", "refused (kind): the action names a term of kind activity");
    let x = at();
    l.push_code(x, act(k, bcb("22", x, vec![simple("bcb.prazo-errado", "reportar_operacao_credito", "must_report", vec![("deadline", obj([("within_days", s("limite_reporte_credito"))]))])]).purpose(x + 400 * DAY)), false, "kind", "refused (kind): the deadline names an amount parameter, not a number of days");
    let x = at();
    let usd = obl("bcb.moeda", "must_report", "reportar_operacao_credito", "credor_autorizado", cmp_param("carteira_credito", ">=", "limite_usd"), "executable", "reporte", "filing", "x", vec![("deadline", obj([("within_days", s("prazo_reporte_credito"))]))]);
    l.push_code(x, act(k, bcb("23", x, vec![param("limite_usd", "amount", "USD", s("200000"), "reporte", "x"), usd]).purpose(x + 400 * DAY)), false, "unit", "refused (unit): a portfolio in reais compared with a limit in dollars");
    let x = at();
    l.push_code(x, act(k, bcb("24", x, vec![class("classe_a", "A", "x", Some("classe_b")), class("classe_b", "B", "x", Some("classe_a"))])), false, "cycle", "refused (cycle): two classes each the other's parent");
    let x = at();
    l.push_code(x, act(k, bcb("25", x, vec![revoke("obligation", "bcb.inexistente")]).purpose(x + 400 * DAY)), false, "undefined", "refused (undefined): revoking an obligation that does not exist");
    let x = at();
    l.push_code(
        x,
        act(k, bcb("50", x, vec![class("zz_classe", "Z", "x", Some("classe_inexistente")), simple("aa.indefinida", "acao_inexistente", "must_do", vec![])]).purpose(x + 400 * DAY)),
        false,
        "undefined",
        "refused (undefined), twice: body findings are ordered by kind before id, so the class (zz_classe) comes before the obligation (aa.indefinida)",
    );
    // C5
    let x = at();
    l.push_code(x, act(k, ActSpec::new("TEST-CVM", "RES", "20", x, x + DAY, vec![revoke("parameter", "revisao_modelo_max")])), false, "owner", "refused (owner): the securities regulator does not outrank the central bank, so it cannot revoke its parameter");
    let x = at();
    l.push_code(x, act(k, bcb("26", x, vec![param("p.dup", "count", "units", s("1"), "prazos", "x"), param("p.dup", "count", "units", s("2"), "prazos", "x")])), false, "duplicate", "refused (duplicate): two operations of one act put the same parameter");
    let x = at();
    l.push_code(x, act(k, bcb("27", x, vec![revoke("obligation", "cn.sigilo")]).purpose(x + 400 * DAY)), false, "owner", "refused (owner): the central bank cannot revoke the congress's duty");
    let x = at();
    l.push_code(x, act(k, cn("4", x, 100 * DAY, vec![entrench("entrench", "parameter", "revisao_modelo_max")]).enact("100", "61")), false, "owner", "refused (owner): the congress outranks the central bank but does not own its parameter, so it cannot entrench it");
    // C6
    let x = at();
    l.push_code(x, act(k, bcb("28", x, vec![simple("bcb.veda-reporte", "reportar_operacao_credito", "must_not", vec![])]).purpose(x + 400 * DAY)), false, "conflict", "refused (conflict): a duty not to report what another duty requires reporting, for the same class, with no override; reported at the greater id");
    let x = at();
    l.push_code(
        x,
        act(k, bcb("29", x, vec![obl("bcb.a-veda-reporte", "must_not", "reportar_operacao_credito", "instituicao_financeira", s("always"), "executable", "reporte", "log", "x", vec![])]).purpose(x + 400 * DAY)),
        false,
        "conflict",
        "refused (conflict): the same clash across the class chain (the prohibition binds the parent class); the finding sits at the greater id, bcb.reporte-credito",
    );
    let x = at();
    l.push(x, act(k, bcb("30", x, vec![simple("bcb.veda-reporte", "reportar_operacao_credito", "must_not", vec![("overrides", strs(&["bcb.reporte-credito"]))])]).purpose(x + 400 * DAY)), true, "the same prohibition declaring that it overrides the general duty is accepted: the special rule is explicit");
    let x = at();
    l.push_code(
        x,
        act(k, bcb("31", x, vec![simple("bcb.m1", "revisar_modelo_risco", "must_do", vec![("overrides", strs(&["bcb.m2"]))]), simple("bcb.m2", "revisar_modelo_risco", "must_do", vec![("overrides", strs(&["bcb.m1"]))])]).purpose(x + 400 * DAY)),
        false,
        "conflict",
        "refused (conflict): two obligations that override each other",
    );
    // C7
    let x = at();
    l.push_code(x, act(k, bcb("32", x, vec![obl("bcb.principio-prazo", "must_implement", "manter_politica_risco", "credor_autorizado", s("always"), "principle", "governanca", "control", "x", vec![("deadline", obj([("within_days", s("prazo_reporte_credito"))]))])]).purpose(x + 400 * DAY)), false, "tier", "refused (tier): a principle-tier duty with a deadline");
    let x = at();
    l.push_code(x, act(k, bcb("33", x, vec![obl("bcb.sem-escolha", "must_do", "revisar_modelo_risco", "credor_autorizado", s("always"), "parameterized", "governanca", "record", "x", vec![])]).purpose(x + 400 * DAY)), false, "tier", "refused (tier): a parameterized duty without a choice");
    let x = at();
    l.push_code(
        x,
        act(
            k,
            bcb(
                "34",
                x,
                vec![
                    param("p.min", "days", "days", s("200"), "governanca", "x"),
                    param("p.max", "days", "days", s("100"), "governanca", "x"),
                    obl("bcb.escolha-invertida", "must_do", "revisar_modelo_risco", "credor_autorizado", s("always"), "parameterized", "governanca", "record", "x", vec![("choice", obj([("min", s("p.min")), ("max", s("p.max"))]))]),
                ],
            )
            .purpose(x + 400 * DAY),
        ),
        false,
        "tier",
        "refused (tier): a choice whose minimum exceeds its maximum",
    );
    let x = at();
    l.push_code(x, act(k, bcb("35", x, vec![simple("bcb.reporte-sem-prazo", "reportar_operacao_credito", "must_report", vec![])]).purpose(x + 400 * DAY)), false, "tier", "refused (tier): an executable report without a deadline");
    // C8
    let x = at();
    l.push_code(x, act(k, bcb("36", x, vec![simple("bcb.sem-proposito", "revisar_modelo_risco", "must_do", vec![])])), false, "purpose", "refused (purpose): a new duty without a declared purpose");
    let x = at();
    l.push_code(x, act(k, bcb("37", x, vec![simple("bcb.proposito-cedo", "revisar_modelo_risco", "must_do", vec![])]).purpose(x + DAY)), false, "purpose", "refused (purpose): an indicator due for review the very moment the act takes effect");
    let x = at();
    l.push_code(x, act(k, bcb("38", x, vec![simple("bcb.sem-indicador", "revisar_modelo_risco", "must_do", vec![])]).with_purpose(obj([("objective", s("x")), ("indicators", arr([]))]))), false, "purpose", "refused (purpose): a purpose without indicators");
    let x = at();
    l.push_code(
        x,
        act(k, bcb("39", x, vec![simple("bcb.indicador-duplo", "revisar_modelo_risco", "must_do", vec![])]).with_purpose(obj([("objective", s("x")), ("indicators", arr([indicator("ind", x + 400 * DAY), indicator("ind", x)]))]))),
        false,
        "purpose",
        "refused (purpose), twice: the second indicator repeats the first one's id and is due for review before the act takes effect",
    );
    // C9
    let sigilo = |text: &str| obl("cn.sigilo", "must_not", "compartilhar_dados_sem_consentimento", "instituicao_financeira", s("always"), "executable", "privacidade", "log", text, vec![]);
    let x = at();
    l.push_code(x, act(k, cn("5", x, 30 * DAY, vec![revoke("obligation", "cn.sigilo")]).enact("100", "51")), false, "entrenched", "refused (entrenched): a simple majority and a 30-day wait meet neither part of the rule");
    let x = at();
    l.push_code(x, act(k, cn("6", x, 100 * DAY, vec![revoke("obligation", "cn.sigilo")]).enact("100", "59")), false, "entrenched", "refused (entrenched): 59 of 100 members fall short of 60%, though the delay is met");
    let x = at();
    l.push_code(x, act(k, cn("7", x, 89 * DAY, vec![revoke("obligation", "cn.sigilo")]).enact("100", "61")), false, "entrenched", "refused (entrenched): 61 of 100 members, but 89 days, one short of the delay");
    let x = at();
    l.push_code(x, act(k, cn("8", x, 100 * DAY, vec![revoke("obligation", "cn.sigilo")]).enact("50", "40")), false, "entrenched", "refused (entrenched): 40 of 50 is 80%, but the congress's membership is fixed at 100 by its rule");
    let x = at();
    l.push_code(x, act(k, cn("9", x, DAY, vec![entrench("entrench", "class", "instituicao_financeira")]).enact("100", "51")), false, "entrenched", "refused (entrenched): protecting an object takes the same enactment as releasing it");
    let x = at();
    l.push_code(x, act(k, bcb("51", x, vec![entrench("entrench", "parameter", "revisao_modelo_max")])), false, "entrenched", "refused (entrenched): the central bank has no entrenchment rule, so it cannot protect its own parameter");
    let x = at();
    l.push_code(
        x,
        act(k, cn("14", x, 5 * DAY, vec![obl("cn.excecao", "must_do", "revisar_modelo_risco", "instituicao_financeira", s("always"), "executable", "governanca", "record", "x", vec![("overrides", strs(&["cn.sigilo"]))])]).enact("100", "51")),
        false,
        "entrenched",
        "refused (entrenched): an ordinary law listing the protected duty in overrides would set it aside for everyone; setting aside takes the vote revoking would",
    );
    let x = at();
    l.push_code(
        x,
        act(k, cn("15", x, 5 * DAY, vec![class("credor_autorizado", "Credor autorizado", "An institution authorized to lend.", None)]).enact("100", "51")),
        false,
        "entrenched",
        "refused (entrenched): cutting lenders loose from financial institutions would take them out of the protected duty's reach; an ordinary law cannot",
    );
    let x = at();
    l.push_code(
        x,
        act(k, cn("16", x, 5 * DAY, vec![term("compartilhar_dados_sem_consentimento", "action", "Compartilhar dados sem consentimento", "Selling a customer's personal data without the customer's consent.", None)]).enact("100", "51")),
        false,
        "entrenched",
        "refused (entrenched): redefining the term the protected duty forbids changes the duty; an ordinary law cannot",
    );
    let x = at();
    l.push(x, act(k, bcb("52", x, vec![class("credor_digital", "Credor digital", "An authorized lender operating only online.", Some("credor_autorizado"))])), true, "a regulator adds a class under the lenders: the protected duty now binds it too, which widens it and is allowed; the name shows every duty whose reach grew");
    let x = at();
    l.push_code(x, act(k, bcb("53", x, vec![class("credor_digital", "Credor digital", "An authorized lender operating only online.", None)])), false, "entrenched", "refused (entrenched): the same regulator moving its class out from under the financial institutions would narrow the law's protected duty");
    let x = at();
    l.push(
        x,
        act(k, cn("10", x, 90 * DAY, vec![sigilo("A financial institution does not pass a customer's personal data to a third party without the customer's consent, given separately for each purpose.")]).enact("100", "60")),
        true,
        "accepted: exactly 60 of 100 members and exactly 90 days meet the rule, so the protected duty can be reworded; only its text changes, so the name is EDITORIAL",
    );
    // Exceptions are part of what an entrenched duty protects.
    let xe = at();
    let fe = xe + 90 * DAY;
    let research = |subject: &str, applies_if: Value| obl("cn.excecao-pesquisa", "must_do", "compartilhar_dados_pesquisa", subject, applies_if, "executable", "privacidade", "log", "An institution doing research may share anonymised data for it.", vec![("overrides", strs(&["cn.sigilo"]))]);
    let research_if = || obj([("all", arr([activity("pesquisa"), cmp_param("carteira_credito", ">=", "limite_reporte_credito")]))]);
    l.push(
        xe,
        act(
            k,
            ActSpec::new(
                "TEST-CN",
                "LEI",
                "17",
                xe,
                fe,
                vec![
                    term("pesquisa", "activity", "Pesquisa", "Doing research on customer data.", None),
                    term("compartilhar_dados_pesquisa", "action", "Compartilhar dados para pesquisa", "Sharing anonymised customer data for research.", None),
                    research("credor_autorizado", research_if()),
                ],
            )
            .enact("100", "60")
            .purpose(fe + 400 * DAY),
        ),
        true,
        "with the vote, the congress carves an exception out of the protected duty: lenders doing research, with a portfolio at the central bank's reporting limit; the name shows the duty conditioned (CONDICIONA PRIVACIDADE E DADOS)",
    );
    let x = at();
    l.push_code(x, act(k, cn("18", x, fe - x + DAY, vec![research("instituicao_financeira", s("always"))]).enact("100", "51")), false, "entrenched", "refused (entrenched): widening the exception to every institution, always, by an ordinary law would set the protected duty aside for everyone");
    let x = at();
    l.push_code(x, act(k, ActSpec { in_force: fe + DAY, ..bcb("54", x, vec![param("limite_reporte_credito", "amount", "BRL", s("0"), "reporte", "The portfolio from which an institution reports credit operations.")]) }), false, "entrenched", "refused (entrenched): the exception reads the central bank's limit, so lowering it would widen the exception; the bank's own parameter is now part of the congress's protection");
    let x = at();
    l.push(x, act(k, ActSpec { in_force: fe + DAY, ..bcb("55", x, vec![class("bcb.banco", "Banco", "A bank.", Some("instituicao_financeira"))]) }), true, "a regulator adds banks under financial institutions: the protected duty binds them, the exception does not");
    let x = at();
    l.push(x, act(k, ActSpec { in_force: fe + 2 * DAY, ..bcb("56", x, vec![class("bcb.banco", "Banco", "A bank.", Some("credor_autorizado"))]) }), true, "a regulator moves banks under the lenders: they stay inside the protected duty, and the exception does not reach them, since it sets the duty aside only for the classes it reached when the congress voted it (the queries show it)");
    let x = at();
    l.push_code(
        x,
        act(
            k,
            bcb("57", x, vec![simple("bcb.r1", "revisar_modelo_risco", "must_do", vec![("overrides", strs(&["bcb.r2"]))]), simple("bcb.r2", "revisar_modelo_risco", "must_do", vec![("overrides", strs(&["bcb.r3"]))]), simple("bcb.r3", "revisar_modelo_risco", "must_do", vec![("overrides", strs(&["bcb.r1"]))])]).purpose(x + 400 * DAY),
        ),
        false,
        "conflict",
        "refused (conflict): three obligations overriding one another in a ring would set each other aside; reported once, at the greatest id",
    );
    let x = at();
    l.push(x, act(k, ActSpec { in_force: fe + DAY, ..bcb("58", x, vec![class("bcb.grupo", "Grupo", "A financial group.", Some("instituicao_financeira")), class("bcb.fintech", "Fintech", "A fintech.", Some("instituicao_financeira"))]) }), true, "a regulator adds a financial group and fintechs, both under financial institutions");
    let x = at();
    l.push(x, act(k, ActSpec::new("TEST-CN", "LEI", "19", x, x + 100 * DAY, vec![class("bcb.grupo", "Grupo", "A financial group outside the financial system.", None)]).enact("100", "60")), true, "with the vote, the congress takes the group out of the financial system, in 100 days");
    let x = at();
    l.push(x, act(k, ActSpec { in_force: fe + 3 * DAY, ..bcb("63", x, p1("p.entre")) }), true, "a harmless resolution that takes effect between the next act and the pending law, so the pending law is not the first later act");
    let x = at();
    l.push_code(
        x,
        act(k, ActSpec { in_force: fe + 2 * DAY, ..bcb("59", x, vec![class("bcb.fintech", "Fintech", "A fintech.", Some("bcb.grupo"))]) }),
        false,
        "entrenched",
        "refused (entrenched): moving fintechs under the group narrows nothing today, but once the pending law takes effect it would take them out of the protected duty; the check runs with and without the act through every pending law",
    );
    let x = at();
    l.push_code(x, act(k, cn("20", x, 5 * DAY, vec![class("instituicao_financeira", "Instituição financeira", "Any institution with a banking licence.", None)]).enact("100", "51")), false, "entrenched", "refused (entrenched): redefining the class the protected duty binds, by an ordinary law");
    let x = at();
    l.push_code(x, act(k, ActSpec { issuer: "TEST-XX", in_force: x, ..bcb("60", x, p1("p.xx")) }), false, "signature", "refused (signature): an unknown issuer, and that is its only finding, though it is also in force at its entry's second");
    // Exceptions: rewording and removing are free; a class added under both is no weakening.
    let x = at();
    l.push(x, act(k, cn("21", x, fe - x + 3 * DAY, vec![obl("cn.excecao-pesquisa", "must_do", "compartilhar_dados_pesquisa", "credor_autorizado", research_if(), "executable", "privacidade", "log", "An institution doing research may share anonymised customer data for that research only.", vec![("overrides", strs(&["cn.sigilo"]))])]).enact("100", "51")), true, "an ordinary law rewords the exception: editorial, so no vote is needed");
    let x = at();
    l.push(x, act(k, ActSpec { in_force: fe + 3 * DAY, ..bcb("64", x, vec![class("bcb.cooperativa", "Cooperativa", "A credit cooperative.", Some("credor_autorizado"))]) }), true, "a regulator adds cooperatives under the lenders, defined as broadly as it likes: the protected duty binds them, and the exception, recorded with the vote for the lenders alone, does not set it aside for them; extending it takes the congress's vote again");
    let x = at();
    l.push(x, act(k, cn("22", x, fe - x + 4 * DAY, vec![revoke("obligation", "cn.excecao-pesquisa")]).enact("100", "51")), true, "an ordinary law revokes the exception: removing an exception only strengthens the protected duty");
    // An entrenched duty protects the parameters it reads, but only once it is entrenched.
    let x = at();
    l.push(x, act(k, bcb("61", x, vec![param("p.limite-y", "amount", "BRL", s("100"), "reporte", "A test limit.")])), true, "the central bank creates a limit");
    let x = at();
    l.push(
        x,
        act(k, cn("23", x, 90 * DAY, vec![obl("cn.dever-limite", "must_do", "revisar_modelo_risco", "credor_autorizado", cmp_param("carteira_credito", ">=", "p.limite-y"), "executable", "governanca", "record", "x", vec![]), entrench("entrench", "obligation", "cn.dever-limite")]).enact("100", "60")),
        true,
        "with the vote, the congress creates and entrenches a duty reading the central bank's limit, in force in 90 days",
    );
    let x = at();
    l.push(x, act(k, bcb("62", x, vec![param("p.limite-y", "amount", "BRL", s("200"), "reporte", "A test limit.")])), true, "the central bank moves its limit tomorrow: the law is not in force yet, so nothing is protected from the move");
    let x = at();
    l.push_code(x, act(k, ActSpec { in_force: x + 100 * DAY, ..bcb("65", x, vec![param("p.limite-y", "amount", "BRL", s("300"), "reporte", "A test limit.")]) }), false, "entrenched", "refused (entrenched): moving it again after the law takes effect would weaken the protected duty that reads it");
    // A higher act makes a lower pending act lapse instead of being blocked by it.
    let x = at();
    l.push(x, act(k, bcb("66", x, vec![param("p.limite-z", "amount", "BRL", s("10"), "reporte", "A test limit.")])), true, "the central bank creates another limit");
    let x = at();
    l.push(x, act(k, ActSpec { in_force: x + 3000 * DAY, ..bcb("67", x, vec![param("p.limite-z", "amount", "BRL", s("20"), "reporte", "A test limit.")]) }), true, "and enacts a change to it in force in 3000 days");
    let x = at();
    l.push(x, act(k, cn("24", x, 2 * DAY, vec![param("p.limite-z", "amount", "BRL", s("15"), "reporte", "A test limit.")]).enact("100", "51")), true, "the congress takes the limit over: the central bank's pending change would now fail, and since the congress outranks it, the pending change lapses (listed in the report) instead of blocking the law");
    // C10
    let x = at();
    l.push_code(x, act(k, bcb("40", x, vec![param("prazo_reporte_credito", "count", "days", s("5"), "prazos", "x")])), false, "parameter", "refused (parameter): a parameter keeps its kind");
    let x = at();
    l.push_code(x, act(k, bcb("41", x, vec![param("prazo_reporte_credito", "days", "business_days", s("5"), "prazos", "x")])), false, "parameter", "refused (parameter): a parameter keeps its unit");
    let x = at();
    l.push_code(x, act(k, bcb("42", x, vec![param("p.ruim", "amount", "BRL", s("-5"), "prazos", "x")])), false, "parameter", "refused (parameter): a value that is not an integer string");
    // C11
    let tf = tc + 2 * DAY;
    let model_review = obl("cn.revisao-geral", "must_do", "revisar_modelo_risco", "instituicao_financeira", s("always"), "executable", "governanca", "record", "Every financial institution reviews its risk model.", vec![]);
    l.push(tf, act(k, cn("11", tf, 60 * DAY, vec![model_review]).enact("100", "51")), true, "a law enacted now, in force in 60 days, uses the central bank's term revisar_modelo_risco");
    let breaker = |status: &'static str, time: i64| {
        let mut a = ActSpec { in_force: tf + 30 * DAY, ..bcb("43", time, vec![revoke("obligation", "bcb.revisao-modelo"), revoke("term", "revisar_modelo_risco")]) }.purpose(tf + 500 * DAY);
        a.status = status;
        act(k, a)
    };
    l.push_code(tf + 60, breaker("enacted", tf + 60), false, "breaks_pending", "refused (breaks_pending): revoking the term in 30 days would leave the pending law's duty pointing at nothing when it takes effect");
    l.push_code(tf + 61, breaker("proposed", tf + 61), true, "breaks_pending", "the same draft as a proposal is accepted: its report shows the pending law it would break");
    l.push(tf + 62, act(k, ActSpec { in_force: tf + 40 * DAY, ..bcb("44", tf + 62, p1("p.pendente")) }), true, "a harmless resolution, in force in 40 days");
    let disclose = |id: &str, kind: &str, subject: &str| obl(id, kind, "divulgar_tarifas", subject, s("always"), "executable", "protecao_cliente", "filing", "x", vec![]);
    let tariffs = || term("divulgar_tarifas", "action", "Divulgar tarifas", "Publishing the fees an institution charges.", None);
    l.push(tf + 63, act(k, cn("12", tf + 63, 70 * DAY, vec![tariffs(), disclose("cn.divulgar-tarifas", "must_disclose", "instituicao_financeira")]).enact("100", "51")), true, "a law in force in 70 days requires every financial institution to publish its fees");
    l.push_code(
        tf + 64,
        act(k, ActSpec { in_force: tf + 30 * DAY, ..bcb("45", tf + 64, vec![tariffs(), disclose("bcb.nao-divulgar", "must_not", "credor_autorizado")]) }.purpose(tf + 500 * DAY)),
        false,
        "breaks_pending",
        "refused (breaks_pending): forbidding lenders to publish fees, in 30 days, is consistent now, but the law in force in 70 days, three acts later, would then conflict with it",
    );
    // Issuer keys
    let rotation = |signers: &[&str]| sign_set(&obj([("schema", s("rp.issuer-keys/1")), ("network", s(NET)), ("issuer", s("TEST-BCB")), ("keys", arr([s(&k.pk("bcb2")), s(&k.pk("bcb3")), s(&k.pk("bcb4"))])), ("threshold", s("2")), ("at", ts(tf + 120))]), &k.sks(signers));
    l.push(tf + 120, rotation(&["bcb1", "bcb2"]), false, "refused: the current keys sign, but only one of the new keys does, below the new threshold of two");
    l.push(tf + 120, rotation(&["bcb1", "bcb2", "bcb4", "intruder"]), false, "refused: a key that is neither current nor new signs the rotation");
    l.push(tf + 119, sign_set(&obj([("schema", s("rp.issuer-keys/1")), ("network", s(NET)), ("issuer", s("TEST-BCB")), ("keys", arr([s(&k.pk("bcb2")), s(&k.pk("bcb4"))])), ("threshold", s("2")), ("at", ts(tf + 3600))]), &k.sks(&["bcb1", "bcb2", "bcb4"])), false, "refused: a rotation dated after the moment it enters the ledger");
    l.push(tf + 120, sign_set(&obj([("schema", s("rp.issuer-keys/1")), ("network", s(NET)), ("issuer", s("TEST-BCB")), ("keys", arr([s(&k.pk("bcb2")), s(&k.pk("cvm1"))])), ("threshold", s("2")), ("at", ts(tf + 120))]), &k.sks(&["bcb1", "bcb2", "cvm1"])), false, "refused: a key that already belongs to another issuer");
    l.push(tf + 120, sign_set(&obj([("schema", s("rp.issuer-keys/1")), ("network", s(NET)), ("issuer", s("TEST-BCB")), ("keys", arr([s(&k.pk("bcb2")), s(&k.pk("census1"))])), ("threshold", s("2")), ("at", ts(tf + 120))]), &k.sks(&["bcb1", "bcb2", "census1"])), false, "refused: a census source's key, which would then sign both census counts and acts");
    l.push(tf + 121, rotation(&["bcb1", "bcb2", "bcb4"]), true, "the central bank replaces bcb1 with bcb4: signed by the current threshold of current keys and the new threshold of new keys");
    l.push_code(tf + 122, act(k, bcb("46", tf + 122, p1("p.rot"))), false, "signature", "refused (signature): bcb1 no longer signs for the central bank");
    l.push(tf + 123, act(k, bcb("47", tf + 123, p1("p.rot")).signed(&["bcb3", "bcb4"])), true, "accepted under the new keys");
    // Ledger-level refusals: no findings, no report
    l.push(tf + 124, act_with(k, bcb("48", tf + 124, p1("p.rede")).signed(&["bcb3", "bcb4"]), |v| set_member(v, "network", s("rp:other"))), false, "refused before any check: the act names another network");
    l.push(tf + 125, act(k, cn("13", tf + 125, DAY, p1("p.votos")).enact("0", "0")), false, "refused before any check: an enactment with no members is malformed");
    l.push(tf + 100, act(k, bcb("49", tf + 100, p1("p.tempo")).signed(&["bcb3", "bcb4"])), false, "refused: the entry's time is before the ledger's last accepted entry");
    // The exception sets the protected duty aside for the lenders it was voted for, not for
    // the banks moved under them or the cooperatives added since (spec sec. 5.1 item 5, sec. 6.6).
    let tx = fe + 3 * DAY + 3600;
    let research_query = |class: &str| query(tx, class, &["pesquisa"], &[("carteira_credito", "999999999")]);
    let views = Views { snapshots: vec![tx, tf + 71 * DAY, tc + 3100 * DAY], diffs: vec![(tc, tc + 95 * DAY)], queries: vec![research_query("credor_autorizado"), research_query("bcb.banco"), research_query("bcb.cooperativa")] };
    Built {
        name: "02-checks",
        about: "Every drafting check: signatures (threshold, instrument, foreign key, bad value, a forged proposal), act ids (form, reuse, year), time (past, present, publication), schema, undefined references and revokes, kinds, units, cycles, ownership by rank (revoke, entrench), duplicates, conflicts (same class, class chain, the greater id) and explicit overrides, mutual overrides, tiers, purpose, entrenchment (majority, delay, fixed membership, entrenching itself, the exact minimum), parameter kind, unit and value, breaking a pending act (an undefined reference; a conflict three acts later), key rotation, and refusals before the checks.",
        ledger: l,
        views,
    }
}

// 03: hierarchy: entrenchment by a regulator, transfers, overrides, the oracle's set-aside

fn scenario_hierarchy(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    let mut bad = issuers();
    bad[1].instruments = &["RES-A"];
    l.push(t, genesis_of(k, &bad), false, "refused: an instrument code with a hyphen would let two issuers produce the same act id");
    let mut bad = issuers();
    bad[0].threshold = "0";
    l.push(t, genesis_of(k, &bad), false, "refused: a threshold of zero, which no signature would ever need to meet");
    let mut g = unsigned_genesis(k, &issuers());
    g.as_obj_mut().unwrap().insert("census_sources".into(), arr([s(&k.pk("bcb3"))]));
    l.push(t, sign_set(&g, &k.sks(&["cn1", "cn2", "bcb1", "bcb2", "cvm1"])), false, "refused: a census source key that is also an issuer's key");
    let mut g = unsigned_genesis(k, &issuers());
    g.as_obj_mut().unwrap().insert("census_sources".into(), arr([s(&k.pk("census1")), s(&k.pk("census1"))]));
    l.push(t, sign_set(&g, &k.sks(&["cn1", "cn2", "bcb1", "bcb2", "cvm1"])), false, "refused: a census source key listed twice");
    l.push(t, genesis_signed(k, &issuers(), &["cn1", "cn2", "bcb1", "bcb2", "cvm1", "census1"]), false, "refused: a census source key signs the genesis, which only issuers' keys sign");
    let mut bad = issuers();
    bad[2].keys = &["cvm1", "bcb3"];
    l.push(t, genesis_of(k, &bad), false, "refused: one key listed by two issuers would count toward both thresholds");
    l.push(t, genesis_signed(k, &issuers(), &["cn1", "cn2", "bcb1", "bcb2", "cvm1", "intruder"]), false, "refused: a key no issuer lists signs the genesis");
    l.push(t, genesis(k), true, "genesis");
    l.push(t + 60, founding_law(k, t + 60), true, "the founding law");
    l.push(t + 120, census(k, t + 120, &[("credor_autorizado", "40"), ("instituicao_financeira", "150")]), true, "the census");
    let cvm = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-CVM", "RES", num, time, in_force, ops);
    let offer = |applies_if: Value, text: &str| obl("cvm.registro-oferta", "must_do", "registrar_oferta", "credor_autorizado", applies_if, "executable", "autorizacao", "record", text, vec![]);
    let warn = |text: &str| obl("cvm.aviso-risco", "must_disclose", "informar_risco", "instituicao_financeira", s("always"), "principle", "protecao_cliente", "attestation", text, vec![]);
    l.push(
        t + 180,
        act(
            k,
            cvm(
                "1",
                t + 180,
                t + 180 + 30 * DAY,
                vec![
                    term("oferta_publica", "activity", "Oferta pública", "Offering securities to the public.", None),
                    term("registrar_oferta", "action", "Registrar oferta", "Registering an offering with the regulator.", None),
                    term("informar_risco", "action", "Informar risco", "Telling customers the risks of a product.", None),
                    offer(obj([("all", arr([activity("oferta_publica")]))]), "An authorized lender registers each public offering."),
                    entrench("entrench", "obligation", "cvm.registro-oferta"),
                    warn("A financial institution tells its customers the risks of what it sells."),
                ],
            )
            .enact("5", "4")
            .purpose(t + 400 * DAY),
        ),
        true,
        "TEST-CVM-RES-1-2027: two duties of the securities regulator; the board creates the first and entrenches it in the same act, 4 of its 5 members and 30 days",
    );
    l.push(t + 240, act(k, cvm("2", t + 240, t + 240 + 30 * DAY, vec![entrench("entrench", "obligation", "cvm.aviso-risco")]).enact("5", "4")), true, "the board entrenches the second duty by a separate act: named ESTRUTURAL, since protection has no verb but is not editorial");
    l.push_code(t + 250, act(k, cvm("8", t + 250, t + 35 * DAY, vec![term("oferta_publica", "activity", "Oferta pública", "Offering securities to more than fifty people.", None)])), false, "entrenched", "refused (entrenched): the board redefining, by an ordinary resolution, a term its protected duty reads inside a nested condition");
    l.push(t + 260, act(k, ActSpec::new("TEST-CN", "LEI", "5", t + 260, t + 36 * DAY, vec![term("registrar_oferta", "action", "Registrar oferta", "Registering an offering with the regulator before it starts.", None)]).enact("100", "51").purpose(t + 400 * DAY)), true, "the congress redefines the term the regulator's protected duty acts on, by ordinary law: a higher rank is not bound by the regulator's protection, and takes the term over");
    l.push_code(t + 300, act(k, cvm("3", t + 300, t + 300 + 30 * DAY, vec![revoke("obligation", "cvm.registro-oferta")]).enact("5", "3").purpose(t + 400 * DAY)), false, "entrenched", "refused (entrenched): 3 of 5 do not release what the board protected");
    l.push(
        t + 360,
        act(
            k,
            ActSpec::new(
                "TEST-CN",
                "LEI",
                "2",
                t + 360,
                t + 40 * DAY,
                vec![
                    term("distribuicao_propria", "activity", "Distribuição própria", "Distributing only the institution's own securities.", None),
                    offer(obj([("all", arr([activity("oferta_publica"), not(activity("distribuicao_propria"))]))]), "An authorized lender registers each public offering, unless it distributes only its own securities."),
                ],
            )
            .enact("100", "51")
            .purpose(t + 400 * DAY),
        ),
        true,
        "the congress amends the regulator's protected duty by an ordinary law: the regulator's self-binding does not bind a higher norm; the law takes ownership and the entrenchment ends",
    );
    l.push_code(t + 420, act(k, ActSpec::new("TEST-CN", "LEI", "3", t + 420, t + 120 * DAY, vec![entrench("disentrench", "obligation", "cvm.aviso-risco")]).enact("100", "61")), false, "owner", "refused (owner): the congress outranks the regulator but does not own its duty, so it cannot release the regulator's protection without taking the duty over");
    l.push_code(t + 421, act(k, cvm("9", t + 421, t + 421 + 30 * DAY, vec![entrench("disentrench", "obligation", "cn.sigilo")]).enact("5", "4")), false, "owner", "refused (owner): the regulator does not outrank the congress; the rank check comes before any other check of the operation");
    l.push(t + 480, act(k, cvm("4", t + 480, t + 480 + 30 * DAY, vec![revoke("obligation", "cvm.aviso-risco")]).enact("5", "4").purpose(t + 400 * DAY)), true, "the board revokes its protected duty, meeting its own rule: the entrenchment goes with it");
    l.push(t + 540, act(k, cvm("5", t + 540, t + 540 + 31 * DAY, vec![warn("A financial institution tells its customers, in writing, the risks of what it sells.")]).purpose(t + 400 * DAY)), true, "the regulator creates the duty again by an ordinary resolution: the new duty is not protected");
    l.push_code(
        t + 600,
        act(
            k,
            ActSpec::new("TEST-BCB", "RES", "1", t + 600, t + 600 + DAY, vec![obl("bcb.dispensa-sigilo", "must_do", "compartilhar_dados_sem_consentimento", "credor_autorizado", s("always"), "executable", "privacidade", "log", "x", vec![("overrides", strs(&["cn.sigilo"]))])]).purpose(t + 400 * DAY),
        ),
        false,
        "owner",
        "refused (owner): a regulation cannot set aside a law by declaring an override; its only finding, since nothing pending is to blame",
    );
    let simplified = |id: &str, issuer: &'static str, num: &'static str, time: i64| {
        ActSpec::new(
            issuer,
            "RES",
            num,
            time,
            t + 32 * DAY,
            vec![
                term("carteira_credito", "attribute", "Carteira de crédito", "The institution's outstanding credit portfolio, in reais.", Some("BRL")),
                term("informar_risco_simplificado", "action", "Informar risco (formulário simplificado)", "Telling customers the risks on the simplified form.", None),
                param("limite_simplificado", "amount", "BRL", s("500000"), "protecao_cliente", "The portfolio below which a lender may use the simplified form."),
                obl(
                    id,
                    "must_disclose",
                    "informar_risco_simplificado",
                    "credor_autorizado",
                    cmp_param("carteira_credito", "<", "limite_simplificado"),
                    "executable",
                    "protecao_cliente",
                    "record",
                    "A lender whose portfolio is below the limit tells customers the risks on the simplified form, instead of the general duty.",
                    vec![("overrides", strs(&["cvm.aviso-risco"]))],
                ),
            ],
        )
        .purpose(t + 400 * DAY)
    };
    l.push_code(t + 660, act(k, simplified("bcb.aviso-simplificado", "TEST-BCB", "2", t + 660)), false, "owner", "refused (owner): the central bank shares the regulator's rank, so it cannot set aside the regulator's duty; an override is an amendment, open only to the owner or a higher rank");
    l.push(t + 661, act(k, simplified("cvm.aviso-simplificado", "TEST-CVM", "6", t + 661)), true, "the regulator itself sets aside its general duty for small lenders: the special rule over the general, by the rule's owner");
    l.push(
        t + 720,
        act(
            k,
            ActSpec::new(
                "TEST-CN",
                "LEI",
                "4",
                t + 720,
                t + 33 * DAY,
                vec![
                    term("microcredito", "activity", "Microcrédito", "Lending small amounts to individuals and micro-enterprises.", None),
                    term("informar_risco_oral", "action", "Informar risco oralmente", "Telling customers the risks in person, orally.", None),
                    obl(
                        "cn.aviso-microcredito",
                        "must_disclose",
                        "informar_risco_oral",
                        "credor_autorizado",
                        activity("microcredito"),
                        "executable",
                        "protecao_cliente",
                        "record",
                        "A lender making microcredit tells customers the risks orally, instead of on the simplified form.",
                        vec![("overrides", strs(&["cvm.aviso-simplificado"]))],
                    ),
                ],
            )
            .enact("100", "51")
            .purpose(t + 400 * DAY),
        ),
        true,
        "a law sets aside the regulator's special rule for microcredit: a higher rank may override",
    );
    let tq = t + 41 * DAY;
    let views = Views {
        snapshots: vec![t + 31 * DAY, tq],
        diffs: vec![(t + 2 * DAY, t + 31 * DAY), (t + 31 * DAY, tq)],
        queries: vec![
            query(tq, "credor_autorizado", &["oferta_publica"], &[("carteira_credito", "300000")]),
            query(tq, "credor_autorizado", &[], &[]),
            query(tq, "credor_autorizado", &["oferta_publica", "distribuicao_propria"], &[("carteira_credito", "900000")]),
            query(tq, "instituicao_financeira", &[], &[]),
            query(tq, "credor_autorizado", &["microcredito"], &[("carteira_credito", "300000")]),
            query(tq, "credor_autorizado", &["microcredito"], &[]),
            query(tq, "classe_inexistente", &[], &[]),
        ],
    };
    Built {
        name: "03-hierarchy",
        about: "Hierarchy of norms: geneses refused (an instrument code with a hyphen, a threshold above the keys, a key shared by two issuers, a signature by an unlisted key); a regulator's board creating and entrenching a duty in one act, entrenching another, and refused below its rule; a higher law amending a protected duty, taking ownership and ending the protection; a higher issuer refused when it tries to release a protection it does not own, and a lower one refused by rank; a revoke ending a protection and a re-creation without it; overrides refused from a lower and from an equal rank, accepted from the owner and from a higher rank; oracle answers with obligations set aside (including by a rule itself set aside, and one whose own condition is unknown), undetermined because an overriding rule's condition is unknown, and a query refused for an unknown class.",
        ledger: l,
        views,
    }
}

// 04: verbs, impact names, predicates

fn scenario_views(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    l.push(t, genesis(k), true, "genesis");
    l.push(t + 60, founding_law(k, t + 60), true, "the founding law");
    l.push(t + 120, census(k, t + 120, &[("credor_autorizado", "40"), ("instituicao_financeira", "150")]), true, "the census: 40 lenders, 150 institutions");
    let cvm = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-CVM", "RES", num, time, in_force, ops).purpose(t + 400 * DAY);
    let bcb = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-BCB", "RES", num, time, in_force, ops);
    let conduct = |applies_if: Value| obl("cvm.politica-conduta", "must_implement", "manter_politica_conduta", "instituicao_financeira", applies_if, "principle", "governanca", "control", "A financial institution keeps a code of conduct adequate to its business.", vec![]);
    let notice = |action: &str| obl("cvm.aviso-cliente", "must_do", action, "credor_autorizado", not(cmp_value("carteira_credito", "<", "100000")), "executable", "protecao_cliente", "record", "A lender whose portfolio is not below 100 000 reais notifies customers of changes in terms.", vec![]);
    let exit_fee = |kind: &str| obl("cvm.taxa-saida", kind, "cobrar_taxa_saida", "credor_autorizado", s("always"), "executable", "protecao_cliente", "filing", "Exit fees.", vec![]);
    l.push(
        t + 180,
        act(
            k,
            cvm(
                "1",
                t + 180,
                t + 2 * DAY,
                vec![
                    term("manter_politica_conduta", "action", "Manter código de conduta", "Keeping a code of conduct.", None),
                    term("registrar_oferta", "action", "Registrar oferta", "Registering an offering with the regulator.", None),
                    term("oferta_publica", "activity", "Oferta pública", "Offering securities to the public.", None),
                    term("carteira_credito", "attribute", "Carteira de crédito", "The institution's outstanding credit portfolio, in reais.", Some("BRL")),
                    param("limite_oferta", "amount", "BRL", s("5000000"), "autorizacao", "The portfolio from which every lender registers its offerings."),
                    conduct(s("always")),
                    obl("cvm.registro-oferta", "must_do", "registrar_oferta", "credor_autorizado", obj([("any", arr([activity("oferta_publica"), cmp_param("carteira_credito", ">=", "limite_oferta")]))]), "executable", "autorizacao", "record", "A lender registers its offerings when it offers to the public or its portfolio reaches the limit.", vec![]),
                ],
            ),
        ),
        true,
        "census decides the order: the principle for 150 institutions (150×1×2 = 300) comes before the executable duties for 40 lenders (40×3×2 = 240); with no census the lenders would come first",
    );
    l.push(
        t + 240,
        act(
            k,
            cvm(
                "2",
                t + 240,
                t + 3 * DAY,
                vec![
                    term("distribuicao_propria", "activity", "Distribuição própria", "Distributing only the institution's own securities.", None),
                    term("avisar_cliente", "action", "Avisar cliente", "Notifying customers of changes in terms.", None),
                    conduct(not(activity("distribuicao_propria"))),
                    notice("avisar_cliente"),
                ],
            ),
        ),
        true,
        "newness decides the order: creating a lender duty (40×3×2 = 240) outweighs conditioning the institutions' principle (150×1×1 = 150); without the ×2 it would not",
    );
    l.push(t + 300, act(k, bcb("1", t + 300, t + 4 * DAY, vec![param("moedas_aceitas", "set", "currency", strs(&["BRL", "USD"]), "custodia", "Currencies a custodian may hold."), param("limite_custodia", "amount", "BRL", s("1000000"), "custodia", "The custody limit.")])), true, "two parameters no obligation uses: FIXA with no subject");
    l.push(t + 360, act(k, bcb("2", t + 360, t + 5 * DAY, vec![param("moedas_aceitas", "set", "currency", strs(&["BRL", "EUR", "USD"]), "custodia", "Currencies a custodian may hold."), param("limite_custodia", "amount", "BRL", s("800000"), "custodia", "The custody limit.")])), true, "AMPLIA (a strict superset) and REDUZ (a lower amount)");
    l.push(t + 420, act(k, bcb("3", t + 420, t + 6 * DAY, vec![param("moedas_aceitas", "set", "currency", strs(&["BRL"]), "custodia", "Currencies a custodian may hold."), param("limite_custodia", "amount", "BRL", s("800000"), "capital", "The custody limit.")])), true, "REDUZ (a strict subset) and FIXA (same value, another domain)");
    l.push(t + 480, act(k, bcb("4", t + 480, t + 7 * DAY, vec![param("moedas_aceitas", "set", "currency", strs(&["CHF"]), "custodia", "Currencies a custodian may hold.")])), true, "FIXA: a set that is neither a superset nor a subset");
    l.push(
        t + 540,
        act(
            k,
            cvm(
                "3",
                t + 540,
                t + 8 * DAY,
                vec![
                    term("avisar_cliente_por_escrito", "action", "Avisar cliente por escrito", "Notifying customers of changes in terms, in writing.", None),
                    term("cobrar_taxa_saida", "action", "Cobrar taxa de saída", "Charging a fee when a customer leaves.", None),
                    notice("avisar_cliente_por_escrito"),
                    exit_fee("must_disclose"),
                ],
            ),
        ),
        true,
        "EXIGE for a changed action and EXIGE for a new duty, merged into one pair (120 + 240)",
    );
    l.push(t + 600, act(k, cvm("4", t + 600, t + 9 * DAY, vec![exit_fee("must_not")])), true, "VEDA: the exit fee, once to be disclosed, is now forbidden");
    let registro = |applies_if: Value, extra: Vec<(&str, Value)>| obl("cvm.registro-oferta", "must_do", "registrar_oferta", "credor_autorizado", applies_if, "executable", "autorizacao", "record", "A lender registers its offerings when it offers to the public or its portfolio reaches the limit.", extra);
    let registro_if = || obj([("any", arr([activity("oferta_publica"), cmp_param("carteira_credito", ">=", "limite_oferta")]))]);
    l.push(
        t + 660,
        act(
            k,
            cvm(
                "5",
                t + 660,
                t + 10 * DAY,
                vec![
                    param("prazo_registro", "days", "days", s("30"), "prazos", "Days to register an offering."),
                    registro(registro_if(), vec![("deadline", obj([("within_days", s("prazo_registro"))]))]),
                    term("patrimonio_liquido", "attribute", "Patrimônio líquido", "The customer's net worth, in reais.", Some("BRL")),
                    term("avaliar_perfil", "action", "Avaliar perfil", "Assessing whether a product suits the customer.", None),
                    obl(
                        "cvm.perfil-cliente",
                        "must_do",
                        "avaliar_perfil",
                        "credor_autorizado",
                        obj([("any", arr([cmp_value("carteira_credito", ">=", "1000000"), obj([("all", arr([activity("oferta_publica"), cmp_value("patrimonio_liquido", ">=", "500000")]))])]))]),
                        "executable",
                        "protecao_cliente",
                        "record",
                        "A lender assesses suitability when its portfolio is large, or when it offers to the public to wealthy customers.",
                        vec![],
                    ),
                ],
            ),
        ),
        true,
        "a deadline added to a duty that had none (the diff shows null before), and a duty whose condition nests all inside any",
    );
    l.push(t + 720, act(k, ActSpec::new("TEST-CVM", "RES", "6", t + 720, t + 11 * DAY, vec![term("registrar_oferta", "action", "Registrar oferta", "Registering an offering with the regulator, and keeping the registration current.", None)])), true, "a term redefined: a term's text is its definition, so the change is substantive, and the duty that reads it shows a reach change named FIXA");
    l.push(
        t + 780,
        act(
            k,
            ActSpec::new(
                "TEST-CVM",
                "RES",
                "7",
                t + 780,
                t + 12 * DAY,
                vec![class("credor_rural", "Credor rural", "A lender to farmers.", Some("credor_autorizado")), class("credor.digital", "Credor digital", "A lender operating only online.", Some("credor_autorizado"))],
            ),
        ),
        true,
        "two classes added under the lenders: every duty that binds lenders now binds them (CONDICIONA); neither is in the census, so each counts 1; ties fall to the subject id, and credor.digital sorts before credor_rural although CREDOR RURAL would sort first by display",
    );
    l.push(
        t + 840,
        act(
            k,
            cvm(
                "8",
                t + 840,
                t + 13 * DAY,
                vec![
                    class("credor_rural", "Credor rural", "A lender to farmers, outside the regulator's lender rules.", None),
                    obl("cvm.politica-conduta", "must_implement", "manter_politica_conduta", "instituicao_financeira", not(activity("distribuicao_propria")), "principle", "governanca", "control", "A financial institution keeps a written code of conduct adequate to its business.", vec![]),
                ],
            ),
        ),
        true,
        "one act rewords a duty and takes a class out of its reach: the diff lists the editorial change and, for the same duty, the reach change",
    );
    let tq = t + 14 * DAY;
    let views = Views {
        snapshots: vec![tq],
        diffs: vec![(t + 2 * DAY, t + 10 * DAY), (t + 10 * DAY, tq)],
        queries: vec![
            query(tq, "credor_autorizado", &["oferta_publica"], &[]),
            query(tq, "credor_autorizado", &[], &[]),
            query(tq, "credor_autorizado", &[], &[("carteira_credito", "1000")]),
            query(tq, "credor_autorizado", &["distribuicao_propria"], &[("carteira_credito", "200000")]),
            query(tq, "instituicao_financeira", &[], &[]),
        ],
    };
    Built {
        name: "04-views",
        about: "Verbs and names: census and newness each deciding an order; FIXA, AMPLIA, REDUZ (amount and set), FIXA for a domain change and for an unordered set, CONDICIONA, EXIGE (action change, creation), VEDA (kind change); oracle answers through any, not, a literal comparison, and unknown values.",
        ledger: l,
        views,
    }
}

fn answer(l: &Ledger, q: &Value) -> Value {
    match rp::views::oracle(l, q) {
        Ok(v) => v,
        Err(e) => obj([("refused", s(&e))]),
    }
}

fn generate(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let k = Keys::new();
    let scenarios = vec![scenario_timeline(&k), scenario_checks(&k), scenario_hierarchy(&k), scenario_views(&k), coverage::scenario_coverage(&k), coverage::scenario_peers(&k), coverage::scenario_lapses(&k), coverage::scenario_signatures(&k), coverage::scenario_direction(&k)];
    let mut files = vec![("keys.json".to_string(), k.to_value())];
    for b in &scenarios {
        files.push((format!("ledgers/{}.json", b.name), render(b)));
    }
    files.into_iter().map(|(n, v)| (dir.join(n), pretty::render(&v).into_bytes())).collect()
}

/// A scenario replayed: every entry's expected outcome, and the views it asks for.
fn render(b: &Built) -> Value {
    render_on(b, NET)
}

/// A scenario replayed on a ledger of network `net`.
fn render_on(b: &Built, net: &str) -> Value {
    {
        let mut led = Ledger::new(net);
        let mut exp = Vec::new();
        for (i, e) in b.ledger.entries.iter().enumerate() {
            let o = led.apply(e.time, &e.record);
            if o.accepted != e.ok {
                panic!("{}: entry {i} accepted={} reason={:?} findings={:?}", b.name, o.accepted, o.reason, o.findings);
            }
            let is_act = e.record.get("schema").and_then(Value::as_str) == Some("rp.act/1");
            let findings = o.findings.clone().unwrap_or_default();
            match e.code {
                Some(code) => {
                    if !findings.iter().any(|x| x.code == code) || (!e.ok && findings[0].code != code) {
                        panic!("{}: entry {i} wanted finding {code}, got {:?}", b.name, o.findings);
                    }
                }
                None if is_act && !findings.is_empty() => panic!("{}: entry {i} has unexpected findings {:?}", b.name, o.findings),
                None => {}
            }
            if std::env::var("EXPLAIN").is_ok() {
                eprintln!("{} #{i} {} {} | {}", b.name, o.accepted, o.reason, e.note.unwrap_or(""));
                for out in &o.outputs {
                    eprintln!("    name: {}", out.get("name").and_then(Value::as_str).unwrap_or(""));
                }
            }
            let mut m = vec![("accepted", Value::Bool(o.accepted)), ("outputs", Value::Arr(o.outputs.clone()))];
            if !o.reason.is_empty() {
                m.push(("reason", s(&o.reason)));
            }
            if let Some(f) = &o.findings {
                m.push(("findings", Value::Arr(f.iter().map(|x| x.to_value()).collect())));
            }
            exp.push(obj(m));
        }
        let entries: Vec<Value> = b
            .ledger
            .entries
            .iter()
            .map(|e| {
                let mut m = vec![("time", ts(e.time)), ("record", e.record.clone())];
                if let Some(n) = e.note {
                    m.push(("note", s(n)));
                }
                obj(m)
            })
            .collect();
        let snapshots: Vec<Value> = b.views.snapshots.iter().map(|t| obj([("at", ts(*t)), ("snapshot", rp::views::snapshot(&led, *t))])).collect();
        let diffs: Vec<Value> = b.views.diffs.iter().map(|(a, z)| obj([("from", ts(*a)), ("to", ts(*z)), ("changes", Value::Arr(rp::views::diff_between(&led, *a, *z).iter().map(|c| c.to_value()).collect()))])).collect();
        let queries: Vec<Value> = b.views.queries.iter().map(|q| obj([("query", q.clone()), ("answer", answer(&led, q))])).collect();
        let expect = vec![("entries", Value::Arr(exp)), ("snapshots", Value::Arr(snapshots)), ("diffs", Value::Arr(diffs)), ("queries", Value::Arr(queries))];
        obj([("about", s(b.about)), ("network", s(net)), ("entries", Value::Arr(entries)), ("expect", obj(expect))])
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("write") => {
            let dir = PathBuf::from(&args[2]);
            for (p, b) in generate(&dir) {
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, b).unwrap();
            }
            println!("wrote vectors to {}", dir.display());
        }
        Some("check") => {
            let dir = PathBuf::from(&args[2]);
            let mut bad = 0;
            for (p, b) in generate(&dir) {
                if std::fs::read(&p).ok().as_deref() != Some(&b[..]) {
                    eprintln!("differs: {}", p.display());
                    bad += 1;
                }
            }
            if bad > 0 {
                std::process::exit(1);
            }
            println!("all vectors reproduce");
        }
        _ => eprintln!("usage: rp-vectors write|check <dir>"),
    }
}
