// SPDX-License-Identifier: Apache-2.0
//! `rp`: replay a RuleDiff ledger and query it. JSON in, JSON out.
//!
//! A ledger file is `{ network, entries: [{ time, record }] }`; other members are
//! ignored, so every file in `testvectors/v1/ledgers/` is a ledger file.
//!
//! rp replay <ledger.json>                      the outcome of every entry
//! rp check <ledger.json> <time> <act.json>     the report an act would get at <time>
//! rp snapshot <ledger.json> <time>             the body of rules in force at <time>
//! rp diff <ledger.json> <from> <to>            what changed between two dates, and why
//! rp oracle <ledger.json> <query.json>         which obligations apply to a profile
//! rp interp <ledger.json> <layer_id> <time>    resolved interpretation thresholds at <time>
//! rp limitations                               what these answers do not prove
//!
//! Times are RFC 3339 UTC (`2027-02-01T12:00:00Z`). `check` writes nothing: it replays
//! the ledger and applies the act on a copy. It exits 1 when the act would be refused
//! or carries findings.

mod pretty;

use envelope::json::{obj, parse, parse_timestamp, Value};
use rp::ledger::{Ledger, Outcome};
use std::process::exit;

fn fail(m: impl std::fmt::Display) -> ! {
    eprintln!("rp: {m}");
    exit(2)
}

fn read_json(p: &str) -> Value {
    let b = std::fs::read(p).unwrap_or_else(|e| fail(format!("{p}: {e}")));
    parse(&b).unwrap_or_else(|e| fail(format!("{p}: {e:?}")))
}

fn time(s: &str) -> i64 {
    parse_timestamp(s).unwrap_or_else(|| fail(format!("{s} is not an RFC 3339 UTC time")))
}

fn outcome(o: &Outcome) -> Value {
    let mut m = vec![
        ("accepted", Value::Bool(o.accepted)),
        ("outputs", Value::Arr(o.outputs.clone())),
    ];
    if !o.reason.is_empty() {
        m.push(("reason", Value::from(o.reason.as_str())));
    }
    if let Some(f) = &o.findings {
        m.push(("findings", Value::Arr(f.iter().map(|x| x.to_value()).collect())));
    }
    obj(m)
}

fn replay(path: &str) -> (Ledger, Vec<Value>) {
    let v = read_json(path);
    let network = v
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or_else(|| fail("the ledger has no network"));
    let entries = v
        .get("entries")
        .and_then(Value::as_arr)
        .unwrap_or_else(|| fail("the ledger has no entries"));
    let mut l = Ledger::new(network);
    let mut out = Vec::new();
    let mut last = i64::MIN;
    for (i, e) in entries.iter().enumerate() {
        let t = time(
            e.get("time")
                .and_then(Value::as_str)
                .unwrap_or_else(|| fail(format!("entry {i} has no time"))),
        );
        if t < last {
            fail(format!("entry {i}: times never decrease"));
        }
        last = t;
        let r = e.get("record").unwrap_or_else(|| fail(format!("entry {i} has no record")));
        out.push(outcome(&l.apply(t, r)));
    }
    (l, out)
}

fn print(v: &Value) {
    print!("{}", pretty::render(v));
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| {
        a.get(i)
            .map(String::as_str)
            .unwrap_or_else(|| fail("missing argument; run rp without arguments for usage"))
    };
    match a.first().map(String::as_str) {
        Some("replay") => print(&Value::Arr(replay(arg(1)).1)),
        Some("check") => {
            let (mut l, _) = replay(arg(1));
            let t = time(arg(2));
            if t < l.now {
                fail("the act's time is before the ledger's last entry");
            }
            let o = l.apply(t, &read_json(arg(3)));
            print(&outcome(&o));
            if !o.accepted || o.findings.as_ref().is_some_and(|f| !f.is_empty()) {
                exit(1);
            }
        }
        Some("snapshot") => {
            let (l, _) = replay(arg(1));
            print(&rp::views::snapshot(&l, time(arg(2))));
        }
        Some("diff") => {
            let (l, _) = replay(arg(1));
            let changes = rp::views::diff_between(&l, time(arg(2)), time(arg(3)));
            print(&Value::Arr(changes.iter().map(|c| c.to_value()).collect()));
        }
        Some("oracle") => {
            let (l, _) = replay(arg(1));
            print(&rp::views::oracle(&l, &read_json(arg(2))).unwrap_or_else(|e| fail(e)));
        }
        Some("interp") => {
            let (l, _) = replay(arg(1));
            let lid = arg(2);
            let t = time(arg(3));
            let st = l
                .interp_layers
                .get(lid)
                .unwrap_or_else(|| fail(format!("unknown interp layer {lid}")));
            print(&st.status_value(t));
        }
        Some("limitations") => {
            print(&Value::Arr(rp::LIMITATIONS.iter().map(|s| Value::from(*s)).collect()));
        }
        _ => {
            eprintln!("usage: rp replay|check|snapshot|diff|oracle|interp|limitations ...");
            exit(2);
        }
    }
}
