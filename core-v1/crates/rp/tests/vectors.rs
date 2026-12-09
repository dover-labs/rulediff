// SPDX-License-Identifier: Apache-2.0
//! Replays every ledger in `testvectors/v1/ledgers/` from disk and compares every
//! outcome, snapshot, diff, and oracle answer against `expect`.

use envelope::json::{obj, parse, parse_timestamp, Value};
use rp::ledger::Ledger;
use std::path::PathBuf;

fn t(v: &Value, k: &str) -> i64 {
    parse_timestamp(v.get(k).and_then(Value::as_str).unwrap()).unwrap()
}

#[test]
fn vectors_replay() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testvectors/v1/ledgers");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("read testvectors/v1/ledgers")
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().is_some_and(|n| n != "keys.json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 9);
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        let v = parse(&std::fs::read(&f).unwrap()).unwrap();
        let exp = v.get("expect").unwrap();
        let mut l = Ledger::new(v.get("network").and_then(Value::as_str).unwrap());
        let entries = v.get("entries").and_then(Value::as_arr).unwrap();
        let want = exp.get("entries").and_then(Value::as_arr).unwrap();
        assert_eq!(entries.len(), want.len(), "{name}");
        for (i, (e, w)) in entries.iter().zip(want).enumerate() {
            let o = l.apply(t(e, "time"), e.get("record").unwrap());
            assert_eq!(Some(&Value::Bool(o.accepted)), w.get("accepted"), "{name} entry {i}");
            assert_eq!(
                (!o.reason.is_empty()).then(|| Value::from(o.reason.as_str())).as_ref(),
                w.get("reason"),
                "{name} entry {i} reason"
            );
            assert_eq!(Some(&Value::Arr(o.outputs.clone())), w.get("outputs"), "{name} entry {i} outputs");
            let f = o.findings.as_ref().map(|f| Value::Arr(f.iter().map(|x| x.to_value()).collect()));
            assert_eq!(f.as_ref(), w.get("findings"), "{name} entry {i} findings");
        }
        for s in exp.get("snapshots").and_then(Value::as_arr).unwrap() {
            assert_eq!(&rp::views::snapshot(&l, t(s, "at")), s.get("snapshot").unwrap(), "{name} snapshot");
        }
        for d in exp.get("diffs").and_then(Value::as_arr).unwrap() {
            let got = Value::Arr(
                rp::views::diff_between(&l, t(d, "from"), t(d, "to"))
                    .iter()
                    .map(|c| c.to_value())
                    .collect(),
            );
            assert_eq!(&got, d.get("changes").unwrap(), "{name} diff");
        }
        for q in exp.get("queries").and_then(Value::as_arr).unwrap() {
            let got = rp::views::oracle(&l, q.get("query").unwrap())
                .unwrap_or_else(|e| obj([("refused", Value::from(e.as_str()))]));
            assert_eq!(&got, q.get("answer").unwrap(), "{name} query");
        }
    }
}
