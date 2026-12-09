// SPDX-License-Identifier: Apache-2.0
//! Deterministic pretty-printing for vector files: two-space indent, keys sorted,
//! strings escaped exactly as in canonical form. Parsing a vector file and taking
//! its canonical form gives the same bytes as canonicalizing the original value.

use envelope::json::Value;

pub fn render(v: &Value) -> String {
    let mut out = String::new();
    write(v, 0, &mut out);
    out.push('\n');
    out
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write(v: &Value, depth: usize, out: &mut String) {
    match v {
        Value::Arr(a) if !a.is_empty() => {
            out.push_str("[\n");
            for (i, x) in a.iter().enumerate() {
                push_indent(out, depth + 1);
                write(x, depth + 1, out);
                if i + 1 < a.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, depth);
            out.push(']');
        }
        Value::Obj(m) if !m.is_empty() => {
            out.push_str("{\n");
            for (i, (k, x)) in m.iter().enumerate() {
                push_indent(out, depth + 1);
                out.push_str(&Value::Str(k.clone()).to_canonical_string());
                out.push_str(": ");
                write(x, depth + 1, out);
                if i + 1 < m.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, depth);
            out.push('}');
        }
        other => out.push_str(&other.to_canonical_string()),
    }
}
