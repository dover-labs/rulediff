// SPDX-License-Identifier: Apache-2.0
//! 05: coverage scenarios for peers, lapses, ended protections, override rings, and direction.

use super::*;

pub(crate) fn scenario_coverage(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    l.push(t, genesis(k), true, "genesis");
    l.push(t + 60, founding_law(k, t + 60), true, "the founding law: cn.sigilo binds every financial institution");
    l.push(t + 90, entrenching_law(k, t + 90), true, "its entrenchment, in force from day 90");
    l.push(t + 120, credit_resolution(k, t + 120, "enacted"), true, "the central bank's credit resolution, with its term revisar_modelo_risco");
    let tc = t + 100 * DAY;
    let bcb = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-BCB", "RES", num, time, in_force, ops);
    let cvm = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-CVM", "RES", num, time, in_force, ops);
    let cn = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-CN", "LEI", num, time, in_force, ops);
    let digital = |parent: Option<&str>| class("bcb.digital", "Credor digital", "An authorized lender operating only online.", parent);

    // Peers are not bound by each other's protection.
    let x = tc + 1;
    let tp = x + 30 * DAY;
    l.push(
        x,
        act(k, cvm("30", x, tp, vec![obl("cvm.revisao", "must_do", "revisar_modelo_risco", "credor_autorizado", s("always"), "executable", "governanca", "record", "A lender reviews its risk model.", vec![]), entrench("entrench", "obligation", "cvm.revisao")]).enact("5", "4").purpose(x + 400 * DAY)),
        true,
        "the securities regulator, with its board's vote, creates and entrenches a duty on the congress's lenders that reads the central bank's term: allowed, and the term stays the central bank's to move",
    );
    let x = tc + 2;
    l.push(x, act(k, bcb("30", x, tp + DAY, vec![term("revisar_modelo_risco", "action", "Revisar modelo de risco", "Reviewing the credit-risk model and its validation data.", None)])), true, "after the duty takes effect, the central bank redefines its term: a peer of the duty's owner is not bound by its protection, and the move is named on the duty as a change of reach");
    let x = tc + 3;
    l.push(x, act(k, bcb("31", x, tp + 2 * DAY, vec![digital(Some("credor_autorizado"))])), true, "the central bank adds a class under the lenders: both protected duties now bind it");
    let x = tc + 4;
    l.push(x, act(k, bcb("32", x, tp + 3 * DAY, vec![digital(Some("instituicao_financeira"))])), true, "and moves it out from under the lenders: the securities regulator's duty no longer binds it, which a peer may do; the congress's duty still does");
    let x = tc + 5;
    l.push_code(x, act(k, bcb("33", x, tp + 4 * DAY, vec![digital(None)])), false, "entrenched", "refused (entrenched): moving it out of the financial institutions would narrow the congress's protected duty, and the central bank ranks below the congress");

    // A lapse is not the higher act's own change.
    let rot = |v: &str| param("p.rot", "count", "units", s(v), "prazos", "A test parameter.");
    let x = tc + 10;
    l.push(x, act(k, bcb("34", x, x + DAY, vec![rot("1")])), true, "the central bank creates a parameter");
    let x = tc + 11;
    l.push(x, act(k, bcb("35", x, x + 60 * DAY, vec![class("bcb.nova", "Nova", "A new kind of institution.", Some("instituicao_financeira")), rot("7")])), true, "and enacts, for day 60, a new class under the financial institutions and a new value for the parameter");
    let x = tc + 12;
    l.push(
        x,
        act(k, cn("30", x, x + 10 * DAY, vec![rot("2")]).enact("100", "51")),
        true,
        "an ordinary law takes the parameter over from day 10: the central bank's pending act would put a parameter it no longer owns, so it lapses whole, its class included (listed in the report). The class it would have added under the protected duty is not the law's own change, so the law needs no vote",
    );

    // Protection that has ended protects nothing.
    let x = tc + 20;
    l.push(x, act(k, bcb("36", x, x + DAY, vec![class("bcb.g2", "G2", "A test group.", Some("instituicao_financeira")), class("bcb.f2", "F2", "A test firm.", Some("instituicao_financeira"))])), true, "the central bank adds a group and a firm under the financial institutions");
    let x = tc + 21;
    l.push(x, act(k, cn("31", x, x + 100 * DAY, vec![entrench("disentrench", "obligation", "cn.sigilo")]).enact("100", "60")), true, "with the vote, the congress releases its duty from day 100");
    let x = tc + 22;
    l.push(x, act(k, cn("32", x, x + 120 * DAY, vec![class("bcb.g2", "G2", "A test group outside the financial system.", None)]).enact("100", "51")), true, "and, by an ordinary law, takes the group out of the financial system from day 120");
    let x = tc + 23;
    l.push(x, act(k, bcb("37", x, x + 50 * DAY, vec![class("bcb.f2", "F2", "A test firm.", Some("bcb.g2"))])), true, "the central bank moves the firm under the group from day 50: nothing narrows then, and when the group leaves on day 120 the duty's protection has already ended, so nothing protected is taken from it");

    // An exception outside the duty sets nothing aside.
    let x = tc + 30;
    l.push(
        x,
        act(
            k,
            cn(
                "33",
                x,
                x + DAY,
                vec![
                    class("cn.associacao", "Associação", "A civil association.", None),
                    term("compartilhar_dados_pesquisa", "action", "Compartilhar dados para pesquisa", "Sharing anonymised customer data for research.", None),
                    obl("cn.excecao-associacao", "must_do", "compartilhar_dados_pesquisa", "cn.associacao", s("always"), "executable", "privacidade", "log", "A civil association may share anonymised data for research.", vec![("overrides", strs(&["cn.sigilo"]))]),
                ],
            )
            .enact("100", "51")
            .purpose(x + 400 * DAY),
        ),
        true,
        "an ordinary law adds an exception to the protected duty for civil associations, which the duty does not bind: it sets nothing aside, so it needs no vote",
    );

    // Rings of overrides, the order of findings at one path, a choice's tier finding.
    let ring = |id: &str, over: &[&str]| obl(id, "must_do", "revisar_modelo_risco", "credor_autorizado", s("always"), "executable", "governanca", "record", "Test obligation.", vec![("overrides", strs(over))]);
    let x = tc + 40;
    l.push_code(
        x,
        act(k, bcb("38", x, x + DAY, vec![ring("bcb.a", &["bcb.b"]), ring("bcb.b", &["bcb.a", "bcb.c"]), ring("bcb.c", &["bcb.a"]), ring("bcb.d", &["bcb.e"]), ring("bcb.e", &["bcb.d"])]).purpose(x + 400 * DAY)),
        false,
        "conflict",
        "refused (conflict), twice: a, b and c override one another in two overlapping rings, which is one component and one finding, at c, naming a; d and e are a second component, at e, naming d",
    );
    let x = tc + 41;
    l.push_code(
        x,
        act(k, bcb("39", x, x + DAY, vec![obl("bcb.dupla", "must_do", "zz.acao", "credor_autorizado", activity("aa.atividade"), "executable", "governanca", "record", "Test obligation.", vec![])]).purpose(x + 400 * DAY)),
        false,
        "undefined",
        "refused (undefined), twice at one obligation: ordered by ref, term:aa.atividade before term:zz.acao",
    );
    let x = tc + 42;
    l.push_code(
        x,
        act(k, bcb("40", x, x + DAY, vec![obl("bcb.escolha", "must_do", "revisar_modelo_risco", "credor_autorizado", s("always"), "parameterized", "governanca", "record", "Test obligation.", vec![("choice", obj([("min", s("revisao_modelo_max")), ("max", s("revisao_modelo_min"))]))])]).purpose(x + 400 * DAY)),
        false,
        "tier",
        "refused (tier): a choice whose minimum (180 days) exceeds its maximum (30); ref names the minimum",
    );

    // C11 compares findings by code, path and ref.
    let x = tc + 50;
    l.push(
        x,
        act(
            k,
            bcb(
                "41",
                x,
                x + DAY,
                vec![
                    term("bcb.t1", "action", "T1", "A test action.", None),
                    term("bcb.t3", "action", "T3", "Another test action.", None),
                    obl("bcb.o", "must_do", "bcb.t1", "credor_autorizado", s("always"), "executable", "governanca", "record", "Test obligation.", vec![]),
                ],
            )
            .purpose(x + 400 * DAY),
        ),
        true,
        "the central bank creates two actions and a duty on the first",
    );
    let x = tc + 51;
    l.push(x, act(k, cn("34", x, x + 60 * DAY, vec![obl("bcb.o", "must_do", "bcb.t3", "credor_autorizado", s("always"), "executable", "governanca", "record", "Test obligation.", vec![])]).enact("100", "51").purpose(x + 400 * DAY)), true, "a law takes the duty over from day 60 and moves it to the second action");
    let x = tc + 52;
    l.push_code(
        x,
        act(k, bcb("42", x, x + 30 * DAY, vec![revoke("term", "bcb.t1"), revoke("term", "bcb.t3")]).proposed()),
        true,
        "breaks_pending",
        "a proposal revoking both actions from day 30: its own finding is the duty pointing at the first action; when the law takes effect the duty points at the second, a finding at the same path with another ref, so the proposal breaks the pending law",
    );

    let views = Views {
        snapshots: vec![tc + 80 * DAY, tc + 150 * DAY],
        diffs: vec![(tc, tc + 80 * DAY), (tp + DAY / 2, tp + 5 * DAY), (tc + 80 * DAY, tc + 150 * DAY)],
        queries: vec![query(tc + 80 * DAY, "bcb.digital", &[], &[]), query(tc + 80 * DAY, "cn.associacao", &[], &[])],
    };
    Built {
        name: "05-coverage",
        about: "Draft 6: a peer is not bound by another's protection (a duty entrenched by the securities regulator, reading the central bank's term and binding its classes, leaves them the central bank's to move), while the central bank, below the congress, stays bound by the congress's; a lapse a higher act causes is not its own change; protection that has ended protects nothing from a later narrowing; an exception outside the duty sets nothing aside; overlapping rings of overrides are one finding per component; findings at one path are ordered by ref; a choice's tier finding names its minimum; C11 compares findings by code, path and ref; a lapsed act is listed in snapshots and causes nothing in a diff.",
        ledger: l,
        views,
    }
}

/// 06: same-rank peer scenarios over a lower issuer, takeover rules, and entry-time delays.
pub(crate) fn scenario_peers(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    let list = vec![
        IssuerSpec { id: "TEST-CN", name: "Congresso (teste)", rank: "3", instruments: &["LEI"], keys: &["cn1", "cn2", "cn3"], threshold: "2", entrenchment: Some(("6000", "P90D", "100")) },
        IssuerSpec { id: "TEST-SEN", name: "Senado (teste)", rank: "3", instruments: &["LEI"], keys: &["sen1"], threshold: "1", entrenchment: Some(("6000", "P90D", "81")) },
        IssuerSpec { id: "TEST-BCB", name: "Banco Central (teste)", rank: "1", instruments: &["RES", "CIRC"], keys: &["bcb1", "bcb2", "bcb3"], threshold: "2", entrenchment: None },
    ];
    l.push(t, genesis_signed(k, &list, &["cn1", "cn2", "sen1", "bcb1", "bcb2"]), true, "genesis: a congress and a senate, both of rank 3, over a central bank of rank 1");
    let cn = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-CN", "LEI", num, time, in_force, ops);
    let sen = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-SEN", "LEI", num, time, in_force, ops);
    let bcb = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-BCB", "RES", num, time, in_force, ops);
    let lim = |v: &str| param("p.lim", "amount", "BRL", s(v), "reporte", "The portfolio from which the congress's duty applies.");
    l.push(t + 60, act(k, cn("1", t + 60, t + DAY, vec![class("instituicao_financeira", "Instituição financeira", "Any institution the regulator authorizes.", None), term("cn.acao", "action", "Reportar", "Reporting to the congress.", None), term("cn.carteira", "attribute", "Carteira", "The portfolio, in reais.", Some("BRL"))])), true, "the congress defines the institutions, an action and an attribute");
    l.push(t + 61, act(k, bcb("1", t + 61, t + DAY + 1, vec![lim("100"), class("bcb.f", "F", "A test firm.", Some("instituicao_financeira")), class("bcb.k", "K", "A test kind, outside the financial system.", None), class("bcb.z", "Z", "A test class nobody reads.", None)])), true, "the central bank sets a limit and three classes: a firm under the institutions, a kind outside them, and one nobody reads");
    let entrenched_from = t + 62 + 90 * DAY;
    l.push(
        t + 62,
        act(k, cn("2", t + 62, entrenched_from, vec![obl("cn.d", "must_do", "cn.acao", "instituicao_financeira", cmp_param("cn.carteira", ">=", "p.lim"), "executable", "reporte", "filing", "An institution whose portfolio reaches the central bank's limit reports to the congress.", vec![]), entrench("entrench", "obligation", "cn.d")]).enact("100", "60").purpose(entrenched_from + 400 * DAY)),
        true,
        "with its vote, the congress creates and entrenches a duty reading the central bank's limit, over the institutions",
    );
    l.push(
        t + 63,
        act(k, cn("3", t + 63, entrenched_from + DAY, vec![obl("cn.e", "must_do", "cn.acao", "bcb.k", s("always"), "executable", "reporte", "filing", "An exception for kind K.", vec![("overrides", strs(&["cn.d"]))])]).enact("100", "51").purpose(entrenched_from + 400 * DAY)),
        true,
        "by an ordinary law, an exception to the duty for kind K, which the duty does not bind: it sets nothing aside, so it needs no vote",
    );
    let tp = entrenched_from + 10 * DAY;
    l.push_code(tp, act(k, bcb("2", tp, tp + DAY, vec![lim("1000")])), false, "entrenched", "refused (entrenched): the central bank, below the congress, raising the limit the protected duty reads, so that it binds fewer institutions (draft 17: lowering it only tightens the duty, which a protection against loosening lets through; 09-direction)");
    l.push_code(tp + 1, act(k, sen("1", tp + 1, tp + DAY, vec![lim("1")])), false, "entrenched", "refused (entrenched), at the operation: the senate, the congress's peer, takes the limit over and lowers it; a peer may not take over what a protected duty reads");
    l.push_code(tp + 2, act(k, sen("2", tp + 2, tp + DAY, vec![class("bcb.f", "F", "A test firm.", None)])), false, "entrenched", "refused (entrenched), at the operation: the senate takes the firm the protected duty binds over and moves it out of the institutions");
    l.push(tp + 3, act(k, sen("3", tp + 3, tp + DAY, vec![class("bcb.k", "K", "A test kind.", Some("instituicao_financeira"))])), true, "the senate takes kind K over and moves it under the institutions: K is not in the protected duty's reach (its exception was recorded for no class), so a peer may take it; the duty now binds K, and the exception, still recorded for no class, does not set it aside for K");
    l.push(tp + 4, act(k, sen("4", tp + 4, tp + DAY, vec![class("bcb.z", "Z", "A test class the senate now defines.", None)])), true, "the senate takes over a class no protected duty reads: a takeover, but no weakening");
    l.push(tp + 5, act(k, sen("5", tp + 5, tp + DAY, vec![class("sen.x", "X", "A class of the senate's.", Some("instituicao_financeira"))])), true, "the senate adds its own class under the institutions: the congress's duty binds it, which only widens it");
    l.push(tp + 6, act(k, sen("6", tp + 6, tp + 2 * DAY, vec![class("sen.x", "X", "A class of the senate's.", None)])), true, "and moves it out again: a peer moving what it already owned is not bound by the congress's protection, and the duty names the move");
    l.push_code(tp + 7, act(k, cn("4", tp + 7, tp + DAY, vec![lim("1000")]).enact("100", "51")), false, "entrenched", "refused (entrenched): the congress itself takes the limit over by an ordinary law, without its rule, and raises it");
    let mut back = cn("5", tp + 8, tp + 8 + DAY, vec![entrench("disentrench", "obligation", "cn.d")]).enact("100", "60");
    back.published = t + 62;
    l.push_code(tp + 8, act(k, back), false, "entrenched", "refused (entrenched): a release with its vote, dated as published long ago so that 90 days separate publication and effect; the delay runs from the act's entry, one day before its effect");
    // a takeover in two steps, and binding by object rather than by act.
    l.push(tp + 9, act(k, bcb("3", tp + 9, tp + 3 * DAY, vec![class("bcb.w", "W", "Another class nobody reads.", None)])), true, "the central bank adds another class nobody reads");
    l.push_code(tp + 10, act(k, sen("7", tp + 10, tp + 3 * DAY, vec![lim("100")])), false, "entrenched", "refused (entrenched), at the operation: the senate re-puts the limit unchanged; it weakens nothing today, but as its owner the senate could then move it freely, so a peer may not take it over at all");
    l.push(tp + 11, act(k, sen("8", tp + 11, tp + 3 * DAY, vec![class("sen.y", "Y", "Another class of the senate's.", Some("instituicao_financeira"))])), true, "the senate adds another class of its own under the institutions");
    l.push(
        tp + 12,
        act(k, sen("9", tp + 12, tp + 4 * DAY, vec![class("bcb.w", "W", "Another class nobody reads.", None), class("sen.y", "Y", "Another class of the senate's.", None)])),
        true,
        "in one act the senate takes over a class nothing protected reads and moves its own class out of the institutions: the protection binds the objects taken over, not the whole act, so the move is the senate's to make",
    );
    // a recorded class that leaves the duty leaves the record.
    let x0 = tp + 20;
    l.push(x0, act(k, sen("10", x0, x0 + DAY, vec![class("sen.q", "Q", "A class of the senate's.", Some("instituicao_financeira"))])), true, "the senate adds a class of its own under the institutions");
    l.push(x0 + 1, act(k, bcb("4", x0 + 1, x0 + DAY, vec![class("bcb.h", "H", "A test holding.", Some("sen.q"))])), true, "the central bank adds a class of holdings under it");
    let x = x0 + 2;
    let exception = obl("cn.x", "must_do", "cn.acao", "bcb.h", s("always"), "executable", "reporte", "filing", "An exception for holdings.", vec![("overrides", strs(&["cn.d"]))]);
    l.push(x, act(k, cn("6", x, x + 91 * DAY, vec![exception]).enact("100", "60").purpose(x + 500 * DAY)), true, "with its vote, the congress excepts the holdings from its protected duty: the record holds the holdings");
    let x1 = x0 + 92 * DAY;
    l.push(x1, act(k, sen("11", x1, x1 + DAY, vec![class("sen.q", "Q", "A class of the senate's.", None)])), true, "the senate moves its own class out of the institutions, and the holdings under it leave the protected duty: a peer moving what it owns is not bound, and the holdings leave the exception's record");
    l.push(x1 + 1, act(k, bcb("5", x1 + 1, x1 + 2 * DAY, vec![class("bcb.h", "H", "Any financial institution.", Some("sen.q"))])), true, "the central bank redefines the holdings as any financial institution while they are outside the protected duty: nothing protected reads them");
    l.push(x1 + 2, act(k, bcb("6", x1 + 2, x1 + 3 * DAY, vec![class("bcb.h", "H", "Any financial institution.", Some("instituicao_financeira"))])), true, "and moves them back under the institutions: the duty binds them again, and, out of the record, the exception does not set it aside for them whatever their definition");
    // a peer's takeover entered first stands; a protection it would break is C11.
    let x2 = x1 + 10 * DAY;
    let z = |v: &str| param("p.z", "amount", "BRL", s(v), "reporte", "Another limit of the central bank's.");
    l.push(x2, act(k, bcb("7", x2, x2 + DAY, vec![z("50")])), true, "the central bank sets another limit");
    l.push(x2 + 1, act(k, sen("12", x2 + 1, x2 + 1000 * DAY, vec![z("50")])), true, "the senate takes the limit over, unchanged, in force in a thousand days: nothing protected reads it yet");
    let y = x2 + 2;
    let reads_z = obl("cn.z", "must_do", "cn.acao", "instituicao_financeira", cmp_param("cn.carteira", ">=", "p.z"), "executable", "reporte", "filing", "Reporting from the second limit.", vec![]);
    l.push_code(y, act(k, cn("7", y, y + 90 * DAY, vec![reads_z.clone(), entrench("entrench", "obligation", "cn.z")]).enact("100", "60").purpose(y + 500 * DAY)), false, "breaks_pending", "refused (breaks_pending): with its vote, the congress would entrench a duty reading that limit, which would refuse the senate's takeover when its turn comes; between peers the act entered first stands, so the congress sees it and negotiates (draft 13: drafts 9 to 12 made the takeover lapse, and each round found a way to turn the acts around it into a shield or a victim)");
    let after = x2 + 1 + 1001 * DAY;
    l.push(y + 1, act(k, cn("7", y + 1, after, vec![reads_z, entrench("entrench", "obligation", "cn.z")]).enact("100", "60").purpose(after + 500 * DAY)), true, "the same protection, in force a day after the senate's takeover: accepted; the limit is then the senate's, and a peer's protection does not freeze a peer's object");
    let views = Views {
        snapshots: vec![tp + 3 * DAY, x1 + 3600],
        diffs: vec![(tp, tp + 3 * DAY)],
        queries: vec![query(x1 + 3600, "bcb.h", &[], &[("cn.carteira", "1000")]), query(x1 + 4 * DAY, "bcb.h", &[], &[("cn.carteira", "1000")])],
    };
    Built {
        name: "06-peers",
        about: "Drafts 7 to 13: two chambers of the same rank over a central bank. A peer may not take over the central bank's limit or firm while the congress's protected duty reads them, even unchanged; a takeover of what no protected duty reads is accepted, and does not bind the rest of the act; a peer adding and then moving its own class is not bound; the congress itself is bound by its own rule; a delay runs from the act's entry, not from a backdated publication; a recorded class that leaves the duty, is redefined outside and comes back is not set aside (queries before and after); and a peer's pending takeover, entered first, holds off a protection of what it takes dated before it (C11), while one dated after it is accepted (draft 13).",
        ledger: l,
        views,
    }
}

/// an exception the owner adds by an ordinary law sets nothing aside for a class
/// the same act adds. a protection that would break a peer's pending takeover is
/// C11, as breaking any peer's pending act is; a peer may not take over what an enacted
/// protection will read, even dated before the protection takes effect; and a lower
/// issuer's pending acts lapse in cascade, while a peer's act built on them is C11.
pub(crate) fn scenario_lapses(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    let list = vec![
        IssuerSpec { id: "TEST-CN", name: "Congresso (teste)", rank: "3", instruments: &["LEI"], keys: &["cn1", "cn2", "cn3"], threshold: "2", entrenchment: Some(("6000", "P90D", "100")) },
        IssuerSpec { id: "TEST-SEN", name: "Senado (teste)", rank: "3", instruments: &["LEI"], keys: &["sen1"], threshold: "1", entrenchment: Some(("6000", "P90D", "81")) },
        IssuerSpec { id: "TEST-BCB", name: "Banco Central (teste)", rank: "1", instruments: &["RES", "CIRC"], keys: &["bcb1", "bcb2", "bcb3"], threshold: "2", entrenchment: None },
        IssuerSpec { id: "TEST-STF", name: "Corte (teste)", rank: "5", instruments: &["AC"], keys: &["cvm1"], threshold: "1", entrenchment: None },
    ];
    l.push(t, genesis_signed(k, &list, &["cn1", "cn2", "sen1", "bcb1", "bcb2", "cvm1"]), true, "genesis: a congress and a senate, both of rank 3, over a central bank of rank 1, and a court of rank 5 above them");
    let cn = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-CN", "LEI", num, time, in_force, ops);
    let sen = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-SEN", "LEI", num, time, in_force, ops);
    let bcb = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-BCB", "RES", num, time, in_force, ops);
    let stf = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-STF", "AC", num, time, in_force, ops);
    let limit = |id: &str, v: &str| param(id, "amount", "BRL", s(v), "reporte", "A limit of the central bank's.");
    let duty = |id: &str, subject: &str, reads: Option<&str>| {
        let cond = match reads {
            Some(p) => cmp_param("cn.carteira", ">=", p),
            None => s("always"),
        };
        obl(id, "must_do", "cn.acao", subject, cond, "executable", "reporte", "filing", "Reporting to the congress.", vec![])
    };
    l.push(t + 60, act(k, cn("1", t + 60, t + DAY, vec![class("instituicao_financeira", "Instituição financeira", "Any institution the regulator authorizes.", None), class("cn.k", "K", "A kind of the congress's, outside the institutions.", None), term("cn.acao", "action", "Reportar", "Reporting to the congress.", None), term("cn.carteira", "attribute", "Carteira", "The portfolio, in reais.", Some("BRL"))])), true, "the congress defines the institutions, a kind outside them, an action and an attribute");
    l.push(t + 61, act(k, bcb("1", t + 61, t + DAY + 1, vec![class("bcb.f", "F", "A test firm.", Some("instituicao_financeira")), class("bcb.u", "U", "A test unit, of the congress's kind.", Some("cn.k")), limit("p.z", "50"), limit("p.w", "60"), limit("p.v", "70"), limit("p.u", "80")])), true, "the central bank adds a firm under the institutions, a unit under the congress's kind, and four limits");
    let e = t + 62 + 90 * DAY;
    l.push(t + 62, act(k, cn("2", t + 62, e, vec![duty("cn.d", "instituicao_financeira", None), entrench("entrench", "obligation", "cn.d")]).enact("100", "60").purpose(e + 400 * DAY)), true, "with its vote, the congress entrenches a duty over the institutions");
    // An exception the owner adds by an ordinary law, for a class the same act adds.
    let a = e + DAY;
    let exception = obl("cn.y", "must_do", "cn.acao", "cn.nova", s("always"), "executable", "reporte", "filing", "An exception for the new class.", vec![("overrides", strs(&["cn.d"]))]);
    l.push(a, act(k, cn("3", a, a + DAY, vec![class("cn.nova", "Nova", "Any financial institution that does research.", Some("instituicao_financeira")), exception]).enact("100", "51").purpose(a + 400 * DAY)), true, "by an ordinary law, the congress adds a class under the institutions and, in the same act, an exception to its protected duty for it: the exception is recorded for no class, since the duty did not bind the class before the act, so it sets nothing aside and needs no vote (draft 10; draft 9 recorded the class and set the duty aside without the vote)");
    // a peer's takeover entered first stands, and the acts built on it with it.
    let b = a + 10 * DAY;
    let far = b + 1000 * DAY;
    l.push(b, act(k, sen("1", b, far, vec![limit("p.z", "50"), term("sen.t", "action", "Informar", "Informing the senate.", None)])), true, "the senate takes the first limit over, in force in a thousand days, and defines an action in the same act");
    l.push(b + 1, act(k, sen("2", b + 1, far + DAY, vec![obl("sen.d", "must_do", "sen.t", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Informing the senate.", vec![]), term("sen.t2", "action", "Notificar", "Notifying the senate.", None)]).purpose(far + 400 * DAY)), true, "and, a day after it, a duty built on that action, defining another action");
    l.push(b + 2, act(k, sen("7", b + 2, far + 2 * DAY, vec![obl("sen.n", "must_do", "sen.t2", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Notifying the senate.", vec![])]).purpose(far + 400 * DAY)), true, "and a third senate act builds a duty on the second action: two levels from the takeover");
    let c = b + 3;
    l.push_code(c, act(k, cn("4", c, c + 90 * DAY, vec![duty("cn.z", "instituicao_financeira", Some("p.z")), entrench("entrench", "obligation", "cn.z")]).enact("100", "60").purpose(c + 500 * DAY)), false, "breaks_pending", "refused (breaks_pending): with its vote, the congress would entrench a duty reading the first limit, which would refuse the senate's takeover when its turn comes: a peer's pending act, entered first, is never made to lapse (draft 13: drafts 9 to 12 made the takeover lapse, with the senate's acts built on it)");
    // The protection takes the object over in the same act.
    let d = c + 10;
    l.push(d, act(k, sen("3", d, far + 2 * DAY, vec![limit("p.w", "60")])), true, "the senate takes the second limit over, in force in a thousand days");
    l.push_code(d + 1, act(k, cn("5", d + 1, d + 1 + 90 * DAY, vec![limit("p.w", "60"), duty("cn.w", "instituicao_financeira", Some("p.w")), entrench("entrench", "obligation", "cn.w")]).enact("100", "60").purpose(d + 500 * DAY)), false, "breaks_pending", "refused (breaks_pending): the congress would take the second limit over itself and entrench a duty reading it; the senate's takeover would then fail as the congress's object (owner): C11 (draft 13; drafts 9 to 12 made it lapse)");
    // A peer may not race a protection it has seen.
    let r = d + 10;
    let protect_from = r + 90 * DAY;
    l.push(r, act(k, cn("6", r, protect_from, vec![duty("cn.v", "instituicao_financeira", Some("p.v")), entrench("entrench", "obligation", "cn.v")]).enact("100", "60").purpose(r + 500 * DAY)), true, "with its vote, the congress entrenches a duty reading the third limit, in force in ninety days");
    l.push_code(r + 1, act(k, sen("4", r + 1, r + 30 * DAY, vec![limit("p.v", "1")])), false, "entrenched", "refused (entrenched), at the operation: the senate takes the third limit over in force before the protection: an enacted protection refuses a peer's takeover of what it will read, whatever its date (draft 9 accepted it, and the senate then owned the limit when the protection began). Between peers, the act entered first wins, both ways");
    // Moving a class under a protection is not giving one.
    let m = r + 10;
    l.push(m, act(k, sen("5", m, far + 3 * DAY, vec![class("bcb.u", "U", "A test unit.", Some("cn.k"))])), true, "the senate takes the central bank's unit over, in force in a thousand days: no protected duty reads it");
    l.push_code(m + 1, act(k, cn("7", m + 1, m + DAY, vec![class("cn.k", "K", "A kind of the congress's, now among the institutions.", Some("instituicao_financeira"))]).enact("100", "51")), false, "breaks_pending", "refused (breaks_pending): by an ordinary law, the congress moves its kind, and the unit under it, under the institutions its protected duty binds; the senate's pending takeover would then be refused: C11");
    // A peer's takeover with a higher act built on it.
    let h = m + 10;
    l.push(h, act(k, sen("6", h, far + 4 * DAY, vec![limit("p.u", "80"), term("sen.h", "action", "Homologar", "Approving.", None)])), true, "the senate takes the central bank's fourth limit over, in force in a thousand days, defining an action");
    l.push(h + 2, act(k, stf("1", h + 2, far + 5 * DAY, vec![obl("stf.h", "must_do", "sen.h", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Approving, as the court orders.", vec![])]).purpose(far + 400 * DAY)), true, "the court, above both chambers, builds a duty on the senate's pending action");
    l.push_code(h + 3, act(k, cn("8", h + 3, h + 3 + 90 * DAY, vec![duty("cn.u", "instituicao_financeira", Some("p.u")), entrench("entrench", "obligation", "cn.u")]).enact("100", "60").purpose(h + 500 * DAY)), false, "breaks_pending", "refused (breaks_pending): the congress would protect what the senate's takeover takes, which the senate entered first; C11 names the takeover, the first act it would break");
    // a lower issuer's pending acts lapse in cascade; a peer's act built on them
    // breaks C11.
    let w = h + 10;
    l.push(w, act(k, bcb("2", w, w + DAY, vec![limit("p.y", "90"), limit("p.x", "75")])), true, "the central bank sets a fifth and a sixth limit");
    l.push(w + 1, act(k, bcb("8", w + 1, far + 10 * DAY, vec![limit("p.y", "95"), term("bcb.t3", "action", "Arquivar", "Filing with the central bank.", None)])), true, "the central bank raises the fifth limit and defines an action, in force in a thousand days");
    l.push(w + 2, act(k, bcb("9", w + 2, far + 11 * DAY, vec![obl("bcb.o3", "must_do", "bcb.t3", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Filing, as the central bank orders.", vec![])]).purpose(far + 400 * DAY)), true, "and, a day after, a duty on that action");
    l.push(w + 3, act(k, cn("9", w + 3, w + 3 + DAY, vec![limit("p.y", "90")]).enact("100", "51")), true, "by an ordinary law, the congress takes the fifth limit over: the central bank's pending raise would fail (owner), so it lapses, and with it, in cascade, its duty on the action the raise defined; both are strictly lower, and both are in the report");
    l.push(w + 4, act(k, bcb("10", w + 4, far + 12 * DAY, vec![limit("p.x", "77"), term("bcb.t4", "action", "Registrar", "Registering with the central bank.", None)])), true, "the central bank raises the sixth limit and defines another action, in force in a thousand days");
    l.push(w + 5, act(k, sen("8", w + 5, far + 13 * DAY, vec![obl("sen.o4", "must_do", "bcb.t4", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Registering, as the senate orders.", vec![])]).purpose(far + 400 * DAY)), true, "the senate builds a duty on the central bank's pending action");
    l.push_code(w + 6, act(k, cn("10", w + 6, w + 6 + DAY, vec![limit("p.x", "75")]).enact("100", "51")), false, "breaks_pending", "refused (breaks_pending): the congress would take the sixth limit over, making the central bank's raise lapse; the senate's duty built on it would then fail, and a peer's act is never made to lapse");
    // what a pending act will bring under a protected duty is the duty's already;
    // a three-hop cascade among the central bank's acts.
    let v = w + 10;
    l.push(v, act(k, cn("11", v, v + DAY, vec![class("cn.k2", "K2", "A second kind of the congress's, outside the institutions.", None)]).enact("100", "51")), true, "the congress defines a second kind, outside the institutions");
    l.push(v + 1, act(k, bcb("11", v + 1, v + DAY + 1, vec![class("bcb.g", "G", "A test group, of the congress's second kind.", Some("cn.k2")), limit("p.q", "40"), limit("p.r", "30")])), true, "the central bank adds a group under that kind and two limits");
    let u = v + 2 * DAY;
    let carve = obl("cn.x", "must_do", "cn.acao", "instituicao_financeira", cmp_param("cn.carteira", "<", "p.q"), "executable", "reporte", "filing", "An exception for small portfolios.", vec![("overrides", strs(&["cn.d"]))]);
    l.push(u, act(k, cn("12", u, u + 90 * DAY, vec![carve]).enact("100", "60").purpose(u + 500 * DAY)), true, "with its vote, the congress sets its protected duty aside for portfolios below the bank's seventh limit, in ninety days: from then the duty reads that limit");
    l.push_code(u + 1, act(k, sen("9", u + 1, u + 30 * DAY, vec![limit("p.q", "40")])), false, "entrenched", "refused (entrenched), at the operation: the senate takes the seventh limit over, unchanged, dated before the exception takes effect; once it does, the limit is in the protected duty's reach, so a peer may not take it first (draft 14: draft 13 counted only acts that entrench or put the duty, and the senate could then lower the limit and set the duty aside)");
    l.push(u + 2, act(k, cn("13", u + 2, u + 60 * DAY, vec![class("cn.k2", "K2", "A second kind of the congress's, now among the institutions.", Some("instituicao_financeira"))]).enact("100", "51")), true, "by an ordinary law, the congress moves its second kind, with the bank's group under it, under the institutions its protected duty binds, in sixty days");
    l.push_code(u + 3, act(k, sen("10", u + 3, u + 30 * DAY, vec![class("bcb.g", "G", "A test group, of the congress's second kind.", Some("cn.k2"))])), false, "entrenched", "refused (entrenched), at the operation: the senate takes the bank's group over, unchanged, dated before the move takes effect; the move, entered first, brings it under the protected duty, so the senate may not take it first (draft 14)");
    let far2 = u + 1000 * DAY;
    l.push(u + 4, act(k, bcb("12", u + 4, far2, vec![limit("p.r", "35"), term("bcb.t5", "action", "Comunicar", "Communicating with the central bank.", None)])), true, "the central bank raises its eighth limit and defines an action, in a thousand days");
    l.push(u + 5, act(k, bcb("13", u + 5, far2 + DAY, vec![obl("bcb.o5", "must_do", "bcb.t5", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Communicating, as the central bank orders.", vec![]), term("bcb.t6", "action", "Confirmar", "Confirming to the central bank.", None)]).purpose(far2 + 400 * DAY)), true, "a duty on that action, defining another, a day after");
    l.push(u + 6, act(k, bcb("14", u + 6, far2 + 2 * DAY, vec![obl("bcb.o6", "must_do", "bcb.t6", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Confirming, as the central bank orders.", vec![]), term("bcb.t7", "action", "Arquivar de novo", "Filing again with the central bank.", None)]).purpose(far2 + 400 * DAY)), true, "and a duty on the second, defining a third, a day after that");
    l.push(u + 7, act(k, bcb("15", u + 7, far2 + 3 * DAY, vec![obl("bcb.o7", "must_do", "bcb.t7", "instituicao_financeira", s("always"), "executable", "reporte", "filing", "Filing again, as the central bank orders.", vec![])]).purpose(far2 + 400 * DAY)), true, "and a duty on the third: four acts, three hops");
    l.push(u + 8, act(k, cn("14", u + 8, u + 8 + DAY, vec![limit("p.r", "30")]).enact("100", "51")), true, "by an ordinary law, the congress takes the eighth limit over: the raise lapses (owner), then each duty built on the action before it, three hops down; all four are strictly lower, and all four are in the report");
    // a lower issuer's pending act does not race a higher issuer's takeover; the
    // takeover makes it lapse.
    l.push(u + 9, act(k, bcb("16", u + 9, u + 9 + DAY, vec![class("bcb.j", "J", "A test fund of the central bank's.", None)])), true, "the central bank adds a fund, outside the institutions");
    l.push(u + 10, act(k, bcb("17", u + 10, far2 + 10 * DAY, vec![class("bcb.j", "J", "A test fund of the central bank's, now an institution.", Some("instituicao_financeira"))])), true, "and moves it under the institutions the congress's duty protects, in a thousand days");
    l.push(u + 2 * DAY, act(k, sen("11", u + 2 * DAY, u + 3 * DAY, vec![class("bcb.j", "J", "A test fund, the senate's.", None)])), true, "the senate takes the fund over, outside the institutions: the central bank's pending move would then fail (owner), so it lapses and is in the report; a strictly lower act, which the takeover makes lapse, does not hold it off (draft 15: draft 14 counted it in the race, and the bank's move, dated far ahead, locked the senate out while the bank stayed free)");
    // a lower act that stands still counts in the race.
    let x = u + 3 * DAY;
    l.push(x, act(k, cn("15", x, x + DAY, vec![class("cn.k4", "K4", "A fourth kind of the congress's, outside the institutions.", None)]).enact("100", "51")), true, "the congress defines a fourth kind, outside the institutions");
    l.push(x + 1, act(k, bcb("18", x + 1, x + DAY + 1, vec![class("bcb.k4", "K4b", "A test family of the central bank's.", None), class("bcb.v", "V", "A test vehicle, of that family.", Some("bcb.k4"))])), true, "the central bank adds a family, outside everything, and a vehicle under it");
    let y = x + 2 * DAY;
    l.push(y, act(k, cn("16", y, y + 300 * DAY, vec![class("cn.k4", "K4", "A fourth kind of the congress's, now among the institutions.", Some("instituicao_financeira"))]).enact("100", "51")), true, "by an ordinary law, the congress moves its fourth kind under the institutions its protected duty binds, in three hundred days");
    l.push(y + 1, act(k, bcb("19", y + 1, y + 500 * DAY, vec![class("bcb.k4", "K4b", "A test family, now of the congress's fourth kind.", Some("cn.k4"))])), true, "the central bank moves its family, with the vehicle, under the congress's fourth kind, in five hundred days: once both moves hold, the vehicle is among the protected institutions");
    l.push_code(y + 2, act(k, sen("12", y + 2, y + 100 * DAY, vec![class("bcb.v", "V", "A test vehicle, the senate's.", Some("bcb.k4"))])), false, "entrenched", "refused (entrenched), at the operation: the senate takes the vehicle over, dated before both moves; its takeover does not make the bank's move of the family lapse, so that move stands and counts, and once it holds the vehicle is in the protected duty's reach (draft 16: draft 15 left every lower act out of the race, and the senate could take the vehicle and later move it out)");
    // An act the takeover makes lapse leaves the race's timeline whole: a protection after it
    // reads the reach without it.
    let z = y + 3;
    l.push(z, act(k, cn("17", z, z + DAY, vec![class("cn.k5", "K5", "A fifth kind of the congress's, outside the institutions.", None)]).enact("100", "51")), true, "the congress defines a fifth kind");
    l.push(z + 1, act(k, bcb("20", z + 1, z + DAY + 1, vec![class("bcb.w", "W", "A test wallet of the central bank's.", None)])), true, "the central bank adds a wallet, outside everything");
    l.push(z + 2, act(k, bcb("21", z + 2, z + 400 * DAY, vec![class("bcb.w", "W", "A test wallet, of the congress's fifth kind.", Some("cn.k5"))])), true, "the central bank moves its wallet under the congress's fifth kind, in four hundred days");
    l.push(z + 3, act(k, cn("18", z + 3, z + 500 * DAY, vec![duty("cn.z5", "cn.k5", None), entrench("entrench", "obligation", "cn.z5")]).enact("100", "60").purpose(z + 900 * DAY)), true, "with its vote, the congress puts and entrenches a duty on its fifth kind, in five hundred days: once the bank's move and this hold, the wallet is in its reach");
    l.push(z + 4, act(k, sen("13", z + 4, z + 10 * DAY, vec![class("bcb.w", "W", "A test wallet, the senate's.", None)])), true, "the senate takes the wallet over, outside the kind: the bank's move then fails (owner) and lapses, and the race reads the congress's protection on a timeline without it, where the wallet is outside the duty's reach: accepted, and the bank's move is in the report (draft 16 pins that a lapsing act leaves the race's timeline, not only its count)");
    let q = m + 2 * DAY;
    Built {
        name: "07-lapses",
        about: "Draft 10: the owner's exception for a class the same act adds sets nothing aside without the vote (query). Draft 13: a protection that would refuse a peer's pending takeover, or take its object over first, breaks C11, with or without acts built on the takeover, a higher one included; an enacted protection refuses a peer's takeover dated before it takes effect, so between peers the act entered first wins, both ways; an ordinary law that moves a class under an existing protection breaks a peer's pending takeover; and a lower issuer's pending acts lapse in cascade, while a peer's act built on them breaks C11. Draft 14: a peer may not take over what a pending voted exception or a pending move will bring under a protected duty; a three-hop cascade among the central bank's acts. Draft 15: a pending move of the central bank's, below the senate, does not hold off the senate's takeover; it lapses. Draft 16: one that stands, carrying the object under the protection with the congress's own pending move, does.",
        ledger: l,
        views: Views { snapshots: vec![q], queries: vec![query(q, "cn.nova", &[], &[])], ..Default::default() },
    }
}

/// keys that are of small order or encoded non-canonically, and signatures
/// that strict verification refuses: `S + L`, base64 that is not canonical, a small-order
/// `R`, and one that only the cofactored equation accepts, made by the key holder.
pub(crate) fn scenario_signatures(k: &Keys) -> Built {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    use curve25519_dalek::edwards::CompressedEdwardsY;
    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha512};
    let mut l = L::default();
    let t = t0();
    let list = vec![IssuerSpec { id: "TEST-BCB", name: "Banco Central (teste)", rank: "1", instruments: &["RES"], keys: &["bcb1"], threshold: "1", entrenchment: None }];
    let with_key = |hexkey: &str| {
        let mut g = genesis_signed(k, &list, &["bcb1"]);
        let issuers = g.get("issuers").cloned().unwrap();
        let mut i0 = issuers.as_arr().unwrap()[0].clone();
        set_member(&mut i0, "keys", arr([s(&k.pk("bcb1")), s(hexkey)]));
        set_member(&mut g, "issuers", arr([i0]));
        let mut u = g.clone();
        u.as_obj_mut().unwrap().remove("sig_set");
        rp::sign_set(&u, &k.sks(&["bcb1"]))
    };
    // A small-order key: the identity. A non-canonical one: a valid point's y plus p.
    let identity = {
        let mut b = [0u8; 32];
        b[0] = 1;
        hex(&b)
    };
    let noncanonical = (2u8..=18)
        .find_map(|y| {
            let mut b = [0u8; 32];
            b[0] = y;
            let p = CompressedEdwardsY(b).decompress()?;
            if p.is_small_order() {
                return None;
            }
            // y + p, in little-endian: p = 2^255 - 19.
            let mut e = [0xffu8; 32];
            e[31] = 0x7f;
            e[0] = 0xed + y;
            Some(hex(&e))
        })
        .expect("a small y on the curve");
    l.push(t, with_key(&identity), false, "refused: the genesis lists a key of small order (the identity), under which anyone could sign for a lenient verifier");
    let census_identity = {
        let mut g = genesis_signed(k, &list, &["bcb1"]);
        set_member(&mut g, "census_sources", arr([s(&identity)]));
        g.as_obj_mut().unwrap().remove("sig_set");
        rp::sign_set(&g, &k.sks(&["bcb1"]))
    };
    l.push(t, census_identity, false, "refused: the genesis lists a census source key of small order");
    // each listing site, and a small-order point other than the identity.
    let census_noncanonical = {
        let mut g = genesis_signed(k, &list, &["bcb1"]);
        set_member(&mut g, "census_sources", arr([s(&noncanonical)]));
        g.as_obj_mut().unwrap().remove("sig_set");
        rp::sign_set(&g, &k.sks(&["bcb1"]))
    };
    l.push(t, census_noncanonical, false, "refused: the genesis lists a census source key whose encoding is not canonical (draft 12)");
    let order_two = {
        // The point (0, -1), of order 2: y = p - 1, little-endian.
        let mut b = [0xffu8; 32];
        b[0] = 0xec;
        b[31] = 0x7f;
        hex(&b)
    };
    l.push(t, with_key(&order_two), false, "refused: the genesis lists a key of order 2, a small-order point other than the identity (draft 12)");
    l.push(t, with_key(&noncanonical), false, "refused: the genesis lists a key whose encoding is not canonical (a point's y plus p)");
    l.push(t, genesis_signed(k, &list, &["bcb1"]), true, "genesis: one issuer, one key");
    let bcb = |num: &'static str, time: i64, ops: Vec<Value>| ActSpec::new("TEST-BCB", "RES", num, time, time + DAY, ops).signed(&["bcb1"]);
    let a = t + 100;
    let signed = act(k, bcb("1", a, vec![class("bcb.a", "A", "A test class.", None)]));
    let sig = signed.get("sig_set").and_then(Value::as_arr).unwrap()[0].clone();
    let raw = envelope::keys::b64_decode_strict(sig.get("value").and_then(Value::as_str).unwrap()).unwrap();
    let with_value = |value: String| {
        let mut v = signed.clone();
        let mut x = sig.clone();
        set_member(&mut x, "value", s(&value));
        set_member(&mut v, "sig_set", arr([x]));
        v
    };
    // S + L: the same signature with a non-canonical S.
    let l_bytes: [u8; 32] = Scalar::ZERO.to_bytes().iter().enumerate().map(|(i, _)| [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10][i]).collect::<Vec<_>>().try_into().unwrap();
    let mut s_plus_l = raw.clone();
    let mut carry = 0u16;
    for i in 0..32 {
        let x = raw[32 + i] as u16 + l_bytes[i] as u16 + carry;
        s_plus_l[32 + i] = x as u8;
        carry = x >> 8;
    }
    l.push_code(a, with_value(envelope::keys::b64(&s_plus_l)), false, "signature", "refused (signature): the signature with S + L; anyone can make it from a valid one, and a verifier that skips S < L accepts it");
    // Base64 whose unused bits are not zero.
    let canon = sig.get("value").and_then(Value::as_str).unwrap().to_string();
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let last = canon.len() - 3;
    let idx = B64.iter().position(|c| *c == canon.as_bytes()[last]).unwrap();
    let mut loose = canon.clone().into_bytes();
    loose[last] = B64[(idx & 0b110000) | 0b0101];
    l.push_code(a, with_value(String::from_utf8(loose).unwrap()), false, "signature", "refused (signature): the same signature in base64 whose unused bits are not zero; anyone can make it, and a lenient decoder reads the same 64 bytes");
    let seed = sha256("rp-vectors/bcb1".as_bytes());
    let h = Sha512::digest(seed);
    let mut a_bytes: [u8; 32] = h[..32].try_into().unwrap();
    a_bytes[0] &= 248;
    a_bytes[31] &= 127;
    a_bytes[31] |= 64;
    let a_scalar = Scalar::from_bytes_mod_order(a_bytes);
    let public = k.sk("bcb1").public();
    let id = rp::record_id(&signed);
    let msg = envelope::keys::message(&rp::domain(), envelope::keys::DOMAIN_SIG, &id);
    let challenge = |r_enc: &[u8; 32]| {
        let mut hk = Sha512::new();
        hk.update(r_enc);
        hk.update(public.raw());
        hk.update(&msg);
        Scalar::from_bytes_mod_order_wide(&hk.finalize().into())
    };
    // A small-order R: the identity, with S = k-a, which the cofactorless equation accepts.
    let mut identity_r = [0u8; 32];
    identity_r[0] = 1;
    let mut small_r = Vec::with_capacity(64);
    small_r.extend_from_slice(&identity_r);
    small_r.extend_from_slice((challenge(&identity_r) * a_scalar).as_bytes());
    l.push_code(a, with_value(envelope::keys::b64(&small_r)), false, "signature", "refused (signature): a signature the key holder made with R of small order (the identity) and S = k·a, which both equations accept; only the small-order check refuses it");
    // Cofactored only: R' = rB + T, T of order 8, S = r + k'a, k' over R'.
    let r = Scalar::from_bytes_mod_order_wide(&Sha512::digest(b"rp-vectors/cofactored-r").into());
    let r_point = (ED25519_BASEPOINT_POINT * r + EIGHT_TORSION[1]).compress();
    let kk = challenge(r_point.as_bytes());
    let s_scalar = r + kk * a_scalar;
    let mut cof = Vec::with_capacity(64);
    cof.extend_from_slice(r_point.as_bytes());
    cof.extend_from_slice(s_scalar.as_bytes());
    l.push_code(a, with_value(envelope::keys::b64(&cof)), false, "signature", "refused (signature): a signature the key holder made with R carrying a torsion point of order 8; the cofactored equation accepts it and the cofactorless one does not, so two verifiers would split");
    l.push(a, signed.clone(), true, "the same act, signed as it should be");
    // A rotation to a key whose encoding is not canonical, then to one of small order.
    let rot = rp::sign_set(&obj([("schema", s("rp.issuer-keys/1")), ("network", s(NET)), ("issuer", s("TEST-BCB")), ("keys", arr([s(&k.pk("bcb4")), s(&noncanonical)])), ("threshold", s("1")), ("at", ts(a + 9))]), &k.sks(&["bcb1", "bcb4"]));
    l.push(a + 9, rot, false, "refused: a rotation to a valid key and one whose encoding is not canonical (draft 12)");
    let rot = rp::sign_set(&obj([("schema", s("rp.issuer-keys/1")), ("network", s(NET)), ("issuer", s("TEST-BCB")), ("keys", arr([s(&k.pk("bcb4")), s(&identity)])), ("threshold", s("1")), ("at", ts(a + 10))]), &k.sks(&["bcb1", "bcb4"]));
    l.push(a + 10, rot, false, "refused: a rotation to a valid key and one of small order, signed by the old key and the valid new one: refused for the small-order key alone");
    let rot = rp::sign_set(&obj([("schema", s("rp.issuer-keys/1")), ("network", s(NET)), ("issuer", s("TEST-BCB")), ("keys", arr([s(&k.pk("bcb4"))])), ("threshold", s("1")), ("at", ts(a + 11))]), &k.sks(&["bcb1", "bcb4"]));
    l.push(a + 11, rot, true, "the same rotation without it, accepted");
    Built { name: "08-signatures", about: "Drafts 10 to 12 §2: keys of small order (the identity, and a point of order 2) or with a non-canonical encoding are refused at every place they are listed (an issuer's and a census source's at genesis, an issuer's in a rotation), and signatures that strict verification refuses are refused under C1: S + L, non-canonical base64, a small-order R, and a signature only the cofactored equation accepts.", ledger: l, views: Views::default() }
}

/// 09: entrenchment guards (`loosening` vs `any`) and directional parameter moves.
pub(crate) fn scenario_direction(k: &Keys) -> Built {
    let mut l = L::default();
    let t = t0();
    let list = vec![
        IssuerSpec { id: "TEST-CN", name: "Congresso (teste)", rank: "3", instruments: &["LEI"], keys: &["cn1", "cn2", "cn3"], threshold: "2", entrenchment: Some(("6000", "P90D", "100")) },
        IssuerSpec { id: "TEST-BCB", name: "Banco Central (teste)", rank: "1", instruments: &["RES", "CIRC"], keys: &["bcb1", "bcb2", "bcb3"], threshold: "2", entrenchment: None },
    ];
    l.push(t, genesis_signed(k, &list, &["cn1", "cn2", "bcb1", "bcb2"]), true, "genesis: a congress of rank 3 over a central bank of rank 1");
    let cn = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-CN", "LEI", num, time, in_force, ops);
    let bcb = |num: &'static str, time: i64, in_force: i64, ops: Vec<Value>| ActSpec::new("TEST-BCB", "RES", num, time, in_force, ops);
    let brl = |id: &str, v: &str| param(id, "amount", "BRL", s(v), "reporte", "A portfolio limit of the central bank's.");
    let days = |id: &str, v: &str| param(id, "days", "days", s(v), "reporte", "A deadline of the central bank's.");
    let bp = |id: &str, v: &str| param(id, "ratio_bp", "bp", s(v), "reporte", "A bound of the central bank's.");
    l.push(t + 60, act(k, cn("1", t + 60, t + DAY, vec![class("instituicao_financeira", "Instituição financeira", "Any institution the regulator authorizes.", None), term("cn.acao", "action", "Reportar", "Reporting to the congress.", None), term("cn.carteira", "attribute", "Carteira", "The portfolio, in reais.", Some("BRL"))])), true, "the congress defines the institutions, an action and an attribute");
    l.push(
        t + 61,
        act(k, bcb("1", t + 61, t + DAY + 1, vec![brl("p.lim", "100"), days("p.prazo", "15"), bp("p.min", "1000"), bp("p.max", "5000"), brl("p.neg", "70"), brl("p.eq", "50"), brl("p.strict", "100"), brl("p.two", "100"), brl("p.xlim", "1000"), brl("p.flip", "100"), brl("p.later", "100"), bp("p.same", "3000"), days("p.xd", "10")])),
        true,
        "the central bank sets the limits, a deadline and a pair of bounds the congress's duties will read",
    );
    let fi = "instituicao_financeira";
    let deadline = |p: &str| ("deadline", obj([("within_days", s(p))]));
    let ge = |p: &str| cmp_param("cn.carteira", ">=", p);
    let duties = vec![
        obl("cn.d1", "must_report", "cn.acao", fi, ge("p.lim"), "executable", "reporte", "filing", "An institution whose portfolio reaches the limit reports within the deadline.", vec![deadline("p.prazo")]),
        obl("cn.d2", "must_do", "cn.acao", fi, s("always"), "parameterized", "reporte", "filing", "An institution reports a share of its book within the bounds.", vec![("choice", obj([("min", s("p.min")), ("max", s("p.max"))]))]),
        obl("cn.d3", "must_do", "cn.acao", fi, obj([("not", cmp_param("cn.carteira", "<=", "p.neg"))]), "executable", "reporte", "filing", "An institution whose portfolio is not at most the limit reports.", vec![]),
        obl("cn.d4", "must_do", "cn.acao", fi, cmp_param("cn.carteira", "==", "p.eq"), "executable", "reporte", "filing", "An institution whose portfolio equals the limit reports.", vec![]),
        obl("cn.d5", "must_do", "cn.acao", fi, ge("p.strict"), "executable", "reporte", "filing", "An institution whose portfolio reaches the strict limit reports.", vec![]),
        obl("cn.d6", "must_do", "cn.acao", fi, ge("p.two"), "executable", "reporte", "filing", "Large institutions report.", vec![]),
        obl("cn.d7", "must_do", "cn.acao", fi, cmp_param("cn.carteira", "<", "p.two"), "executable", "reporte", "filing", "Small institutions report too.", vec![]),
        obl("cn.x", "must_do", "cn.acao", fi, ge("p.xlim"), "executable", "reporte", "filing", "The largest institutions report elsewhere, not under cn.d1.", vec![("overrides", strs(&["cn.d1"]))]),
        obl("cn.d8", "must_do", "cn.acao", fi, ge("p.flip"), "executable", "reporte", "filing", "An institution whose portfolio reaches the limit reports.", vec![]),
        obl("cn.d9", "must_do", "cn.acao", fi, ge("p.later"), "executable", "reporte", "filing", "An institution whose portfolio reaches the later limit reports.", vec![]),
        obl("cn.d10", "must_do", "cn.acao", fi, s("always"), "parameterized", "reporte", "filing", "An institution reports a share of its book fixed by one bound.", vec![("choice", obj([("min", s("p.same")), ("max", s("p.same"))]))]),
        obl("cn.y", "must_report", "cn.acao", fi, s("always"), "executable", "reporte", "filing", "Reporting within a deadline instead of the fixed share.", vec![deadline("p.xd"), ("overrides", strs(&["cn.d10"]))]),
    ];
    let mut ops = duties;
    for d in ["cn.d1", "cn.d2", "cn.d3", "cn.d4", "cn.d6", "cn.d7", "cn.d8", "cn.d9", "cn.d10"] {
        ops.push(entrench("entrench", "obligation", d));
    }
    let mut any = entrench("entrench", "obligation", "cn.d5");
    set_member(&mut any, "guards", s("any"));
    ops.push(any);
    let ef = t + 62 + 90 * DAY;
    l.push(t + 62, act(k, cn("2", t + 62, ef, ops).enact("100", "60").purpose(ef + 400 * DAY)), true, "with its vote, the congress creates seven duties reading the central bank's parameters and an exception, and entrenches them: cn.d5 guarding against any change, the others against loosening, the default");
    let x = ef + 10 * DAY;
    let ok = |l: &mut L, i: i64, num: &'static str, op: Value, note: &'static str| l.push(x + i, act(k, bcb(num, x + i, x + i + DAY, vec![op])), true, note);
    let no = |l: &mut L, i: i64, num: &'static str, op: Value, note: &'static str| l.push_code(x + i, act(k, bcb(num, x + i, x + i + DAY, vec![op])), false, "entrenched", note);
    ok(&mut l, 0, "2", brl("p.lim", "50"), "the central bank, below the congress, lowers the limit cn.d1 reads as `portfolio >= limit`: the duty binds more institutions, a tightening, which a protection against loosening lets through (a floor a lower issuer may raise)");
    no(&mut l, 1, "3", brl("p.lim", "200"), "refused (entrenched): raising it binds fewer, a loosening");
    ok(&mut l, 2, "4", days("p.prazo", "10"), "shortening cn.d1's deadline: stricter");
    no(&mut l, 3, "5", days("p.prazo", "20"), "refused (entrenched): lengthening it");
    ok(&mut l, 4, "6", bp("p.min", "2000"), "raising the lower bound of cn.d2's choice narrows it: stricter");
    no(&mut l, 5, "7", bp("p.max", "6000"), "refused (entrenched): raising the upper bound widens it");
    ok(&mut l, 6, "8", brl("p.neg", "60"), "lowering the limit cn.d3 reads under a `not` (`not portfolio <= limit`): the duty binds more");
    no(&mut l, 7, "9", brl("p.neg", "80"), "refused (entrenched): raising it binds fewer; the `not` turns the comparison's way");
    no(&mut l, 8, "10", brl("p.eq", "49"), "refused (entrenched): cn.d4 compares with `==`, which has no stricter way, so any change counts as loosening");
    no(&mut l, 9, "11", brl("p.strict", "50"), "refused (entrenched): lowering the limit cn.d5 reads would tighten it, but its protection guards against any change");
    no(&mut l, 10, "12", brl("p.two", "50"), "refused (entrenched): one limit read two ways, by cn.d6 as `>=` and cn.d7 as `<`; lowering it tightens cn.d6 and loosens cn.d7, and a change passes only if it tightens every protected duty that reads it");
    ok(&mut l, 11, "13", brl("p.xlim", "2000"), "raising the limit of cn.x, the exception to cn.d1, sets the duty aside for fewer institutions: stricter for cn.d1");
    no(&mut l, 12, "14", brl("p.xlim", "500"), "refused (entrenched): lowering it sets cn.d1 aside for more");
    l.push_code(x + 13, act(k, bcb("15", x + 13, x + 13 + DAY, vec![brl("p.lim", "40"), days("p.prazo", "30")])), false, "entrenched", "refused (entrenched): one act lowering the limit and lengthening the deadline; the duty is weakened by the act as a whole");
    // Changing what a protection guards against takes its rule, as entrenching does.
    let mut bad = entrench("entrench", "obligation", "cn.d1");
    set_member(&mut bad, "guards", s("both"));
    l.push_code(x + 14, act(k, cn("3", x + 14, x + 14 + 90 * DAY, vec![bad]).enact("100", "60").purpose(x + 500 * DAY)), false, "schema", "refused (schema): `guards` is `loosening` or `any`");
    let mut cls = entrench("entrench", "class", fi);
    set_member(&mut cls, "guards", s("any"));
    l.push_code(x + 15, act(k, cn("4", x + 15, x + 15 + 90 * DAY, vec![cls]).enact("100", "60").purpose(x + 500 * DAY)), false, "schema", "refused (schema): only an obligation's entrenchment says what it guards against; any change of an entrenched class takes the rule");
    let mut strict = entrench("entrench", "obligation", "cn.d1");
    set_member(&mut strict, "guards", s("any"));
    l.push_code(x + 16, act(k, cn("5", x + 16, x + 16 + DAY, vec![strict.clone()])), false, "entrenched", "refused (entrenched): the congress turns cn.d1's protection to `any` without its rule");
    let g = x + 17;
    l.push(g, act(k, cn("6", g, g + 90 * DAY, vec![strict]).enact("100", "60").purpose(g + 500 * DAY)), true, "with its rule, the congress turns cn.d1's protection to guard against any change");
    let y = g + 91 * DAY;
    l.push_code(y, act(k, bcb("16", y, y + DAY, vec![brl("p.lim", "40")])), false, "entrenched", "refused (entrenched): lowering cn.d1's limit, a tightening the protection let through before, now that it guards against any change");
    // which protection and which duty a later point reads.
    let z = y + 10;
    let mut later_any = entrench("entrench", "obligation", "cn.d9");
    set_member(&mut later_any, "guards", s("any"));
    l.push(z, act(k, cn("7", z, z + 100 * DAY, vec![later_any]).enact("100", "60").purpose(z + 500 * DAY)), true, "with its rule, the congress turns cn.d9's protection to `any`, in force in a hundred days");
    l.push(z + 1, act(k, bcb("17", z + 1, z + 1 + DAY, vec![brl("p.later", "50")])), true, "meanwhile the central bank lowers the limit cn.d9 reads, a tightening: the protection is read as it stands at the act's position, and a pending switch to `any` freezes nothing today, as a pending entrenchment does not");
    let flipped = obl("cn.d8", "must_do", "cn.acao", fi, cmp_param("cn.carteira", "<", "p.flip"), "executable", "reporte", "filing", "An institution whose portfolio is below the limit reports.", vec![]);
    l.push(z + 2, act(k, cn("8", z + 2, z + 2 + 100 * DAY, vec![flipped]).enact("100", "60").purpose(z + 500 * DAY)), true, "with its rule, the congress turns cn.d8's comparison round, in force in a hundred days: the duty will bind institutions below the limit");
    l.push_code(z + 3, act(k, bcb("18", z + 3, z + 3 + DAY, vec![brl("p.flip", "50")])), false, "entrenched", "refused (entrenched): lowering cn.d8's limit tightens the duty as it reads today, and loosens it once the congress's turn takes effect; the way is read from the duty at each point the check compares");
    l.push_code(z + 4, act(k, bcb("19", z + 4, z + 4 + DAY, vec![bp("p.same", "3500")])), false, "entrenched", "refused (entrenched): cn.d10's choice reads one bound as its minimum and its maximum, which disagree, so it has no stricter way");
    l.push_code(z + 5, act(k, bcb("20", z + 5, z + 5 + DAY, vec![days("p.xd", "5")])), false, "entrenched", "refused (entrenched): shortening the deadline of cn.y, the exception to cn.d10, says nothing of when it sets cn.d10 aside, so it has no stricter way for cn.d10");
    l.push_code(z + 5, act(k, bcb("22", z + 5, z + 5 + DAY, vec![days("p.xd", "20")])), false, "entrenched", "refused (entrenched): and lengthening it, either way");
    let mut rel = entrench("disentrench", "obligation", "cn.d2");
    set_member(&mut rel, "guards", s("any"));
    l.push_code(z + 6, act(k, cn("9", z + 6, z + 6 + 90 * DAY, vec![rel]).enact("100", "60").purpose(z + 500 * DAY)), false, "schema", "refused (schema): a release says nothing of what it guards against");
    let again = z + 7;
    l.push(again, act(k, cn("10", again, again + 91 * DAY, vec![entrench("entrench", "obligation", "cn.d1")]).enact("100", "60").purpose(again + 500 * DAY)), true, "with its rule, the congress entrenches cn.d1 again without `guards`, which re-records its exceptions; the protection keeps `any`, since an omission never loosens it");
    let w = again + 92 * DAY;
    l.push_code(w, act(k, bcb("21", w, w + DAY, vec![brl("p.lim", "45")])), false, "entrenched", "refused (entrenched): lowering cn.d1's limit, after the entrenchment without `guards` took effect: the protection still guards against any change");
    let views = Views { snapshots: vec![x + 20, y + 1, w + 1], diffs: vec![(g, y)], ..Default::default() };
    Built {
        name: "09-direction",
        about: "Draft 17: an entrenched duty's protection guards against loosening by default and against any change with `guards: \"any\"`; the ledger reads the stricter way at each place a duty reads a parameter (a shorter deadline, a narrower choice, a condition that holds in more cases, an exception that holds in fewer; a `not` turns the way, and `==` or `!=` has none), and a parameter change passes without the rule only when it tightens every protected duty that reads it. A lower issuer may tighten a higher protected duty; the guard is changed with the rule; snapshots list it.",
        ledger: l,
        views,
    }
}
