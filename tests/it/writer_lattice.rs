// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Every pair of grants over a small domain, exhaustively: what `diff` says a change does is what it does to
//! the access a grant allows, and `meet` allows no more than either side.
#![cfg(feature = "writer")]

use super::common;

use remoteconf::writer::diff::{diff, meet};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const TEAMS: [&str; 2] = ["a", "b"];
const ACTIONS: [&str; 3] = ["read", "write", "list"];
const TTLS: [Option<i64>; 3] = [None, Some(30), Some(60)];

fn subsets<'a>(of: &[&'a str]) -> Vec<Vec<&'a str>> {
    (0..1u32 << of.len()).map(|bits| of.iter().enumerate().filter(|(i, _)| bits & (1 << i) != 0).map(|(_, s)| *s).collect()).collect()
}

fn grants() -> Vec<Value> {
    let mut out = Vec::new();
    for teams in subsets(&TEAMS) {
        for actions in subsets(&ACTIONS) {
            for ttl in TTLS {
                let mut g = json!({"teams": teams, "actions": actions});
                if let Some(t) = ttl {
                    g["max_ttl"] = json!(t);
                }
                out.push(g);
            }
        }
    }
    out
}

/// What a grant allows: each team, action and ttl up to its `max_ttl`, an absent one allowing the least.
fn allowed(g: Option<&Value>) -> BTreeSet<(String, String, i64)> {
    let Some(g) = g else { return BTreeSet::new() };
    let ttl = g.get("max_ttl").and_then(Value::as_i64).unwrap_or(0);
    let mut out = BTreeSet::new();
    for t in g["teams"].as_array().unwrap() {
        for a in g["actions"].as_array().unwrap() {
            for level in [0, 30, 60].into_iter().filter(|l| *l <= ttl) {
                out.insert((t.as_str().unwrap().to_string(), a.as_str().unwrap().to_string(), level));
            }
        }
    }
    out
}

#[test]
fn diff_and_meet_hold_for_every_pair_of_small_grants() {
    let form = common::form();
    let mut field = form.mount("grants").unwrap().field.clone();
    let remoteconf::form::Type::Object { fields } = &mut field.ty else { panic!() };
    fields.insert(
        "max_ttl".into(),
        serde_json::from_value(json!({"type": {"kind": "int"}, "polarity": "widen", "order": "ascending"})).unwrap(),
    );
    let mut form = form;
    form.mounts.iter_mut().find(|m| m.path == "grants").unwrap().field = field.clone();
    let pols = form.polarities();
    let mut values: Vec<Option<Value>> = grants().into_iter().map(Some).collect();
    values.push(None);
    let mut pairs = 0;
    let mut with_meet = 0;
    for old in &values {
        for new in &values {
            let (a, b) = (allowed(old.as_ref()), allowed(new.as_ref()));
            let e = diff(&field, old.as_ref(), new.as_ref(), &pols, "grants", &mut Vec::new());
            assert!(!e.unordered, "{old:?} -> {new:?}");
            if !e.widens {
                assert!(b.is_subset(&a), "{old:?} -> {new:?} said not to widen");
            }
            if !e.narrows {
                assert!(a.is_subset(&b), "{old:?} -> {new:?} said not to narrow");
            }
            if e.narrows && e.widens {
                let m =
                    meet(&field, old.as_ref(), new.as_ref(), &pols, "grants", &mut Vec::new()).expect("a grant change always has a meet");
                let m = allowed(m.as_ref());
                assert!(m.is_subset(&a) && m.is_subset(&b), "the meet of {old:?} and {new:?} allows {m:?}");
                with_meet += 1;
            }
            pairs += 1;
        }
    }
    assert_eq!(pairs, 97 * 97);
    assert!(with_meet > 1000, "{with_meet}");
}
