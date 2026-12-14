// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::Kept;
use crate::canon;
use serde_json::{Value, json};

/// A local copy or a seed whose form states an object as each mount's most restrictive value, and whose
/// hash covers the form as its writer serialised it.
fn kept_before(form: &str) -> Vec<u8> {
    let form: Value = serde_json::from_str(form).unwrap();
    let (raw, state, versions, confirmed_ms) = (json!({}), "s1", json!({}), 1_764_000_000_000u64);
    let sha256 = canon::hash(&json!({"form": form, "raw": raw, "state": state, "versions": versions, "confirmed_ms": confirmed_ms}));
    serde_json::to_vec(
        &json!({"form": form, "raw": raw, "state": state, "versions": versions, "confirmed_ms": confirmed_ms, "sha256": sha256}),
    )
    .unwrap()
}

#[test]
fn a_copy_and_a_seed_written_before_the_generic_schema_still_verify() {
    let kept = Kept::parse(&kept_before(include_str!("../../tests/forms/before-generic.json"))).expect("a copy of before verifies");
    assert_eq!(kept.state, "s1");
}
