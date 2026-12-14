// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::*;
use serde_json::json;

/// A configuration of storage access: grants and denies naming teams.
pub fn access_form() -> ReaderForm {
    serde_json::from_value(json!({
        "noncurrent_versions": 3,
        "writers": {"security": {"budget": 100}, "teams": {"budget": 200}},
        "recipients": {},
        "mounts": [
            {
                "path": "grants", "kind": "map", "writer": "security", "polarity": "widen",
                "type": {"kind": "object", "fields": {
                    "teams": {"type": {"kind": "list", "items": {"kind": "ref", "target": "teams"}}, "polarity": "widen", "required": true},
                    "actions": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true},
                    "max_ttl": {"type": {"kind": "int"}, "polarity": "widen", "order": "ascending"}
                }},
                "empty": {},
                "restrictive": "keep_last"
            },
            {
                "path": "denies", "kind": "map", "writer": "security", "polarity": "narrow",
                "type": {"kind": "object", "fields": {
                    "teams": {"type": {"kind": "list", "items": {"kind": "ref", "target": "teams"}}, "polarity": "widen", "required": true}
                }},
                "empty": {},
                "restrictive": "keep_last"
            },
            {
                "path": "teams", "kind": "map", "writer": "teams", "polarity": "widen",
                "type": {"kind": "object", "fields": {
                    "members": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true}
                }},
                "empty": {},
                "restrictive": "keep_last"
            },
            {
                "path": "limits", "kind": "single", "writer": "security", "polarity": "widen", "required": true,
                "type": {"kind": "object", "fields": {
                    "region": {"type": {"kind": "enum", "values": ["eu", "us"]}, "polarity": "widen", "required": true},
                    "rate": {"type": {"kind": "int"}, "polarity": "widen", "order": "ascending", "required": true}
                }},
                "empty": null,
                "restrictive": "keep_last"
            }
        ]
    }))
    .unwrap()
}

#[test]
fn the_access_form_passes_its_checks() {
    assert_eq!(access_form().check(), vec![]);
}

#[test]
fn nested_mounts_are_refused() {
    let mut form = access_form();
    let mut nested = form.mounts[3].clone();
    nested.path = "limits/eu".into();
    form.mounts.push(nested);
    assert!(form.check().iter().any(|p| p.reason.contains("nests")));
}

#[test]
fn budgets_past_one_page_are_refused() {
    let mut form = access_form();
    form.writers.get_mut("teams").unwrap().budget = 900;
    assert!(form.check().iter().any(|p| p.reason.contains("budgets")));
}

/// A secret is neutral wherever it sits, a map's values included.
#[test]
fn a_secret_that_widens_is_refused() {
    let mut form = access_form();
    form.recipients.insert("keys".into(), vec!["age1recipient".into()]);
    form.mounts.push(
        serde_json::from_value(json!({
            "path": "keys", "kind": "single", "writer": "security", "polarity": "neutral", "secret": true,
            "type": {"kind": "map", "values": {"type": {"kind": "secret"}, "polarity": "widen"}},
            "empty": null, "restrictive": "keep_last"
        }))
        .unwrap(),
    );
    assert!(form.check().iter().any(|p| p.path == "keys.*" && p.reason.contains("neutral")), "{:?}", form.check());
}

#[test]
fn a_team_member_is_mixed_through_grants_and_denies() {
    let pol = access_form().polarities();
    assert_eq!(pol.get("teams", &["members".into()]), Polarity::Mixed);
    assert_eq!(pol.get("grants", &["actions".into()]), Polarity::Widen);
    assert_eq!(pol.get("denies", &["teams".into()]), Polarity::Narrow);
}

#[test]
fn a_team_only_grants_name_widens() {
    let mut form = access_form();
    form.mounts.retain(|m| m.path != "denies");
    assert_eq!(form.polarities().get("teams", &["members".into()]), Polarity::Widen);
}

#[test]
fn the_name_is_the_hash_of_the_canonical_form() {
    let form = access_form();
    let reparsed = ReaderForm::parse(&serde_json::to_vec_pretty(&form).unwrap()).unwrap();
    assert_eq!(form.name(), reparsed.name());
    assert_eq!(form.name().len(), 64);
}

#[test]
fn mount_of_key_maps_entries_and_singles() {
    let form = access_form();
    assert_eq!(form.mount_of_key("teams/ops.json").map(|(m, e)| (m.path.as_str(), e)), Some(("teams", Some("ops".into()))));
    assert_eq!(form.mount_of_key("limits.json").map(|(m, e)| (m.path.as_str(), e)), Some(("limits", None)));
    assert!(form.mount_of_key("teams/a/b.json").is_none());
}

fn pattern_form() -> ReaderForm {
    serde_json::from_value(json!({
        "noncurrent_versions": 5,
        "writers": {"network": {"budget": 799}},
        "pattern": {"placeholder": "team", "budget": 4, "max_writers": 50},
        "mounts": [
            {
                "path": "vnets", "kind": "map", "depth": 2, "writer": "{team}", "polarity": "widen",
                "type": {"kind": "list", "items": {"kind": "string"}},
                "empty": {}, "restrictive": "keep_last"
            },
            {
                "path": "network", "kind": "single", "writer": "network", "polarity": "neutral",
                "type": {"kind": "string"}, "empty": null, "restrictive": "keep_last"
            }
        ]
    }))
    .unwrap()
}

#[test]
fn a_pattern_counts_its_writers_times_its_budget() {
    assert_eq!(pattern_form().check(), vec![]);
    let mut form = pattern_form();
    form.pattern.as_mut().unwrap().max_writers = 51;
    assert!(form.check().iter().any(|p| p.reason.contains("budgets sum to 1003")), "{:?}", form.check());
}

#[test]
fn a_pattern_mount_is_two_levels_and_its_placeholder_no_fixed_writer() {
    let mut form = pattern_form();
    form.mounts[0].depth = 1;
    assert!(form.check().iter().any(|p| p.reason.contains("map of two levels")));
    let mut form = pattern_form();
    form.pattern.as_mut().unwrap().placeholder = "network".into();
    form.mounts[0].writer = "{network}".into();
    assert!(form.check().iter().any(|p| p.reason.contains("names no fixed writer")));
}

#[test]
fn a_two_level_mount_maps_its_keys_and_expands_by_key() {
    let form = pattern_form();
    assert_eq!(form.mount_of_key("vnets/pay/web.json").map(|(m, e)| (m.path.as_str(), e)), Some(("vnets", Some("pay/web".into()))));
    assert!(form.mount_of_key("vnets/web.json").is_none());
    let keys = ["vnets/pay/web.json".to_string(), "vnets/ops/_base.json".to_string(), "network.json".to_string()];
    let first = form.first_level_keys(keys.iter());
    assert_eq!(first["vnets"].iter().cloned().collect::<Vec<_>>(), vec!["ops", "pay"]);
    let expanded = form.expand(|m| first.get(&m.path).cloned().unwrap_or_default());
    let paths: Vec<(&str, &str)> = expanded.mounts.iter().map(|m| (m.path.as_str(), m.writer.as_str())).collect();
    assert_eq!(paths, vec![("vnets/ops", "ops"), ("vnets/pay", "pay"), ("network", "network")]);
    assert_eq!(expanded.writers["pay"].budget, 4);
    assert!(form.mount_of_key("other.json").is_none());
}

#[test]
fn a_form_written_before_the_generic_schema_reads_with_keep_last() {
    let value: Value = serde_json::from_str(include_str!("../../tests/forms/before-generic.json")).unwrap();
    let form: ReaderForm = serde_json::from_value(value.clone()).expect("a form of before reads");
    assert!(form.mounts.iter().all(|m| matches!(m.restrictive, Restrictive::Before(_))));
    assert_eq!(form.name(), canon::sha256_hex(&canon::to_vec(&value)), "the name its writer computed");
}

#[test]
fn a_most_restrictive_value_spelled_wrong_or_of_another_shape_is_refused() {
    let err = serde_json::from_value::<Restrictive>(json!("keep_lsat")).unwrap_err();
    assert!(err.to_string().contains("keep_lsat"));
    for other in [json!(null), json!([]), json!(1), json!("")] {
        assert!(serde_json::from_value::<Restrictive>(other.clone()).is_err(), "{other}");
    }
}
