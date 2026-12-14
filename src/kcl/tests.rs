// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::*;
use crate::form::tests::access_form;
use crate::form::{Restrictive, validate_field};
use serde_json::json;

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/kcl").join(name)
}

fn json_fixture(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixture(name)).unwrap()).unwrap()
}

#[test]
fn the_access_module_generates_the_access_form() {
    let form = generate(&fixture("access")).unwrap();
    let mut want = access_form();
    want.mounts.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(form, want);
    assert_eq!(form.name(), want.name());
    assert_eq!(generate(&fixture("access")).unwrap().name(), form.name());
}

#[test]
fn a_passing_configuration_has_no_problem() {
    assert_eq!(check(&fixture("access"), &json_fixture("access-pass.json")), vec![]);
}

#[test]
fn a_failing_configuration_names_each_part() {
    let problems = check(&fixture("access"), &json_fixture("access-fail.json"));
    let keys: Vec<&str> = problems.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(keys, vec!["grants/exports.json", "grants/reports.json", "limits.json"], "{problems:#?}");
    assert!(problems[0].reason.contains("an action is read, write or list"), "{problems:#?}");
    assert!(problems[1].reason.contains("a grant names teams that exist"), "{problems:#?}");
    assert!(problems[2].reason.contains("a rate is at most 1000"), "{problems:#?}");
}

#[test]
fn a_missing_required_mount_and_an_unknown_one_are_problems() {
    let problems = check(&fixture("access"), &json!({"other": {}}));
    assert_eq!(problems, vec![Problem::new("other", "no such mount in the schema"), Problem::new("limits.json", "required")]);
}

#[test]
fn a_field_with_no_polarity_is_neutral_and_its_mount_written_by_default() {
    let form = generate(&fixture("no-polarity")).unwrap();
    let teams = form.mount("teams").unwrap();
    assert_eq!(teams.field.polarity, Polarity::Neutral);
    let Type::Object { fields } = &teams.field.ty else { panic!("an object") };
    assert_eq!(fields["members"].polarity, Polarity::Neutral);
    assert_eq!(teams.writer, "default");
    assert_eq!(form.writers["default"].budget, 999);
    assert_eq!(form.noncurrent_versions, 5);
    assert_eq!(teams.restrictive, Restrictive::KeepLast);
    assert_eq!(teams.empty, json!({}));
    let motd = form.mount("motd").unwrap();
    assert_eq!((motd.kind, motd.field.required, &motd.empty), (MountKind::Single, false, &Value::Null));
}

#[test]
fn a_mount_declared_mixed_makes_each_of_its_fields_mixed() {
    let form = generate(&fixture("mixed")).unwrap();
    assert_eq!(form.mounts[0].field.polarity, Polarity::Mixed);
    assert_eq!(form.polarities().get("policies", &["*".into(), "text".into()]), Polarity::Mixed);
}

#[test]
fn the_vault_module_generates_neutral_secret_fields() {
    let form = generate(&fixture("vault")).unwrap();
    let mount = form.mount("credentials").unwrap();
    assert!(mount.secret);
    let Type::Object { fields } = &mount.field.ty else { panic!("an object") };
    assert_eq!(fields["db"], Field { ty: Type::Secret, required: true, polarity: Polarity::Neutral, order: None });
    assert!(!fields["api"].required);
    assert_eq!(form.recipients["credentials"], vec!["age1-placeholder-recipient".to_string()]);
}

#[test]
fn a_secret_reference_and_a_sealed_secret_pass_the_kcl_checks() {
    assert_eq!(check(&fixture("vault"), &json!({"credentials": {"db": {"env": "DB_PASSWORD"}}})), vec![]);
    let sealed = json!({"age": "a", "recipients": "r", "hmac": "h"});
    assert_eq!(check(&fixture("vault"), &json!({"credentials": {"db": sealed}})), vec![]);
}

#[test]
fn a_secret_kcl_accepts_half_sealed_the_reader_form_refuses() {
    let half = json!({"credentials": {"db": {"env": "DB_PASSWORD", "age": "a"}}});
    assert_eq!(check(&fixture("vault"), &half), vec![]);
    let form = generate(&fixture("vault")).unwrap();
    let mut problems = Vec::new();
    validate_field(&form.mount("credentials").unwrap().field, Some(&half["credentials"]), "credentials.json", &mut problems);
    assert!(!problems.is_empty(), "the form took a secret that is neither a reference nor sealed");
}

#[test]
fn a_secret_schema_of_another_shape_is_refused() {
    let problems = generate(&fixture("bad-secret")).unwrap_err();
    assert!(problems.iter().any(|p| p.path == "Secret" && p.reason.contains("env, age, recipients and hmac")), "{problems:#?}");
}

#[test]
fn a_module_with_no_config_is_refused() {
    let problems = generate(&fixture("no-config")).unwrap_err();
    assert!(problems[0].reason.contains("declares no schema Config"), "{problems:#?}");
}

#[test]
fn an_unknown_keyword_is_refused_with_its_attribute() {
    let problems = generate(&fixture("unknown-keyword")).unwrap_err();
    assert!(problems.iter().any(|p| p.path == "teams.members" && p.reason.contains("polarty")), "{problems:#?}");
}

#[test]
fn several_fixed_writers_state_their_budgets() {
    let problems = generate(&fixture("two-writers")).unwrap_err();
    assert!(problems.iter().any(|p| p.reason.contains("states each one's budget")), "{problems:#?}");
    let form = generate(&fixture("access")).unwrap();
    assert_eq!((form.writers["security"].budget, form.writers["teams"].budget), (100, 200));
}

#[test]
fn kinds_follow_the_types_and_whole_and_depth_reshape_them() {
    let form = generate(&fixture("whole")).unwrap();
    let site = form.mount("site").unwrap();
    assert_eq!((site.kind, site.field.required), (MountKind::Single, true));
    let labels = form.mount("labels").unwrap();
    assert_eq!(labels.kind, MountKind::Single);
    let Type::Map { values } = &labels.field.ty else { panic!("a map") };
    assert_eq!(values.polarity, Polarity::Narrow);
    let nested = form.mount("nested").unwrap();
    assert_eq!((nested.kind, nested.depth, &nested.field.ty), (MountKind::Map, 2, &Type::Int));
    let Type::Object { fields } = &site.field.ty else { panic!("an object") };
    assert!(matches!(fields["chains"].ty, Type::Map { .. }));
    let config = json!({"site": {"text": "x", "chains": {"a": "b"}}, "labels": {"k": "v"}, "nested": {"one": {"a": 1}}});
    assert_eq!(check(&fixture("whole"), &config), vec![]);
    let problems = check(&fixture("whole"), &json!({"site": {"text": "x", "chains": {}}, "labels": {}, "nested": {"one": {"a": "no"}}}));
    assert_eq!(problems.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), vec!["nested/one/a.json"], "{problems:#?}");
}

#[test]
fn a_polarity_stated_inside_a_container_that_states_none_keeps_its_sign() {
    let form = generate(&fixture("whole")).unwrap();
    let polarities = form.polarities();
    assert_eq!(polarities.get("labels", &["*".into()]), Polarity::Narrow);
    assert_eq!(polarities.get("site", &["chains".into(), "*".into()]), Polarity::Widen);
    assert_eq!(polarities.get("site", &["text".into()]), Polarity::Neutral);
}

#[test]
fn a_keyword_takes_a_kcl_list_of_strings_and_booleans() {
    let form = generate(&fixture("list-literal")).unwrap();
    let order = |path: &str| form.mount(path).unwrap().field.order.clone();
    assert_eq!(order("level"), Some(crate::form::Order::Values(vec![json!("low"), json!("high")])));
    assert_eq!(order("open"), Some(crate::form::Order::Values(vec![json!(false), json!(true)])));
}

#[test]
fn a_reference_on_a_map_is_refused() {
    let problems = generate(&fixture("ref-on-map")).unwrap_err();
    assert!(problems.iter().any(|p| p.reason.contains("ref=teams is for a str or a list of them")), "{problems:#?}");
}

#[test]
fn a_reference_on_a_list_of_lists_is_refused() {
    let problems = generate(&fixture("ref-on-list-of-lists")).unwrap_err();
    assert!(problems.iter().any(|p| p.reason.contains("ref=teams is for a str or a list of them")), "{problems:#?}");
}

#[test]
fn compact_after_on_a_single_mount_is_refused() {
    let problems = generate(&fixture("compact-single")).unwrap_err();
    assert!(problems.iter().any(|p| p.path == "network" && p.reason.contains("compact_after is for a map mount")), "{problems:#?}");
}

#[test]
fn a_mount_states_its_most_restrictive_value() {
    let form = generate(&fixture("restrictive")).unwrap();
    assert_eq!(form.mount("policies").unwrap().restrictive, Restrictive::Program);
    assert_eq!(form.mount("teams").unwrap().restrictive, Restrictive::KeepLast);
    let problems = generate(&fixture("restrictive-unknown")).unwrap_err();
    assert!(problems.iter().any(|p| p.path == "policies" && p.reason.contains("\"keep_last\" or \"program\"")), "{problems:#?}");
}

#[test]
fn a_writer_pattern_reserves_its_writers_and_the_fixed_writer_takes_the_rest() {
    let form = generate(&fixture("pattern")).unwrap();
    let pattern = form.pattern.clone().unwrap();
    assert_eq!((pattern.placeholder.as_str(), pattern.budget, pattern.max_writers), ("team", 4, 20));
    assert_eq!(form.writers["network"].budget, 999 - 80);
    for path in ["vnets", "routes"] {
        let m = form.mount(path).unwrap();
        assert_eq!((m.writer.as_str(), m.depth), ("{team}", 2));
    }
}

fn subsets(values: &[&'static str]) -> Vec<Vec<&'static str>> {
    (0..1u32 << values.len())
        .map(|mask| values.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, v)| *v).collect())
        .collect()
}

/// Each part of a configuration with its key and its mount's field.
fn parts_of(form: &ReaderForm, configuration: &Value) -> Vec<(String, Field, Value)> {
    let mut parts = Vec::new();
    for mount in &form.mounts {
        match (mount.kind, configuration.get(&mount.path)) {
            (MountKind::Single, Some(part)) => parts.push((format!("{}.json", mount.path), mount.field.clone(), part.clone())),
            (MountKind::Map, Some(Value::Object(entries))) => {
                for (e, part) in entries {
                    parts.push((format!("{}/{e}.json", mount.path), mount.field.clone(), part.clone()));
                }
            }
            _ => {}
        }
    }
    parts
}

/// Lists here are drawn as sets: KCL's lists also take duplicates and None items, which the reader
/// form refuses, and which only the writer's validation against the form catches.
#[test]
fn every_part_kcl_accepts_the_reader_form_accepts() {
    let form = generate(&fixture("access")).unwrap();
    let teams = json!({"ops": {"members": ["ana"]}, "dev": {"members": []}});
    let mut grants = Map::new();
    for (i, names) in subsets(&["ops", "dev", "ghost"]).into_iter().enumerate() {
        for (j, actions) in subsets(&["read", "list", "delete"]).into_iter().enumerate() {
            for (k, ttl) in
                [None, Some(json!(0)), Some(json!(3600)), Some(json!(-1)), Some(json!(1.5)), Some(json!("1h"))].into_iter().enumerate()
            {
                let mut grant = json!({"teams": names, "actions": actions});
                if let Some(ttl) = ttl {
                    grant["max_ttl"] = ttl;
                }
                grants.insert(format!("g{i}-{j}-{k}"), grant);
            }
        }
    }
    let mut configurations = vec![json!({"grants": grants, "teams": teams, "limits": {"region": "eu", "rate": 0}})];
    for region in [json!("eu"), json!("us"), json!("ap"), json!(1)] {
        for rate in [json!(0), json!(1000), json!(1001), json!(2.5), json!(null)] {
            configurations.push(json!({"teams": teams, "limits": {"region": region, "rate": rate}}));
        }
    }
    let (mut accepted, mut refused) = (0, 0);
    for configuration in configurations {
        let problems = check(&fixture("access"), &configuration);
        for (key, field, part) in parts_of(&form, &configuration) {
            if problems.iter().any(|p| p.path == key) {
                refused += 1;
                continue;
            }
            accepted += 1;
            let mut invalid = Vec::new();
            validate_field(&field, Some(&part), &key, &mut invalid);
            assert_eq!(invalid, vec![], "KCL accepts {key} = {part}");
        }
    }
    assert!(accepted > 20 && refused > 20, "{accepted} accepted, {refused} refused");
}
