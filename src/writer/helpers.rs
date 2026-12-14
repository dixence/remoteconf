// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Small pure helpers of the change builder.

use super::diff::Effect;
use super::plan::Phase;
use crate::canon;
use crate::form::{Field, validate_field};
use serde_json::Value;

pub(super) fn entry_of<'k>(key: &'k str, prefix: &str) -> &'k str {
    key.strip_prefix(prefix).and_then(|k| k.strip_suffix(".json")).unwrap_or(key)
}

pub(super) fn names_target(ty: &crate::form::Type, target: &str) -> bool {
    use crate::form::Type;
    match ty {
        Type::Ref { target: t } => t == target,
        Type::List { items } => names_target(items, target),
        Type::Map { values } => names_target(&values.ty, target),
        Type::Object { fields } => fields.values().any(|f| names_target(&f.ty, target)),
        _ => false,
    }
}

pub(super) fn phase_of(e: Effect) -> Phase {
    match e {
        Effect { unordered: true, .. } | Effect { narrows: true, widens: true, .. } => Phase::Mixed,
        Effect { widens: true, .. } => Phase::Widen,
        _ => Phase::Narrow,
    }
}

pub(super) fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    a.map(canon::to_vec) == b.map(canon::to_vec)
}

pub(super) fn valid(field: &Field, v: Option<&Value>) -> bool {
    let mut problems = Vec::new();
    validate_field(field, v, "", &mut problems);
    problems.is_empty()
}

pub(super) fn describe(existed: bool, new: Option<&Value>) -> String {
    match (existed, new) {
        (false, _) => "create".into(),
        (true, None) => "delete".into(),
        (true, Some(_)) => "update".into(),
    }
}

/// The entry a map mount's target is written as before a narrowing write names it: an empty list or
/// map in each required field, none of the optional ones, or the first required field of another kind.
pub(super) fn empty_entry(field: &Field) -> Result<Value, String> {
    use crate::form::Type;
    match &field.ty {
        Type::List { .. } => Ok(Value::Array(Vec::new())),
        Type::Map { .. } => Ok(Value::Object(serde_json::Map::new())),
        Type::Object { fields } => {
            let mut out = serde_json::Map::new();
            for (name, f) in fields.iter().filter(|(_, f)| f.required) {
                out.insert(name.clone(), empty_entry(f).map_err(|at| if at.is_empty() { name.clone() } else { format!("{name}.{at}") })?);
            }
            Ok(Value::Object(out))
        }
        _ => Err(String::new()),
    }
}
