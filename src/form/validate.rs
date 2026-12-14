// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::{Field, MountKind, Order, Polarity, Problem, ReaderForm, Type};
use crate::canon;
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) fn contains_secret(ty: &Type) -> bool {
    match ty {
        Type::Secret => true,
        Type::List { items } => contains_secret(items),
        Type::Map { values } => contains_secret(&values.ty),
        Type::Object { fields } => fields.values().any(|f| contains_secret(&f.ty)),
        _ => false,
    }
}

pub(super) fn only_secrets(ty: &Type) -> bool {
    match ty {
        Type::Secret => true,
        Type::Map { values } => only_secrets(&values.ty),
        Type::Object { fields } => fields.values().all(|f| only_secrets(&f.ty)),
        _ => false,
    }
}

pub(super) fn check_refs(ty: &Type, form: &ReaderForm, path: &str, problems: &mut Vec<Problem>) {
    match ty {
        Type::Ref { target } => match form.mount(target) {
            Some(m) if m.kind == MountKind::Map && m.depth == 1 => {}
            _ => problems.push(Problem::new(path, format!("reference to {target}, which is no map mount of one level"))),
        },
        Type::List { items } => check_refs(items, form, path, problems),
        Type::Map { values } => check_refs(&values.ty, form, path, problems),
        Type::Object { fields } => {
            for (name, f) in fields {
                check_refs(&f.ty, form, &format!("{path}.{name}"), problems);
            }
        }
        _ => {}
    }
}

pub(super) fn check_orders(field: &Field, path: &str, problems: &mut Vec<Problem>) {
    match (&field.ty, &field.order) {
        (Type::Int | Type::Float, Some(Order::Ascending | Order::Descending)) => {}
        (Type::Int | Type::Float | Type::String | Type::Enum { .. } | Type::Bool, Some(Order::Values(values))) => {
            for v in values {
                let mut sub = Vec::new();
                validate_type(&field.ty, v, path, &mut sub);
                problems.extend(sub);
            }
        }
        (_, Some(_)) => problems.push(Problem::new(path, "an order is for a scalar")),
        _ => {}
    }
    match &field.ty {
        Type::Map { values } => check_orders(values, &format!("{path}.*"), problems),
        Type::Object { fields } => {
            for (name, f) in fields {
                check_orders(f, &format!("{path}.{name}"), problems);
            }
        }
        _ => {}
    }
}

/// Every secret field of a mount, a map's values included, is neutral.
pub(super) fn check_secret_polarity(field: &Field, path: &str, problems: &mut Vec<Problem>) {
    match &field.ty {
        Type::Secret if field.polarity != Polarity::Neutral => {
            problems.push(Problem::new(path, "a secret neither widens nor narrows: its polarity is neutral"));
        }
        Type::Map { values } => check_secret_polarity(values, &format!("{path}.*"), problems),
        Type::Object { fields } => {
            for (name, f) in fields {
                check_secret_polarity(f, &format!("{path}.{name}"), problems);
            }
        }
        _ => {}
    }
}

/// Validates an optional value against a field: absent is valid unless required.
pub fn validate_field(field: &Field, value: Option<&Value>, path: &str, problems: &mut Vec<Problem>) {
    match value {
        None | Some(Value::Null) if field.required => problems.push(Problem::new(path, "required")),
        None | Some(Value::Null) => {}
        Some(v) => validate_type(&field.ty, v, path, problems),
    }
}

pub fn validate_type(ty: &Type, value: &Value, path: &str, problems: &mut Vec<Problem>) {
    let wrong = |problems: &mut Vec<Problem>, what: &str| problems.push(Problem::new(path, format!("expected {what}")));
    match ty {
        Type::String | Type::Ref { .. } => {
            if !value.is_string() {
                wrong(problems, "a string");
            }
        }
        Type::Int => {
            if !(value.is_i64() || value.is_u64()) {
                wrong(problems, "an integer");
            }
        }
        Type::Float => {
            if !value.is_number() {
                wrong(problems, "a number");
            }
        }
        Type::Bool => {
            if !value.is_boolean() {
                wrong(problems, "a boolean");
            }
        }
        Type::Enum { values } => {
            if !value.as_str().is_some_and(|s| values.iter().any(|v| v == s)) {
                wrong(problems, &format!("one of {values:?}"));
            }
        }
        Type::Secret => {
            let ok = value.as_object().is_some_and(|o| {
                o.len() == 3
                    && o.get("age").is_some_and(Value::is_string)
                    && o.get("recipients").is_some_and(Value::is_string)
                    && o.get("hmac").is_some_and(Value::is_string)
            });
            if !ok {
                wrong(problems, "a sealed secret {age, recipients, hmac}");
            }
        }
        Type::List { items } => match value.as_array() {
            Some(array) => {
                let mut seen = BTreeSet::new();
                for (i, item) in array.iter().enumerate() {
                    validate_type(items, item, &format!("{path}[{i}]"), problems);
                    if !seen.insert(canon::to_vec(item)) {
                        problems.push(Problem::new(format!("{path}[{i}]"), "duplicate in a set"));
                    }
                }
            }
            None => wrong(problems, "a list"),
        },
        Type::Map { values } => match value.as_object() {
            Some(map) => {
                for (k, v) in map {
                    validate_field(values, Some(v), &format!("{path}.{k}"), problems);
                }
            }
            None => wrong(problems, "a map"),
        },
        Type::Object { fields } => match value.as_object() {
            Some(map) => {
                for (k, field) in fields {
                    validate_field(field, map.get(k), &format!("{path}.{k}"), problems);
                }
                for k in map.keys() {
                    if !fields.contains_key(k) {
                        problems.push(Problem::new(format!("{path}.{k}"), "no such field in the schema"));
                    }
                }
            }
            None => wrong(problems, "an object"),
        },
    }
}
