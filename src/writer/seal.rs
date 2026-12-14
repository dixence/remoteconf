// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Secrets in a writer's values: a reference such as `{"env": "DB_PASSWORD"}` becomes a sealed
//! secret, kept as it is when its plaintext and recipients did not change.

use crate::form::{Field, Problem, Type};
use crate::secret;
use serde_json::Value;

pub fn seal_tree(
    field: &Field,
    new: &mut Value,
    old: Option<&Value>,
    recipients: &[String],
    key: Option<&[u8]>,
    path: &str,
    problems: &mut Vec<Problem>,
) {
    match (&field.ty, new) {
        (Type::Secret, v) => {
            let Some(var) = v.get("env").and_then(Value::as_str).map(str::to_string) else {
                // A sealed value is kept only as the store holds it, for the schema's recipients: the writer
                // chooses no ciphertext of its own.
                let kept =
                    old == Some(&*v) && v.get("recipients").and_then(Value::as_str) == Some(secret::recipients_hash(recipients).as_str());
                if !kept {
                    problems.push(Problem::new(path, "a secret is written as a reference such as Secret {env = \"NAME\"}"));
                }
                return;
            };
            if v.as_object().is_some_and(|o| o.len() != 1) {
                problems.push(Problem::new(path, "a secret reference names its environment variable alone"));
                return;
            }
            let Some(key) = key else {
                problems.push(Problem::new(path, "a writer of secrets names the variable of its HMAC key"));
                return;
            };
            let Ok(plaintext) = std::env::var(&var) else {
                problems.push(Problem::new(path, format!("the environment variable {var} is unset")));
                return;
            };
            if let Some(old) = old.filter(|o| secret::unchanged(o, &plaintext, recipients, key)) {
                *v = old.clone();
                return;
            }
            match secret::seal(&plaintext, recipients, key) {
                Ok(sealed) => *v = sealed,
                Err(e) => problems.push(Problem::new(path, e.to_string())),
            }
        }
        (Type::Map { values }, Value::Object(map)) => {
            for (k, v) in map.iter_mut() {
                seal_tree(values, v, old.and_then(|o| o.get(k)), recipients, key, &format!("{path}.{k}"), problems);
            }
        }
        (Type::Object { fields }, Value::Object(map)) => {
            for (name, f) in fields {
                if let Some(v) = map.get_mut(name) {
                    seal_tree(f, v, old.and_then(|o| o.get(name)), recipients, key, &format!("{path}.{name}"), problems);
                }
            }
        }
        _ => {}
    }
}

/// Every entry a value names through a reference, as (target mount, entry).
pub fn named(field: &Field, value: &Value, out: &mut std::collections::BTreeSet<(String, String)>) {
    match (&field.ty, value) {
        (Type::Ref { target }, Value::String(n)) => {
            out.insert((target.clone(), n.clone()));
        }
        (Type::List { items }, Value::Array(a)) => {
            if let Type::Ref { target } = items.as_ref() {
                for n in a.iter().filter_map(Value::as_str) {
                    out.insert((target.clone(), n.to_string()));
                }
            }
        }
        (Type::Map { values }, Value::Object(m)) => m.values().for_each(|v| named(values, v, out)),
        (Type::Object { fields }, Value::Object(m)) => {
            for (k, f) in fields {
                if let Some(v) = m.get(k) {
                    named(f, v, out);
                }
            }
        }
        _ => {}
    }
}
