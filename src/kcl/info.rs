// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! An attribute's `@info` keywords, read from the KCL source the SDK gives of each value.

use super::*;

pub(super) fn flag(info: &mut BTreeMap<String, Value>, key: &str, at: &str, problems: &mut Problems) -> bool {
    match info.remove(key) {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(other) => {
            problems.push(Problem::new(at, format!("@info {key}={other}: True or False")));
            false
        }
    }
}

pub(super) fn number(info: &mut BTreeMap<String, Value>, key: &str, at: &str, problems: &mut Problems) -> Option<u32> {
    let value = info.remove(key)?;
    let n = value.as_u64().and_then(|n| u32::try_from(n).ok());
    if n.is_none() {
        problems.push(Problem::new(at, format!("@info {key}={value}: a number")));
    }
    n
}

/// An attribute's `@info` keywords, with their values read as KCL literals, each among `allowed`.
pub(super) fn keywords(attr: &KclType, at: &str, allowed: &[&str], problems: &mut Problems) -> Option<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    let before = problems.len();
    for d in &attr.decorators {
        if d.name != "info" || !d.arguments.is_empty() {
            problems.push(Problem::new(at, format!("@{} is no @info(<keyword>=<value>, ...)", d.name)));
            continue;
        }
        for (k, source) in &d.keywords {
            if !allowed.contains(&k.as_str()) {
                problems.push(Problem::new(at, format!("@info {k}: no such keyword here, among {}", allowed.join(", "))));
                continue;
            }
            match kcl_literal(source) {
                Some(value) => {
                    out.insert(k.clone(), value);
                }
                None => problems.push(Problem::new(at, format!("@info {k}={source} is no literal"))),
            }
        }
    }
    (problems.len() == before).then_some(out)
}

/// A keyword's value as the SDK gives it, its KCL source.
pub(super) fn kcl_literal(source: &str) -> Option<Value> {
    match source.trim() {
        "True" => Some(Value::Bool(true)),
        "False" => Some(Value::Bool(false)),
        "None" => Some(Value::Null),
        s if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') => Some(Value::String(s[1..s.len() - 1].to_string())),
        s if s.starts_with('[') && s.ends_with(']') => list_items(&s[1..s.len() - 1])?.into_iter().map(kcl_literal).collect(),
        s => serde_json::from_str(s).ok(),
    }
}

/// The items of a list literal's inside, split at the commas outside quotes and brackets.
fn list_items(inside: &str) -> Option<Vec<&str>> {
    let mut items = Vec::new();
    let (mut depth, mut quote, mut start) = (0usize, None, 0);
    for (i, c) in inside.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '[') => depth += 1,
            (None, ']') => depth = depth.checked_sub(1)?,
            (None, ',') if depth == 0 => {
                items.push(&inside[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() || depth != 0 {
        return None;
    }
    // A trailing comma ends a list as it may in KCL.
    let last = inside[start..].trim();
    if !last.is_empty() {
        items.push(last);
    }
    Some(items)
}
