// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::{Check, Ctx, Resolution, Resolved};
use crate::form::{Field, Mount, MountKind, Polarities, Polarity, Problem, ReaderForm, Type, validate_field};
use crate::part::Envelope;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A part's object: its envelope, its value under the stored schema, and its value for the reader.
pub(super) fn check_part(ctx: &Ctx<'_>, mount: &Mount, body: &[u8]) -> Check {
    let Some(envelope) = Envelope::parse(body) else {
        return Check::Invalid("not a part: {value, nonce}".into());
    };
    check_value(ctx, mount, envelope.value)
}

pub(super) fn check_value(ctx: &Ctx<'_>, mount: &Mount, value: Value) -> Check {
    let mut problems = Vec::new();
    validate_field(&mount.field, Some(&value), &mount.path, &mut problems);
    if !problems.is_empty() {
        return Check::Invalid(problems.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "));
    }
    let (Some(compiled), Some(cpols)) = (ctx.compiled, &ctx.compiled_pols) else {
        return Check::Ok(value);
    };
    let Some(cmount) = compiled.mount(&mount.path) else {
        // The reader has no such mount: the projection of the whole configuration decides.
        return Check::Ok(value);
    };
    let _ = cpols;
    let projected = match project(&mount.field, &cmount.field, value, &ctx.pols, &mount.path, &mut Vec::new()) {
        Ok(v) => v,
        Err(Unfit::Restrictive(r)) => return Check::Restrictive(r),
        Err(Unfit::Invalid(r)) => return Check::Invalid(r),
    };
    if let (true, Some(identity)) = (cmount.secret, ctx.identity) {
        let mut opened = projected.clone();
        if let Err(e) = crate::secret::unseal_tree(&cmount.field, &mut opened, identity) {
            return Check::Invalid(e.to_string());
        }
    }
    Check::Ok(projected)
}

enum Unfit {
    Restrictive(String),
    Invalid(String),
}

/// A stored value in the reader's schema.
fn project(stored: &Field, compiled: &Field, value: Value, pols: &Polarities, mount: &str, path: &mut Vec<String>) -> Result<Value, Unfit> {
    match (&stored.ty, &compiled.ty, value) {
        (Type::Object { fields: sf }, Type::Object { fields: cf }, Value::Object(map)) => {
            let mut out = Map::new();
            for (name, v) in map {
                path.push(name.clone());
                match (sf.get(&name), cf.get(&name)) {
                    (Some(s), Some(c)) => {
                        let projected = project(s, c, v, pols, mount, path)?;
                        out.insert(name, projected);
                    }
                    (Some(_), None) if !is_empty_value(&v) => match pols.get(mount, path) {
                        Polarity::Widen | Polarity::Neutral => {}
                        Polarity::Narrow | Polarity::Mixed => {
                            let at = path.join(".");
                            path.pop();
                            return Err(Unfit::Restrictive(format!(
                                "{mount}.{at} narrows and this reader's schema lacks it: newer code is needed"
                            )));
                        }
                    },
                    _ => {}
                }
                path.pop();
            }
            for (name, c) in cf {
                if c.required && !out.contains_key(name) {
                    return Err(Unfit::Invalid(format!("{mount}: {name} is required by this reader and the stored part lacks it")));
                }
            }
            Ok(Value::Object(out))
        }
        (Type::Map { values: s }, Type::Map { values: c }, Value::Object(map)) => {
            let mut out = Map::new();
            path.push("*".into());
            for (k, v) in map {
                let projected = project(s, c, v, pols, mount, path)?;
                out.insert(k, projected);
            }
            path.pop();
            Ok(Value::Object(out))
        }
        (Type::List { items: s }, Type::List { items: c }, Value::Array(items)) => {
            let item = |ty: &Type| Field { ty: ty.clone(), required: false, polarity: stored.polarity, order: None };
            let (s, c) = (item(s), item(c));
            path.push("*".into());
            let out: Result<Vec<Value>, Unfit> = items.into_iter().map(|v| project(&s, &c, v, pols, mount, path)).collect();
            path.pop();
            Ok(Value::Array(out?))
        }
        (s, c, v) if same_scalar_type(s, c) => Ok(v),
        _ => Err(Unfit::Invalid(format!("{mount}.{}: the stored type differs from this reader's", path.join(".")))),
    }
}

fn same_scalar_type(a: &Type, b: &Type) -> bool {
    match (a, b) {
        (Type::Enum { values: x }, Type::Enum { values: y }) => x.iter().collect::<BTreeSet<_>>().is_subset(&y.iter().collect()),
        (Type::List { items: x }, Type::List { items: y }) => same_scalar_type(x, y),
        (Type::Ref { target: x }, Type::Ref { target: y }) => x == y,
        (Type::Object { .. }, _) | (Type::Map { .. }, _) => false,
        (x, y) => std::mem::discriminant(x) == std::mem::discriminant(y),
    }
}

fn is_empty_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// A configuration kept as `raw` by an earlier reader, validated again under the stored schema it was
/// read with and projected onto this reader's schema: a local copy or a seed.
pub fn offline(
    form: &ReaderForm,
    raw: &Value,
    compiled: Option<&ReaderForm>,
    state: &str,
    versions: &BTreeMap<String, String>,
    left_out: &[Resolution],
) -> Result<Resolved, Vec<Problem>> {
    // A copy or a seed is a whole configuration: a secret it holds that does not decrypt fails its install.
    let stored = form;
    let keys = |m: &Mount| get_at(raw, &m.path).and_then(Value::as_object).map(|o| o.keys().cloned().collect()).unwrap_or_default();
    let form = &stored.expand(keys);
    let compiled_expanded = compiled.map(|c| c.expand(keys));
    let ctx = Ctx {
        pols: form.polarities(),
        form,
        roots: compiled.unwrap_or(stored).two_level_paths().map(str::to_string).collect(),
        compiled: compiled_expanded.as_ref(),
        compiled_pols: compiled_expanded.as_ref().map(ReaderForm::polarities),
        identity: None,
    };
    let mut problems = Vec::new();
    let restrictive = Vec::new();
    let mut refused = Vec::new();
    let mut mounts = BTreeMap::new();
    for mount in &form.mounts {
        let Some(v) = get_at(raw, &mount.path) else {
            problems.push(Problem::new(&mount.path, "missing from the kept configuration"));
            continue;
        };
        let checked = match mount.kind {
            MountKind::Single => match check_value(&ctx, mount, v.clone()) {
                Check::Ok(v) => v,
                Check::Restrictive(reason) => {
                    problems.push(Problem::new(&mount.path, format!("this reader refuses it: {reason}")));
                    continue;
                }
                Check::Invalid(reason) => {
                    problems.push(Problem::new(&mount.path, reason));
                    continue;
                }
            },
            MountKind::Map => {
                let Some(entries) = v.as_object() else {
                    problems.push(Problem::new(&mount.path, "a map mount kept as no map"));
                    continue;
                };
                let mut out = Map::new();
                for (name, e) in entries {
                    match check_value(&ctx, mount, e.clone()) {
                        Check::Ok(v) => {
                            out.insert(name.clone(), v);
                        }
                        Check::Restrictive(reason) => {
                            problems.push(Problem::new(format!("{}/{name}", mount.path), format!("this reader refuses it: {reason}")))
                        }
                        Check::Invalid(reason) => problems.push(Problem::new(format!("{}/{name}", mount.path), reason)),
                    }
                }
                Value::Object(out)
            }
        };
        mounts.insert(mount.path.clone(), checked);
    }
    let (value, hashed) = project_mounts(&ctx, mounts, &mut refused);
    problems.extend(refused.into_iter().map(|r| Problem::new(r.at, format!("this reader refuses it: {}", r.reason))));
    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(Resolved {
        raw: raw.clone(),
        value,
        hash: super::configuration_hash(&hashed, left_out),
        state: state.to_string(),
        schema: stored.name(),
        form: stored.clone(),
        restrictive,
        refused: Vec::new(),
        left_out: left_out.to_vec(),
        from_history: Vec::new(),
        versions: versions.clone(),
    })
}

fn get_at<'v>(root: &'v Value, path: &str) -> Option<&'v Value> {
    path.split('/').try_fold(root, |node, s| node.get(s))
}

/// The configuration as the reader reads it, and as it is hashed.
pub(super) fn project_mounts(ctx: &Ctx<'_>, mounts: BTreeMap<String, Value>, refused: &mut Vec<Resolution>) -> (Value, Value) {
    let mut hashed = Map::new();
    for path in &ctx.roots {
        insert_at(&mut hashed, path, Value::Object(Map::new()));
    }
    for (path, v) in &mounts {
        insert_at(&mut hashed, path, v.clone());
    }
    let Some(compiled) = ctx.compiled else {
        return (Value::Object(hashed.clone()), Value::Object(hashed));
    };
    // A narrowing mount this reader does not know, with something in it, puts the whole configuration on
    // the restrictive side: every part of the reader's schema at its mount's most restrictive value.
    let unknown_narrowing = ctx.form.mounts.iter().find(|m| {
        compiled.mount(&m.path).is_none()
            && !m.secret
            && matches!(ctx.pols.get(&m.path, &[]), Polarity::Narrow | Polarity::Mixed)
            && mounts.get(&m.path).is_some_and(|v| !is_empty_value(v) && v != &m.empty)
    });
    // A narrowing mount this reader does not know, with something in it, is one this reader refuses the
    // state for: its configuration would allow more than the writers meant.
    if let Some(m) = unknown_narrowing {
        refused.push(Resolution {
            at: m.path.clone(),
            reason: "a narrowing mount this reader's schema lacks is set: newer code is needed".into(),
        });
    }
    let mut value = Map::new();
    for path in &ctx.roots {
        insert_at(&mut value, path, Value::Object(Map::new()));
    }
    for cmount in &compiled.mounts {
        let v = match mounts.get(&cmount.path) {
            Some(v) => v.clone(),
            None if cmount.kind == MountKind::Map => Value::Object(Map::new()),
            None if cmount.field.required => {
                refused.push(Resolution {
                    at: cmount.path.clone(),
                    reason: "this reader's schema requires a mount the stored one lacks".into(),
                });
                cmount.empty.clone()
            }
            None => cmount.empty.clone(),
        };
        insert_at(&mut value, &cmount.path, v);
    }
    let mut hashed_reader = value.clone();
    for m in ctx.form.mounts.iter().filter(|m| m.secret) {
        if let Some(v) = mounts.get(&m.path) {
            insert_at(&mut hashed_reader, &m.path, v.clone());
        }
    }
    let _ = hashed;
    (Value::Object(value), Value::Object(hashed_reader))
}

pub(super) fn insert_at(root: &mut Map<String, Value>, path: &str, value: Value) {
    let segments: Vec<&str> = path.split('/').collect();
    let mut node = root;
    for s in &segments[..segments.len() - 1] {
        node = node
            .entry(s.to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("mounts are disjoint, so a mount's parent is an object");
    }
    node.insert(segments[segments.len() - 1].to_string(), value);
}
