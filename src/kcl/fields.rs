// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A KCL attribute's type as a field of the reader form: its type, polarity and order.

use super::generate::*;
use super::info::*;
use super::*;

pub(super) fn contains_secret(ty: &Type) -> bool {
    match ty {
        Type::Secret => true,
        Type::List { items } => contains_secret(items),
        Type::Map { values } => contains_secret(&values.ty),
        Type::Object { fields } => fields.values().any(|f| contains_secret(&f.ty)),
        _ => false,
    }
}

pub(super) fn object(schema: &KclType, path: &str, problems: &mut Problems) -> Type {
    let mut fields = BTreeMap::new();
    for (name, attr) in &schema.properties {
        let at = format!("{path}.{name}");
        if let Some(f) = field(attr, schema.required.contains(name), &at, problems) {
            fields.insert(name.clone(), f);
        }
    }
    Type::Object { fields }
}

pub(super) fn field(attr: &KclType, required: bool, at: &str, problems: &mut Problems) -> Option<Field> {
    let info = keywords(attr, at, &FIELD_KEYWORDS, problems)?;
    field_with(attr, info, required, at, problems)
}

/// A field of type `t`, from the keywords of a field left in `info`.
pub(super) fn field_with(
    t: &KclType,
    mut info: BTreeMap<String, Value>,
    required: bool,
    at: &str,
    problems: &mut Problems,
) -> Option<Field> {
    let before = problems.len();
    let polarity_kw = |info: &mut BTreeMap<String, Value>, key: &str, problems: &mut Problems| -> Option<Polarity> {
        let v = info.remove(key)?;
        let p = polarity_of(&v);
        if p.is_none() {
            problems.push(Problem::new(at, format!("@info {key}={v}: widen, narrow, neutral or mixed")));
        }
        p
    };
    let order_kw = |info: &mut BTreeMap<String, Value>, key: &str, problems: &mut Problems| -> Option<Order> {
        let v = info.remove(key)?;
        let o = order_of(&v);
        if o.is_none() {
            problems.push(Problem::new(at, format!("@info {key}={v}: ascending, descending or a list of values")));
        }
        o
    };
    let polarity = polarity_kw(&mut info, "polarity", problems).unwrap_or(Polarity::Neutral);
    let order = order_kw(&mut info, "order", problems);
    let values_polarity = polarity_kw(&mut info, "values_polarity", problems);
    let values_order = order_kw(&mut info, "values_order", problems);
    let mut target = match info.remove("ref") {
        None => None,
        Some(Value::String(t)) => Some(t),
        Some(other) => {
            problems.push(Problem::new(at, format!("@info ref={other}: a mount path")));
            None
        }
    };
    debug_assert!(info.is_empty(), "the caller allows only the keywords read here and its own");
    if problems.len() > before {
        return None;
    }
    let mut values = Some((values_polarity, values_order));
    let ty = type_of(t, &mut target, &mut values, at, problems)?;
    if let Some(target) = target {
        problems.push(Problem::new(at, format!("ref={target} is for a str or a list of them")));
    }
    if values.is_some_and(|(p, o)| p.is_some() || o.is_some()) {
        problems.push(Problem::new(at, "values_polarity and values_order are for a map"));
    }
    let polarity = if ty == Type::Secret { Polarity::Neutral } else { polarity };
    Some(Field { ty, required, polarity, order })
}

pub(super) fn polarity_of(value: &Value) -> Option<Polarity> {
    match value.as_str()? {
        "widen" => Some(Polarity::Widen),
        "narrow" => Some(Polarity::Narrow),
        "neutral" => Some(Polarity::Neutral),
        "mixed" => Some(Polarity::Mixed),
        _ => None,
    }
}

pub(super) fn order_of(value: &Value) -> Option<Order> {
    match value {
        Value::String(s) if s == "ascending" => Some(Order::Ascending),
        Value::String(s) if s == "descending" => Some(Order::Descending),
        Value::Array(values) => Some(Order::Values(values.clone())),
        _ => None,
    }
}

/// `target` and `values` are taken by the first string and the first map they reach.
pub(super) fn type_of(
    t: &KclType,
    target: &mut Option<String>,
    values: &mut Option<(Option<Polarity>, Option<Order>)>,
    at: &str,
    problems: &mut Problems,
) -> Option<Type> {
    let ty = match t.r#type.as_str() {
        "str" => match target.take() {
            Some(target) => Type::Ref { target },
            None => Type::String,
        },
        "int" => Type::Int,
        "float" => Type::Float,
        "bool" => Type::Bool,
        "list" | "dict" if t.item.is_none() => {
            problems.push(Problem::new(at, format!("kcl gave a {} with no item type", t.r#type)));
            return None;
        }
        "list" => {
            let item = t.item.as_deref()?;
            // A reference is a str or a list of them: a list of lists keeps its `ref`, which is then refused.
            let mut inner = if item.r#type == "str" { target.take() } else { None };
            Type::List { items: Box::new(type_of(item, &mut inner, values, at, problems)?) }
        }
        "dict" => {
            if t.key.as_deref().is_none_or(|k| k.r#type != "str") {
                problems.push(Problem::new(at, "a map's keys are str"));
                return None;
            }
            let (polarity, order) = values.take().unwrap_or_default();
            let ty = type_of(t.item.as_deref()?, &mut None, &mut None, at, problems)?;
            let polarity = if ty == Type::Secret { Polarity::Neutral } else { polarity.unwrap_or(Polarity::Neutral) };
            // KCL takes None for a value of any type.
            Type::Map { values: Box::new(Field { ty, required: false, polarity, order }) }
        }
        "union" => {
            let literals: Option<Vec<String>> = t.union_types.iter().map(|u| string_literal(&u.r#type)).collect();
            match literals {
                Some(values) => Type::Enum { values },
                None => {
                    problems.push(Problem::new(at, "a union is of string literals, an enum"));
                    return None;
                }
            }
        }
        "schema" if t.pkg_path == MAIN_PKG && t.schema_name == SECRET => Type::Secret,
        "schema" => object(t, at, problems),
        other => match string_literal(other) {
            Some(value) => Type::Enum { values: vec![value] },
            None => {
                problems.push(Problem::new(at, format!("type {other} has no reader form")));
                return None;
            }
        },
    };
    Some(ty)
}

/// kcl names a string literal type `str(<value>)`.
pub(super) fn string_literal(ty: &str) -> Option<String> {
    ty.strip_prefix("str(")?.strip_suffix(')').map(str::to_string)
}
