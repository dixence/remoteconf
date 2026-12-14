// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! What a change of a part does to what the configuration allows, by the polarity of each field it
//! touches, and the value both its old and its new value allow when one exists.

use crate::canon;
use crate::form::{Field, Order, Polarities, Polarity, Type};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Effect {
    pub narrows: bool,
    pub widens: bool,
    /// A change with no safe side: an unordered scalar of a field that widens or narrows, or a mixed field.
    pub unordered: bool,
}

impl Effect {
    pub fn none() -> Self {
        Self::default()
    }

    fn add(&mut self, p: Polarity) {
        match p {
            Polarity::Widen => self.widens = true,
            Polarity::Narrow => self.narrows = true,
            Polarity::Neutral => {}
            Polarity::Mixed => {
                self.widens = true;
                self.narrows = true;
                self.unordered = true;
            }
        }
    }

    fn merge(&mut self, o: Effect) {
        self.narrows |= o.narrows;
        self.widens |= o.widens;
        self.unordered |= o.unordered;
    }

    pub fn is_none(&self) -> bool {
        !self.narrows && !self.widens
    }
}

/// The effect of changing `old` into `new` in a field at `path` of `mount`. `None` is absent.
pub fn diff(field: &Field, old: Option<&Value>, new: Option<&Value>, pols: &Polarities, mount: &str, path: &mut Vec<String>) -> Effect {
    let mut e = Effect::none();
    let p = pols.get(mount, path);
    match (old, new) {
        (None, None) => {}
        (Some(a), Some(b)) if canon::to_vec(a) == canon::to_vec(b) => {}
        // A container that states no sign of its own adds or removes what its fields do.
        (None, Some(_)) | (Some(_), None) if p == Polarity::Neutral && matches!(field.ty, Type::Object { .. } | Type::Map { .. }) => {
            e.merge(inside(field, old, new, pols, mount, path))
        }
        (None, Some(_)) => e.add(p),
        (Some(_), None) => e.add(p.flip()),
        (Some(a), Some(b)) => match &field.ty {
            Type::Object { .. } | Type::Map { .. } => e.merge(inside(field, old, new, pols, mount, path)),
            Type::List { .. } => {
                let (sa, sb) = (set(a), set(b));
                if sb.difference(&sa).next().is_some() {
                    e.add(p);
                }
                if sa.difference(&sb).next().is_some() {
                    e.add(p.flip());
                }
            }
            Type::Secret => {}
            _ => match rank(field, a, b) {
                Some(std::cmp::Ordering::Less) => e.add(p),
                Some(std::cmp::Ordering::Greater) => e.add(p.flip()),
                Some(std::cmp::Ordering::Equal) => {}
                None => {
                    if p != Polarity::Neutral {
                        e.narrows = true;
                        e.widens = true;
                        e.unordered = true;
                    }
                }
            },
        },
    }
    e
}

/// The effect of an object's or a map's change, field by field or entry by entry, either side absent.
fn inside(field: &Field, old: Option<&Value>, new: Option<&Value>, pols: &Polarities, mount: &str, path: &mut Vec<String>) -> Effect {
    let mut e = Effect::none();
    match &field.ty {
        Type::Object { fields } => {
            for (name, f) in fields {
                path.push(name.clone());
                e.merge(diff(f, old.and_then(|a| a.get(name)), new.and_then(|b| b.get(name)), pols, mount, path));
                path.pop();
            }
        }
        Type::Map { values } => {
            let keys: BTreeSet<&String> =
                old.and_then(Value::as_object).into_iter().chain(new.and_then(Value::as_object)).flat_map(|m| m.keys()).collect();
            path.push("*".into());
            for k in keys {
                e.merge(diff(values, old.and_then(|a| a.get(k.as_str())), new.and_then(|b| b.get(k.as_str())), pols, mount, path));
            }
            path.pop();
        }
        _ => {}
    }
    e
}

fn set(v: &Value) -> BTreeSet<Vec<u8>> {
    v.as_array().into_iter().flatten().map(canon::to_vec).collect()
}

/// Whether `b` is wider than `a` (`Less` means a < b, so b widens), by the field's order.
fn rank(field: &Field, a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match &field.order {
        Some(Order::Ascending) => a.as_f64()?.partial_cmp(&b.as_f64()?),
        Some(Order::Descending) => b.as_f64()?.partial_cmp(&a.as_f64()?),
        Some(Order::Values(values)) => {
            let ia = values.iter().position(|v| v == a)?;
            let ib = values.iter().position(|v| v == b)?;
            Some(ia.cmp(&ib))
        }
        None => None,
    }
}

/// A value that allows no more than `old` and no more than `new`, when the field's polarities define one.
pub fn meet(
    field: &Field,
    old: Option<&Value>,
    new: Option<&Value>,
    pols: &Polarities,
    mount: &str,
    path: &mut Vec<String>,
) -> Option<Option<Value>> {
    let p = pols.get(mount, path);
    match (old, new) {
        (None, None) => Some(None),
        (Some(a), Some(b)) if canon::to_vec(a) == canon::to_vec(b) => Some(Some(a.clone())),
        (None, Some(v)) | (Some(v), None) => match p {
            // Present widens: absent is narrower. Present narrows: present is narrower.
            Polarity::Widen => Some(None),
            Polarity::Narrow => Some(Some(v.clone())),
            Polarity::Neutral if matches!(field.ty, Type::Object { .. } | Type::Map { .. }) => {
                let present = inside(field, None, Some(v), pols, mount, path);
                match (present.narrows, present.widens, present.unordered) {
                    (_, _, true) | (true, true, _) => None,
                    (false, true, false) => Some(None),
                    (true, false, false) => Some(Some(v.clone())),
                    (false, false, false) => Some(new.cloned()),
                }
            }
            Polarity::Neutral => Some(new.cloned()),
            Polarity::Mixed => None,
        },
        (Some(a), Some(b)) => match &field.ty {
            Type::Object { fields } => {
                let mut out = Map::new();
                for (name, f) in fields {
                    path.push(name.clone());
                    let m = meet(f, a.get(name), b.get(name), pols, mount, path);
                    path.pop();
                    if let Some(v) = m? {
                        out.insert(name.clone(), v);
                    }
                }
                Some(Some(Value::Object(out)))
            }
            Type::Map { values } => {
                let keys: BTreeSet<&String> = a.as_object().into_iter().chain(b.as_object()).flat_map(|m| m.keys()).collect();
                let mut out = Map::new();
                path.push("*".into());
                for k in keys {
                    let m = meet(values, a.get(k.as_str()), b.get(k.as_str()), pols, mount, path);
                    if let Some(v) = m.clone().flatten() {
                        out.insert(k.clone(), v);
                    }
                    if m.is_none() {
                        path.pop();
                        return None;
                    }
                }
                path.pop();
                Some(Some(Value::Object(out)))
            }
            Type::List { .. } => {
                let (aa, bb) = (a.as_array()?, b.as_array()?);
                let keep: Vec<Value> = match p {
                    Polarity::Widen => aa.iter().filter(|x| bb.contains(x)).cloned().collect(),
                    Polarity::Narrow => {
                        let mut u = aa.clone();
                        u.extend(bb.iter().filter(|x| !aa.contains(x)).cloned());
                        u
                    }
                    Polarity::Neutral => bb.clone(),
                    Polarity::Mixed => return None,
                };
                Some(Some(Value::Array(keep)))
            }
            Type::Secret => Some(Some(b.clone())),
            _ => match (p, rank(field, a, b)) {
                (Polarity::Neutral, _) => Some(Some(b.clone())),
                (Polarity::Widen, Some(o)) => Some(Some(if o.is_le() { a.clone() } else { b.clone() })),
                (Polarity::Narrow, Some(o)) => Some(Some(if o.is_le() { b.clone() } else { a.clone() })),
                _ => None,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::form::tests::access_form;
    use serde_json::json;

    fn grants() -> (Field, Polarities) {
        let form = access_form();
        (form.mount("grants").unwrap().field.clone(), form.polarities())
    }

    #[test]
    fn adding_an_action_to_a_grant_widens() {
        let (f, p) = grants();
        let e = diff(
            &f,
            Some(&json!({"teams": [], "actions": ["r"]})),
            Some(&json!({"teams": [], "actions": ["r", "w"]})),
            &p,
            "grants",
            &mut vec![],
        );
        assert_eq!(e, Effect { narrows: false, widens: true, unordered: false });
    }

    #[test]
    fn a_lower_ttl_narrows_by_its_order() {
        let (f, p) = grants();
        let e = diff(
            &f,
            Some(&json!({"teams": [], "actions": [], "max_ttl": 60})),
            Some(&json!({"teams": [], "actions": [], "max_ttl": 30})),
            &p,
            "grants",
            &mut vec![],
        );
        assert!(e.narrows && !e.widens);
    }

    #[test]
    fn a_swap_of_actions_has_a_meet() {
        let (f, p) = grants();
        let old = json!({"teams": ["a"], "actions": ["r", "w"]});
        let new = json!({"teams": ["a"], "actions": ["r", "x"]});
        let e = diff(&f, Some(&old), Some(&new), &p, "grants", &mut vec![]);
        assert!(e.narrows && e.widens && !e.unordered);
        let m = meet(&f, Some(&old), Some(&new), &p, "grants", &mut vec![]).unwrap().unwrap();
        assert_eq!(m, json!({"teams": ["a"], "actions": ["r"]}));
    }

    #[test]
    fn an_unordered_region_change_is_mixed() {
        let form = access_form();
        let f = form.mount("limits").unwrap().field.clone();
        let e = diff(
            &f,
            Some(&json!({"region": "eu", "rate": 1})),
            Some(&json!({"region": "us", "rate": 1})),
            &form.polarities(),
            "limits",
            &mut vec![],
        );
        assert!(e.unordered);
        assert!(
            meet(
                &f,
                Some(&json!({"region": "eu", "rate": 1})),
                Some(&json!({"region": "us", "rate": 1})),
                &form.polarities(),
                "limits",
                &mut vec![]
            )
            .is_none()
        );
    }

    #[test]
    fn a_team_member_change_is_mixed_through_grants_and_denies() {
        let form = access_form();
        let f = form.mount("teams").unwrap().field.clone();
        let e = diff(&f, Some(&json!({"members": []})), Some(&json!({"members": ["x"]})), &form.polarities(), "teams", &mut vec![]);
        assert!(e.unordered);
    }
}
