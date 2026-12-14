// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::{Field, Polarity, ReaderForm, Type};
use std::collections::BTreeMap;

/// A field's place: its mount, then field names, `*` for a list item or a map value.
pub type FieldPath = (String, Vec<String>);

/// The effective polarity of each field of a form.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Polarities {
    map: BTreeMap<FieldPath, Polarity>,
}

impl Polarities {
    pub fn get(&self, mount: &str, path: &[String]) -> Polarity {
        self.map.get(&(mount.to_string(), path.to_vec())).copied().unwrap_or(Polarity::Mixed)
    }

    pub(super) fn derive(form: &ReaderForm) -> Self {
        // A map mount's fields take their sign from every reference that names the mount; a mount no
        // reference names keeps its declared signs. Reference cycles resolve to mixed.
        let mut out = Polarities::default();
        let mut stack = Vec::new();
        for mount in &form.mounts {
            let outer = Self::mount_sign(form, &mount.path, &mut stack);
            Self::walk(&mount.path, &mount.field, Vec::new(), outer, &mut out);
        }
        out
    }

    /// The sign a referenced mount's own declared polarities are multiplied by.
    fn mount_sign(form: &ReaderForm, target: &str, stack: &mut Vec<String>) -> Polarity {
        if stack.iter().any(|s| s == target) {
            return Polarity::Mixed;
        }
        let mut referrers = Vec::new();
        for mount in &form.mounts {
            collect_refs(&mount.field, &mut Vec::new(), &mount.path, target, Polarity::Widen, &mut referrers);
        }
        if referrers.is_empty() {
            return Polarity::Widen;
        }
        stack.push(target.to_string());
        let mut sign: Option<Polarity> = None;
        for (mount, declared) in referrers {
            let outer = Self::mount_sign(form, &mount, stack);
            let s = outer.through(declared);
            sign = Some(match sign {
                None => s,
                Some(prev) => {
                    if prev == Polarity::Neutral {
                        s
                    } else if s == Polarity::Neutral {
                        prev
                    } else if prev == s {
                        s
                    } else {
                        Polarity::Mixed
                    }
                }
            });
        }
        stack.pop();
        sign.unwrap_or(Polarity::Widen)
    }

    /// A field's declared polarity is relative to the field around it: a team added to a deny makes the
    /// deny larger, which narrows.
    fn walk(mount: &str, field: &Field, path: Vec<String>, around: Polarity, out: &mut Polarities) {
        let sign = around.through(field.polarity);
        out.map.insert((mount.to_string(), path.clone()), sign);
        let inner = inner_around(field, around, sign);
        match &field.ty {
            Type::Map { values } => {
                let mut p = path.clone();
                p.push("*".into());
                Self::walk(mount, values, p, inner, out);
            }
            Type::Object { fields } => {
                for (name, f) in fields {
                    let mut p = path.clone();
                    p.push(name.clone());
                    Self::walk(mount, f, p, inner, out);
                }
            }
            _ => {}
        }
    }
}

/// The sign a container's fields are multiplied by: a container that states nothing passes its own
/// surroundings through, so a polarity stated inside it keeps its sign.
fn inner_around(field: &Field, around: Polarity, sign: Polarity) -> Polarity {
    if field.polarity == Polarity::Neutral { around } else { sign }
}

/// The declared polarity of each reference to `target` in a mount, with the polarities of the fields around it.
fn collect_refs(field: &Field, path: &mut Vec<String>, mount: &str, target: &str, around: Polarity, out: &mut Vec<(String, Polarity)>) {
    let sign = around.through(field.polarity);
    let inner = inner_around(field, around, sign);
    match &field.ty {
        Type::Ref { target: t } if t == target => out.push((mount.to_string(), sign)),
        Type::List { items } => {
            if let Type::Ref { target: t } = items.as_ref()
                && t == target
            {
                out.push((mount.to_string(), sign));
            }
        }
        Type::Map { values } => collect_refs(values, path, mount, target, inner, out),
        Type::Object { fields } => {
            for (name, f) in fields {
                path.push(name.clone());
                collect_refs(f, path, mount, target, inner, out);
                path.pop();
            }
        }
        _ => {}
    }
}
