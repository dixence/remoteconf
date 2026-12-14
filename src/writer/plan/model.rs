// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A plan's writes, each with its phase, and the digest an apply checks it against.

use crate::form::{Problem, ReaderForm, Type};
use crate::location::Location;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// The schema the writer pushes before every other write, when it holds the schema's role.
    Schema,
    Narrow,
    Mixed,
    Widen,
    /// Writes that leave the configuration as it is: a compaction's fold of entry objects into a pack.
    Fold,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Phase::Schema => "schema",
            Phase::Narrow => "narrow",
            Phase::Mixed => "mixed",
            Phase::Widen => "widen",
            Phase::Fold => "fold",
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// A part or a base, by a write on the ETag the plan read, or a create when it read none.
    Put(Vec<u8>),
    /// A pack under `blobs/`, created if absent: its name fixes its bytes.
    Pack(Vec<u8>),
    /// A removal: a delete once the object is older than [`DELETE_AGE`](crate::collect::DELETE_AGE), else a tombstone on its ETag.
    Delete,
    /// An object the packs hold the same as it does, deleted once older than [`DELETE_AGE`](crate::collect::DELETE_AGE) and left
    /// for a later apply before.
    Drop,
    /// The reader form pushed as the schema, once every stored part validates under it.
    Schema(Box<ReaderForm>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Write {
    pub phase: Phase,
    /// The key under the root: `conf/...` or `blobs/...`.
    pub key: String,
    pub op: Op,
    pub what: String,
}

#[derive(Debug)]
pub struct Plan {
    pub writes: Vec<Write>,
    /// Each key of `conf/` the plan writes, with the ETag it read, none when absent.
    pub etags: BTreeMap<String, Option<String>>,
    pub warnings: Vec<Problem>,
    /// The ETag of the schema the plan read, none when `conf/` held none.
    pub schema_etag: Option<String>,
    pub form: ReaderForm,
    pub location: Location,
    /// Packed mounts whose packs the apply collects once its writes are done.
    pub compacted: Vec<String>,
}

impl Plan {
    /// What the plan writes and warns of, as its operator reads it.
    pub fn summary(&self) -> Value {
        let writes: Vec<Value> =
            self.writes.iter().map(|w| serde_json::json!({"phase": w.phase.to_string(), "key": w.key, "what": w.what})).collect();
        let warnings: Vec<String> = self.warnings.iter().map(ToString::to_string).collect();
        serde_json::json!({"writes": writes, "warnings": warnings})
    }

    /// The hash of the summary and of what each write puts, so that an apply can refuse a plan other than
    /// the one its operator read.
    pub fn digest(&self) -> String {
        // A pack is named by the sha256 of its bytes, its secrets' ciphertext included: the digest names it by its
        // content without that ciphertext, in its key and in the base that lists it.
        let renamed: Vec<(String, String)> = self
            .writes
            .iter()
            .filter_map(|w| match &w.op {
                Op::Pack(bytes) => {
                    let (path, name) = w.key.strip_prefix(&self.location.blobs())?.rsplit_once('/')?;
                    let field = &self.form.mount(path)?.field;
                    let entries =
                        serde_json::from_slice(bytes).map_or(Value::Null, |v| stable(&Type::Map { values: Box::new(field.clone()) }, v));
                    Some((name.to_string(), crate::canon::hash(&entries)))
                }
                _ => None,
            })
            .collect();
        let rename = |text: &str| renamed.iter().fold(text.to_string(), |t, (name, stable)| t.replace(name, stable));
        let puts: Vec<Value> = self
            .writes
            .iter()
            .map(|w| match &w.op {
                Op::Put(bytes) => {
                    let field = w.key.strip_prefix(&self.location.conf()).and_then(|k| self.form.mount_of_key(k)).map(|(m, _)| &m.field.ty);
                    crate::part::Envelope::parse(bytes).map_or(Value::Null, |e| {
                        let value = match field {
                            Some(ty) => stable(ty, e.value),
                            None => e.value,
                        };
                        Value::String(rename(&value.to_string()))
                    })
                }
                Op::Pack(_) => Value::Null,
                Op::Delete | Op::Drop => Value::Null,
                Op::Schema(form) => Value::String(form.name()),
            })
            .collect();
        let summary = rename(&self.summary().to_string());
        crate::canon::hash(&serde_json::json!({"summary": summary, "puts": puts}))
    }
}

/// A value without the ciphertext of its sealed secrets: sealing again draws a new one for the same
/// plaintext, which the secret's HMAC and recipients still name.
fn stable(ty: &Type, value: Value) -> Value {
    match (ty, value) {
        (Type::Secret, Value::Object(mut map)) => {
            map.remove("age");
            Value::Object(map)
        }
        (Type::Object { fields }, Value::Object(map)) => Value::Object(
            map.into_iter()
                .map(|(k, v)| match fields.get(&k) {
                    Some(f) => (k, stable(&f.ty, v)),
                    None => (k, v),
                })
                .collect(),
        ),
        (Type::Map { values }, Value::Object(map)) => Value::Object(map.into_iter().map(|(k, v)| (k, stable(&values.ty, v))).collect()),
        (Type::List { items }, Value::Array(list)) => Value::Array(list.into_iter().map(|v| stable(items, v)).collect()),
        (_, other) => other,
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "plan ({} writes)", self.writes.len())?;
        for (i, w) in self.writes.iter().enumerate() {
            writeln!(f, "  {:>3} {:<6} {}  {}", i + 1, w.phase.to_string(), w.key, w.what)?;
        }
        for p in &self.warnings {
            writeln!(f, "warning {p}")?;
        }
        Ok(())
    }
}
