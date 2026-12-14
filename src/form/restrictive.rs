// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A mount's most restrictive value: what a part that cannot be read resolves as.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a part that cannot be read resolves as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restrictive {
    /// The reader refuses the state and keeps running the configuration it runs.
    KeepLast,
    /// The reader leaves the part out and names it to its program, which refuses what it governs.
    Program,
    /// A form that states an object of the mount's type as its most restrictive value, one its programs
    /// refuse so their readers keep what they run: it reads as keep_last, and serialises back as it was,
    /// so the form's name and the hash of a copy or a seed that holds it stay the ones its writer computed.
    Before(serde_json::Map<String, Value>),
}

impl Serialize for Restrictive {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Restrictive::KeepLast => serializer.serialize_str("keep_last"),
            Restrictive::Program => serializer.serialize_str("program"),
            Restrictive::Before(before) => before.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Restrictive {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(s) if s == "keep_last" => Ok(Restrictive::KeepLast),
            Value::String(s) if s == "program" => Ok(Restrictive::Program),
            Value::Object(before) => Ok(Restrictive::Before(before)),
            other => Err(serde::de::Error::custom(format!("no such most restrictive value: {other}"))),
        }
    }
}
