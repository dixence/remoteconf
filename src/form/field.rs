// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A field of a reader form: its type, whether it is required, its polarity and its order.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    #[serde(rename = "type")]
    pub ty: Type,
    #[serde(default)]
    pub required: bool,
    pub polarity: Polarity,
    /// The order a scalar's values widen in; none means its values have no order.
    #[serde(default)]
    pub order: Option<Order>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Type {
    String,
    Int,
    Float,
    Bool,
    Secret,
    Enum {
        values: Vec<String>,
    },
    /// The name of an entry of the map mount at `target`.
    Ref {
        target: String,
    },
    /// A set: order carries no meaning, duplicates are refused.
    List {
        items: Box<Type>,
    },
    Map {
        values: Box<Field>,
    },
    Object {
        fields: BTreeMap<String, Field>,
    },
}

/// What adding to a field does to what the configuration allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Polarity {
    Widen,
    Narrow,
    Neutral,
    /// Derived only: a field reached by references of both signs.
    Mixed,
}

impl Polarity {
    /// The sign of a field reached through a reference of polarity `self`.
    pub fn through(self, inner: Polarity) -> Polarity {
        use Polarity::*;
        match (self, inner) {
            (Neutral, _) | (_, Neutral) => Neutral,
            (Mixed, _) | (_, Mixed) => Mixed,
            (Widen, x) => x,
            (Narrow, Widen) => Narrow,
            (Narrow, Narrow) => Widen,
        }
    }

    pub fn join(self, other: Polarity) -> Polarity {
        use Polarity::*;
        match (self, other) {
            (Neutral, x) | (x, Neutral) => x,
            (a, b) if a == b => a,
            _ => Mixed,
        }
    }

    pub fn flip(self) -> Polarity {
        match self {
            Polarity::Widen => Polarity::Narrow,
            Polarity::Narrow => Polarity::Widen,
            other => other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    /// A larger number widens.
    Ascending,
    /// A smaller number widens.
    Descending,
    /// The values listed, from the narrowest to the widest.
    Values(Vec<Value>),
}
