// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! What a part's object holds: its value and a nonce drawn for the write, or, for a part deleted while
//! a reader's collection may still span its write, a tombstone that reads as absent.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub value: Value,
    pub nonce: String,
}

impl Envelope {
    pub fn new(value: Value) -> Self {
        Self { value, nonce: nonce() }
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("an envelope serialises")
    }
}

/// A part deleted while too young to be deleted: it reads as absent, and its own ETag shows the
/// deletion to a reader comparing two listings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    absent: bool,
    nonce: String,
}

impl Tombstone {
    pub fn to_bytes() -> Vec<u8> {
        serde_json::to_vec(&Tombstone { absent: true, nonce: nonce() }).expect("a tombstone serialises")
    }

    pub fn is(bytes: &[u8]) -> bool {
        serde_json::from_slice::<Tombstone>(bytes).is_ok_and(|t| t.absent)
    }
}

/// 128 random bits, hex.
pub fn nonce() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the platform gives randomness");
    hex::encode(bytes)
}
