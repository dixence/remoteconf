// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The lease that makes one apply at a time for one writer.

use super::{WriteError, WriterOptions};
use crate::rt;
use crate::store::{Get, Put, Store, StoreError};
use serde_json::{Value, json};

pub struct Lease {
    key: String,
    etag: String,
    holder: String,
    expires_ms: u64,
    ttl_ms: u64,
    /// The store's last-modified time of the lease's last write: a time the store has passed.
    stamped_ms: u64,
}

/// The store's last-modified time of `key`, read just after writing it.
async fn stamp<S: Store + ?Sized>(store: &S, key: &str) -> Result<u64, WriteError> {
    Ok(store.get(key, Get::Current).await?.last_modified_ms)
}

impl Lease {
    pub async fn acquire<S: Store + ?Sized>(store: &S, options: &WriterOptions) -> Result<Self, WriteError> {
        let key = format!("{}{}.json", options.location.leases(), options.name);
        let holder = crate::part::nonce();
        let ttl_ms = options.lease_ttl.as_millis() as u64;
        let body = |expires: u64| serde_json::to_vec(&json!({"holder": holder, "expires_ms": expires})).expect("json");
        // A lease released or deleted between the create and the get is tried again once.
        for _ in 0..2 {
            let expires_ms = rt::wall_ms() + ttl_ms;
            match store.put(&key, body(expires_ms), Put::IfAbsent).await {
                Ok(etag) => {
                    let stamped_ms = stamp(store, &key).await?;
                    return Ok(Self { key, etag, holder, expires_ms, ttl_ms, stamped_ms });
                }
                Err(StoreError::PreconditionFailed) => {}
                Err(e) => return Err(e.into()),
            }
            let current = match store.get(&key, Get::Current).await {
                Ok(c) => c,
                Err(StoreError::NotFound) => continue,
                Err(e) => return Err(e.into()),
            };
            let held: Value = serde_json::from_slice(&current.body).map_err(|e| WriteError::Other(format!("{key}: {e}")))?;
            let until = held.get("expires_ms").and_then(Value::as_u64).ok_or_else(|| WriteError::Other(format!("{key}: no expires_ms")))?;
            if until > rt::wall_ms() {
                return Err(WriteError::Busy(until));
            }
            let etag = store.put(&key, body(expires_ms), Put::IfMatch(current.etag)).await.map_err(|e| match e {
                StoreError::PreconditionFailed => WriteError::Busy(until),
                e => e.into(),
            })?;
            let stamped_ms = stamp(store, &key).await?;
            return Ok(Self { key, etag, holder, expires_ms, ttl_ms, stamped_ms });
        }
        Err(WriteError::Other(format!("{key}: the lease kept disappearing")))
    }

    /// Renews the lease once half of it is spent; an apply stops when it cannot.
    pub async fn renew<S: Store + ?Sized>(&mut self, store: &S) -> Result<(), WriteError> {
        let now = rt::wall_ms();
        if now + self.ttl_ms / 2 < self.expires_ms {
            return Ok(());
        }
        if now >= self.expires_ms {
            return Err(WriteError::LeaseLost("it expired before it was renewed".into()));
        }
        let expires_ms = now + self.ttl_ms;
        let body = serde_json::to_vec(&json!({"holder": self.holder, "expires_ms": expires_ms})).expect("json");
        match store.put(&self.key, body, Put::IfMatch(self.etag.clone())).await {
            Ok(etag) => {
                self.etag = etag;
                self.expires_ms = expires_ms;
                self.stamped_ms = stamp(store, &self.key).await?;
                Ok(())
            }
            Err(e) => Err(WriteError::LeaseLost(e.to_string())),
        }
    }

    /// A time the store has passed, by its own clock: an object's age measured from it is at most its
    /// real age, so a delete it allows is one a later time allows too.
    pub fn store_now_ms(&self) -> u64 {
        self.stamped_ms
    }

    /// Ends the lease by a conditional write of an expired one, so a runner that took it over keeps it.
    pub async fn release<S: Store + ?Sized>(self, store: &S) {
        let body = serde_json::to_vec(&json!({"holder": self.holder, "expires_ms": 0})).expect("json");
        let _ = store.put(&self.key, body, Put::IfMatch(self.etag)).await;
    }
}
