// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Reading one state of `conf/`: a page, the objects it names on their ETags, and the same page again.

use crate::canon::sha256_hex;
use crate::form::SCHEMA_KEY;
use crate::part::Tombstone;
use crate::store::{Entry, Get, Page, Store, StoreError};
use futures::stream::{self, StreamExt, TryStreamExt};
use std::collections::BTreeMap;
use std::time::Duration;

/// Gets in flight at once while collecting.
const CONCURRENT_GETS: usize = 32;

/// Collections tried before a read or a plan gives up on a store that keeps changing.
pub const COLLECT_ATTEMPTS: u32 = 8;

/// The longest a reader's collection runs: one that runs longer is abandoned and begun again.
pub const COLLECT_BOUND: Duration = Duration::from_secs(60);

/// The age, in the store's time, below which a writer does not delete an object of `conf/`: five times
/// a reader's longest collection, so no collection still running spans both its write and its delete,
/// with a margin for the store's clock and the reader's running at different rates.
pub const DELETE_AGE: Duration = Duration::from_secs(300);

/// One object of a collected state, keyed by its key under `conf/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub etag: String,
    pub body: Vec<u8>,
    /// The store's id of the version got, none from a store that names none.
    pub version_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collected {
    /// Keys relative to `conf/`, `_schema.json` included, tombstones left out.
    pub objects: BTreeMap<String, Fetched>,
    /// Parts deleted by a tombstone, which read as absent: the listing names them, and a writer writes
    /// over them on their ETag.
    pub tombstones: BTreeMap<String, Fetched>,
    /// The sha256 of the page's keys and ETags.
    pub state: String,
    pub listing_etag: Option<String>,
    /// The earliest time a proxy's mark on either listing names: the state is no confirmation of the
    /// store past it ([`crate::store::Page::stale_confirmed_ms`]).
    pub stale_confirmed_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    State(Collected),
    /// A page with no `_schema.json`, or truncated: no confirmation of the store.
    Unconfirmed {
        reason: &'static str,
        listing_etag: Option<String>,
    },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CollectError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the store changed under {attempts} collections in a row")]
    Unsettled { attempts: u32 },
}

/// The name of a state: keys and ETags, one per line, hashed.
pub fn state_name(entries: &[Entry], prefix: &str) -> String {
    let mut text = String::new();
    for entry in entries {
        text.push_str(entry.key.strip_prefix(prefix).unwrap_or(&entry.key));
        text.push('\n');
        text.push_str(&entry.etag);
        text.push('\n');
    }
    sha256_hex(text.as_bytes())
}

fn same_page(a: &Page, b: &Page) -> bool {
    a.truncated == b.truncated
        && a.entries.len() == b.entries.len()
        && a.entries.iter().zip(&b.entries).all(|(x, y)| x.key == y.key && x.etag == y.etag)
}

/// Collects one state of `conf/`. `known` holds objects already fetched, reused when their ETag is listed
/// again: every write draws its own ETag, so an object with a known ETag has known bytes.
pub async fn collect<S: Store + ?Sized>(
    store: &S,
    conf: &str,
    known: &BTreeMap<String, Fetched>,
    attempts: u32,
) -> Result<Outcome, CollectError> {
    for _ in 0..attempts {
        let started = crate::rt::monotonic();
        let first = store.list(conf, None).await?;
        if first.truncated {
            return Ok(Outcome::Unconfirmed { reason: "the page of conf/ is truncated", listing_etag: first.listing_etag });
        }
        let schema_key = format!("{conf}{SCHEMA_KEY}");
        if !first.entries.iter().any(|e| e.key == schema_key) {
            return Ok(Outcome::Unconfirmed { reason: "conf/ holds no _schema.json", listing_etag: first.listing_etag });
        }
        let fetched: Result<Vec<Option<(String, Fetched)>>, StoreError> = stream::iter(first.entries.iter().cloned())
            .map(|entry| async move {
                let rel = entry.key.strip_prefix(conf).unwrap_or(&entry.key).to_string();
                if let Some(k) = known.get(&rel)
                    && k.etag == entry.etag
                {
                    return Ok(Some((rel, k.clone())));
                }
                match store.get(&entry.key, Get::IfMatch(entry.etag.clone())).await {
                    Ok(object) => Ok(Some((rel, Fetched { etag: object.etag, body: object.body, version_id: object.version_id }))),
                    // A write landed between the listing and the get: list again.
                    Err(StoreError::PreconditionFailed | StoreError::NotFound) => Ok(None),
                    Err(e) => Err(e),
                }
            })
            .buffered(CONCURRENT_GETS)
            .try_collect()
            .await;
        let fetched = fetched?;
        if fetched.iter().any(Option::is_none) {
            continue;
        }
        let second = store.list(conf, None).await?;
        if !same_page(&first, &second) {
            continue;
        }
        if crate::rt::monotonic().saturating_sub(started) > COLLECT_BOUND {
            continue;
        }
        let state = state_name(&first.entries, conf);
        let (tombstones, objects) = fetched.into_iter().flatten().partition(|(_, f)| Tombstone::is(&f.body));
        let stale_confirmed_ms = match (first.stale_confirmed_ms, second.stale_confirmed_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        return Ok(Outcome::State(Collected {
            objects,
            tombstones,
            state,
            listing_etag: second.listing_etag.or(first.listing_etag),
            stale_confirmed_ms,
        }));
    }
    Err(CollectError::Unsettled { attempts })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Put;
    use crate::store::memory::MemoryStore;

    async fn put(store: &MemoryStore, key: &str, body: &str) {
        store.put(key, body.as_bytes().to_vec(), Put::Any).await.unwrap();
    }

    #[tokio::test]
    async fn a_conf_without_schema_is_unconfirmed() {
        let store = MemoryStore::new();
        put(&store, "app/conf/a.json", "{}").await;
        let out = collect(&store, "app/conf/", &BTreeMap::new(), 3).await.unwrap();
        assert!(matches!(out, Outcome::Unconfirmed { reason, .. } if reason.contains("_schema")));
    }

    #[tokio::test]
    async fn a_truncated_page_is_unconfirmed() {
        let store = MemoryStore::new().with_page_size(2);
        for k in ["_schema.json", "a.json", "b.json"] {
            put(&store, &format!("app/conf/{k}"), "{}").await;
        }
        let out = collect(&store, "app/conf/", &BTreeMap::new(), 3).await.unwrap();
        assert!(matches!(out, Outcome::Unconfirmed { reason, .. } if reason.contains("truncated")));
    }

    #[tokio::test]
    async fn collects_one_state_and_names_it() {
        let store = MemoryStore::new();
        put(&store, "app/conf/_schema.json", "s").await;
        put(&store, "app/conf/a.json", "1").await;
        let Outcome::State(c) = collect(&store, "app/conf/", &BTreeMap::new(), 3).await.unwrap() else { panic!() };
        assert_eq!(c.objects.len(), 2);
        assert_eq!(c.objects["a.json"].body, b"1");
        let again = collect(&store, "app/conf/", &c.objects, 3).await.unwrap();
        assert_eq!(again, Outcome::State(c.clone()));
        put(&store, "app/conf/a.json", "2").await;
        let Outcome::State(d) = collect(&store, "app/conf/", &c.objects, 3).await.unwrap() else { panic!() };
        assert_ne!(d.state, c.state);
        assert_eq!(d.objects["a.json"].body, b"2");
    }
}
