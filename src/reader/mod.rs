// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The reader: starts from the store, its local copy or its seed, follows the store, swaps whole
//! configurations, fails closed past its staleness bound, and acknowledges what it runs when asked to.

mod files;
mod follow;
mod kept;
mod start;
#[cfg(test)]
mod tests;

pub use files::LocalCopy;
pub use kept::{Kept, schema_bytes, seed_from_store};
pub use start::Follower;

use crate::collect::{COLLECT_ATTEMPTS, Fetched, Outcome, collect, state_name};
use crate::form::{MountKind, ReaderForm, SCHEMA_KEY};
use crate::location::{Location, Scheme};
use crate::resolve::{PackCache, Resolution, ResolveError, Resolved, Resolver, offline};
use crate::rt;
use crate::store::{Hold, MAX_HOLD, Put, Store, StoreError};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

/// How long a reader runs on a configuration it has not confirmed: with no bound unless the program
/// declares one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Staleness {
    Bound(Duration),
    #[default]
    Unbounded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Start at once on the local copy or the seed, and read the store after.
    Immediate,
    /// Wait for the store up to this long, then fall back on the copy or the seed.
    WaitForStore(Duration),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedAge {
    Any,
    AtMost(Duration),
}

/// A configuration the program ships or mounts: a local copy's bytes.
#[derive(Debug, Clone)]
pub struct Seed {
    pub bytes: Vec<u8>,
    pub max_age: SeedAge,
    /// How long a reader started from the seed runs without confirming the store.
    pub staleness: Staleness,
}

#[derive(Debug, Clone)]
pub struct Acks {
    pub group: String,
    /// The environment variable that holds the instance's name, such as `POD_NAME`.
    pub instance_env: String,
    pub interval: Duration,
    pub code_version: String,
}

/// Everything a reader needs, each declared by the program: no field has a default.
#[derive(Debug, Clone)]
pub struct ReaderOptions {
    pub location: Location,
    /// The listing interval on `s3://`; `h3://` holds its listings instead and takes none.
    pub interval: Option<Duration>,
    pub staleness: Staleness,
    pub backoff_cap: Duration,
    pub start: Start,
    /// Where the local copy lives, none for a reader that keeps none.
    pub copy: Option<LocalCopy>,
    pub seed: Option<Seed>,
    /// The environment variable that holds the age identity, for a reader whose schema has secret mounts.
    pub identity_env: Option<String>,
    pub acks: Option<Acks>,
    /// Whether the program tells its reader each configuration it takes or refuses
    /// ([`Reader::take`], [`Reader::refuse`]): the local copy then keeps only one it took.
    pub program_checks: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Store,
    Copy,
    Seed,
}

/// A configuration a reader runs, with what it was read from.
#[derive(Debug)]
pub struct Snapshot<T> {
    pub config: T,
    pub hash: String,
    pub state: String,
    pub schema: String,
    pub source: Source,
    pub restrictive: Vec<Resolution>,
    /// The parts of `program` mounts that cannot be read, left out of `config`: the program refuses
    /// what they govern.
    pub left_out: Vec<Resolution>,
    pub from_history: Vec<Resolution>,
    /// The store's version id of each part and base the configuration was read from, by its key under
    /// `conf/`.
    pub versions: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("{0}")]
    Options(String),
    #[error("no configuration to start on: {0}")]
    Nothing(String),
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[error("the store's state was last confirmed {since:?} ago, past the staleness bound {bound:?}")]
pub struct Stale {
    pub since: Duration,
    pub bound: Duration,
}

/// A configuration the program refused, with its reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub hash: String,
    pub reasons: Vec<String>,
}

/// A copy written, with the hash of the configuration it holds.
type HashedCopy = (String, Kept);

struct Shared<T> {
    current: RwLock<Option<Arc<Snapshot<T>>>>,
    /// The parts of the last state the reader refused, cleared once it runs a newer one.
    refused_state: Mutex<Vec<Resolution>>,
    /// The hash of the last configuration the program took, and the one it refused since.
    taken: Mutex<Option<String>>,
    refused_by_program: Mutex<Option<Refusal>>,
    /// The hashes of the configurations the program refused and has not taken since, the latest last.
    refused_hashes: Mutex<VecDeque<String>>,
    /// The monotonic time of the last confirmation, and the bound that applies to it.
    confirmed: Mutex<(Duration, Staleness)>,
    copy: Option<files::CopySink>,
    /// The configuration hash and the copy of the last copy written, and of the one before it.
    copies: Mutex<(Option<HashedCopy>, Option<HashedCopy>)>,
    /// Counts the configurations installed and the confirmations.
    #[cfg(feature = "native")]
    events: tokio::sync::watch::Sender<u64>,
}

impl<T> Shared<T> {
    fn new(staleness: Staleness, copy: Option<files::CopySink>) -> Self {
        Self {
            current: RwLock::new(None),
            refused_state: Mutex::new(Vec::new()),
            taken: Mutex::new(None),
            refused_by_program: Mutex::new(None),
            refused_hashes: Mutex::new(VecDeque::new()),
            confirmed: Mutex::new((rt::monotonic(), staleness)),
            copy,
            copies: Mutex::new((None, None)),
            #[cfg(feature = "native")]
            events: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Writes the copy of the configuration of `hash`, unless its program refused it or, where it checks
    /// what it runs, has not taken it.
    fn keep(&self, hash: &str, kept: Kept, program_checks: bool) {
        let Some(sink) = &self.copy else { return };
        let refused = self.refused(hash);
        let untaken = program_checks && self.taken.lock().unwrap().as_deref() != Some(hash);
        if refused || untaken {
            return;
        }
        sink.write(&kept);
        let mut copies = self.copies.lock().unwrap();
        if copies.0.as_ref().is_some_and(|(h, _)| h != hash) {
            copies.1 = copies.0.take();
        }
        copies.0 = Some((hash.to_string(), kept));
    }

    /// Whether the program refused the configuration of `hash` and has not taken it since.
    fn refused(&self, hash: &str) -> bool {
        self.refused_hashes.lock().unwrap().iter().any(|h| h == hash)
    }

    /// Puts back the copy written before the last one when the program refuses the configuration the last
    /// one holds, and removes it when there is none before it.
    fn unkeep(&self, hash: &str) {
        let Some(sink) = &self.copy else { return };
        let mut copies = self.copies.lock().unwrap();
        if copies.0.as_ref().is_none_or(|(h, _)| h != hash) {
            return;
        }
        #[cfg(feature = "kubernetes")]
        if let Some((_, refused)) = &copies.0 {
            files::CopySink::withdraw(sink, refused);
        }
        match copies.1.take() {
            Some(before) => {
                sink.give_back(&before.1);
                copies.0 = Some(before);
            }
            None => {
                sink.remove();
                copies.0 = None;
            }
        }
    }

    fn changed(&self) {
        #[cfg(feature = "native")]
        self.events.send_modify(|n| *n += 1);
    }
}

/// The program's handle on its configuration. Cloning shares it.
pub struct Reader<T> {
    shared: Arc<Shared<T>>,
}

impl<T> Clone for Reader<T> {
    fn clone(&self) -> Self {
        Self { shared: self.shared.clone() }
    }
}

impl<T> Reader<T> {
    /// The configuration the reader runs, or an error once it is stale.
    pub fn get(&self) -> Result<Arc<Snapshot<T>>, Stale> {
        let (at, staleness) = *self.shared.confirmed.lock().unwrap();
        if let Staleness::Bound(bound) = staleness {
            let since = rt::monotonic().saturating_sub(at);
            if since > bound {
                return Err(Stale { since, bound });
            }
        }
        Ok(self.shared.current.read().unwrap().clone().expect("a reader exists once it has a configuration"))
    }

    /// The program takes the configuration of `hash` its reader handed it: where its reader's options say
    /// the program checks what it is handed, the local copy keeps only a configuration it took.
    pub fn take(&self, hash: &str) {
        *self.shared.taken.lock().unwrap() = Some(hash.to_string());
        let mut refused = self.shared.refused_by_program.lock().unwrap();
        if refused.as_ref().is_some_and(|r| r.hash == hash) {
            *refused = None;
        }
        self.shared.refused_hashes.lock().unwrap().retain(|h| h != hash);
    }

    /// The program refuses the configuration of `hash` its reader handed it, with its reasons, which the
    /// reader acknowledges.
    pub fn refuse(&self, hash: &str, reasons: Vec<String>) {
        tracing::warn!(hash, reasons = ?reasons, "the program refused the configuration");
        *self.shared.refused_by_program.lock().unwrap() = Some(Refusal { hash: hash.to_string(), reasons });
        {
            let mut refused = self.shared.refused_hashes.lock().unwrap();
            refused.retain(|h| h != hash);
            refused.push_back(hash.to_string());
            // A store that cycles through more refused configurations than this is a writer's loop.
            if refused.len() > REFUSALS_KEPT {
                refused.pop_front();
            }
        }
        self.shared.unkeep(hash);
    }

    /// How long ago the store last confirmed the configuration the reader runs, whatever its bound: a
    /// program that keeps its own copy dates it by this.
    pub fn since_confirmed(&self) -> Duration {
        rt::monotonic().saturating_sub(self.shared.confirmed.lock().unwrap().0)
    }

    /// Marked changed at each configuration the reader installs and each confirmation of the store.
    #[cfg(feature = "native")]
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.shared.events.subscribe()
    }
}

pub const SCHEMA: &str = SCHEMA_KEY;

/// How many refused configurations a reader remembers to keep out of its copy.
const REFUSALS_KEPT: usize = 32;
