// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::files::{CopySink, pointer_mut, problems_text, with_timeout};
use super::follow::{ACK_RETRY, Read};
use super::*;

/// How many configurations installed a reader remembers the state of, for a program slow to take them.
const STATES_KEPT: usize = 64;

/// The task that follows the store; the program runs it for as long as it reads.
pub struct Follower<T, S> {
    pub(super) store: Arc<S>,
    pub(super) options: ReaderOptions,
    pub(super) compiled: Option<ReaderForm>,
    pub(super) identity: Option<age::pq::Identity>,
    pub(super) instance: Option<String>,
    pub(super) shared: Arc<Shared<T>>,
    pub(super) known: BTreeMap<String, Fetched>,
    pub(super) packs: PackCache,
    pub(super) listing_etag: Option<String>,
    /// What the reader read whole and runs from the listing it holds on, none when that listing held no
    /// configuration or one it could not run: only then does the held listing coming back confirm it.
    pub(super) held_read: Option<Box<Resolved>>,
    pub(super) seen: BTreeSet<(String, String)>,
    /// When the acknowledgement falls due again, none before its first write.
    pub(super) ack_at: Option<Duration>,
    /// How long after a failed write of the acknowledgement it is tried again, doubling up to half its interval.
    pub(super) ack_retry: Duration,
    /// The wall time the state it runs was last confirmed, by the store or by a proxy's mark.
    pub(super) confirmed_ms: Option<u64>,
    /// The state each configuration it ran lately was read from, by hash, for its acknowledgement.
    pub(super) state_of: std::collections::VecDeque<(String, String)>,
    pub(super) _t: PhantomData<T>,
}

impl<T: DeserializeOwned + Send + Sync + 'static, S: Store + 'static> Follower<T, S> {
    /// Starts a reader: from the store, else its local copy, else its seed, as its options declare.
    pub async fn open(store: Arc<S>, options: ReaderOptions, compiled: Option<ReaderForm>) -> Result<(Reader<T>, Self), StartError> {
        if options.location.scheme == Scheme::S3 && options.interval.is_none() {
            return Err(StartError::Options("an s3:// location takes the interval its readers list at".into()));
        }
        if options.acks.as_ref().is_some_and(|a| a.interval.is_zero()) {
            return Err(StartError::Options("an acknowledgement's interval is longer than zero".into()));
        }
        let wants_secrets = compiled.as_ref().is_some_and(|f| f.mounts.iter().any(|m| m.secret));
        let identity = match (&options.identity_env, wants_secrets) {
            (Some(var), _) => Some(crate::secret::identity_from_env(var).map_err(|e| StartError::Options(e.to_string()))?),
            (None, true) => {
                return Err(StartError::Options("this reader's schema holds a secret mount, so its program names an identity".into()));
            }
            (None, false) => None,
        };
        let instance = match &options.acks {
            Some(acks) => Some(
                std::env::var(&acks.instance_env)
                    .map_err(|_| StartError::Options(format!("the environment variable {} is unset", acks.instance_env)))?,
            ),
            None => None,
        };
        let copy_sink = options.copy.as_ref().map(CopySink::open).transpose().map_err(StartError::Options)?;
        let shared = Arc::new(Shared::new(options.staleness, copy_sink));
        let mut follower = Follower {
            store,
            options,
            compiled,
            identity,
            instance,
            shared: shared.clone(),
            known: BTreeMap::new(),
            packs: PackCache::new(),
            listing_etag: None,
            held_read: None,
            seen: BTreeSet::new(),
            ack_at: None,
            ack_retry: ACK_RETRY,
            confirmed_ms: None,
            state_of: std::collections::VecDeque::new(),
            _t: PhantomData,
        };
        if follower.options.location.scheme == Scheme::H3 {
            let hold = crate::store::Hold { wait_etag: None, seconds: 0 };
            // A store out of reach is the start's to handle; one that answers without the header ignores holds.
            if let Ok(page) = follower.store.list(&follower.options.location.conf(), Some(hold)).await
                && page.listing_etag.is_none()
            {
                let at = &follower.options.location;
                return Err(StartError::Options(format!("{at} answers a held listing with no x-herald-listing-etag: not an h3:// store")));
            }
        }
        follower.start().await?;
        Ok((Reader { shared }, follower))
    }

    async fn start(&mut self) -> Result<(), StartError> {
        let mut lacked = Vec::new();
        let from_store_first = match self.options.start {
            Start::WaitForStore(wait) => Some(wait),
            Start::Immediate => None,
        };
        if let Some(wait) = from_store_first {
            let deadline = rt::monotonic() + wait;
            let mut backoff = Duration::from_millis(100);
            loop {
                let left = deadline.saturating_sub(rt::monotonic());
                let again = match with_timeout(left, self.read()).await {
                    Some(Ok(Read::Resolved(resolved, etag, stale))) => match self.install((*resolved).clone(), Source::Store) {
                        Ok(()) => {
                            self.listing_etag = etag;
                            self.confirm_store(&resolved, stale);
                            self.held_read = Some(resolved);
                            return Ok(());
                        }
                        Err(e) => {
                            lacked.push(format!("store: {e}"));
                            break;
                        }
                    },
                    Some(Ok(Read::Unconfirmed(reason, _))) => format!("store: {reason}"),
                    Some(Err(e)) => format!("store: {e}"),
                    None => {
                        lacked.push(format!("store: no answer within {wait:?}"));
                        break;
                    }
                };
                let pause = backoff + rt::jitter(backoff);
                if deadline.saturating_sub(rt::monotonic()) <= pause {
                    lacked.push(again);
                    break;
                }
                tracing::warn!(reason = %again, "the store did not answer the reader's start, asking again");
                rt::sleep(pause).await;
                backoff = (backoff * 2).min(self.options.backoff_cap);
            }
        }
        match self.load_copy().await {
            Ok(()) => return Ok(()),
            Err(e) => lacked.push(format!("copy: {e}")),
        }
        match self.load_seed() {
            Ok(()) => return Ok(()),
            Err(e) => lacked.push(format!("seed: {e}")),
        }
        if from_store_first.is_none() {
            match self.read().await {
                Ok(Read::Resolved(resolved, etag, stale)) => match self.install((*resolved).clone(), Source::Store) {
                    Ok(()) => {
                        self.listing_etag = etag;
                        self.confirm_store(&resolved, stale);
                        self.held_read = Some(resolved);
                        return Ok(());
                    }
                    Err(e) => lacked.push(format!("store: {e}")),
                },
                Ok(Read::Unconfirmed(reason, _)) => lacked.push(format!("store: {reason}")),
                Err(e) => lacked.push(format!("store: {e}")),
            }
        }
        Err(StartError::Nothing(lacked.join("; ")))
    }

    async fn load_copy(&mut self) -> Result<(), String> {
        let Some(sink) = &self.shared.copy else { return Err("none declared".into()) };
        let bytes = sink.load().await?;
        let kept = Kept::parse(&bytes)?;
        let age = Duration::from_millis(rt::wall_ms().saturating_sub(kept.confirmed_ms));
        if let Staleness::Bound(bound) = self.options.staleness
            && age > bound
        {
            return Err(format!("{age:?} old, past the staleness bound"));
        }
        let resolved =
            offline(&kept.form, &kept.raw, self.compiled.as_ref(), &kept.state, &kept.versions, &kept.left_out).map_err(problems_text)?;
        let hash = resolved.hash.clone();
        self.install(resolved, Source::Copy)?;
        *self.shared.confirmed.lock().unwrap() = (rt::monotonic().saturating_sub(age), self.options.staleness);
        self.confirmed_ms = Some(kept.confirmed_ms);
        *self.shared.copies.lock().unwrap() = (Some((hash, kept)), None);
        Ok(())
    }

    fn load_seed(&mut self) -> Result<(), String> {
        let Some(seed) = self.options.seed.clone() else { return Err("none declared".into()) };
        let kept = Kept::parse(&seed.bytes)?;
        let age = Duration::from_millis(rt::wall_ms().saturating_sub(kept.confirmed_ms));
        if let SeedAge::AtMost(max) = seed.max_age
            && age > max
        {
            return Err(format!("{age:?} old, past the age its program takes"));
        }
        let resolved =
            offline(&kept.form, &kept.raw, self.compiled.as_ref(), &kept.state, &kept.versions, &kept.left_out).map_err(problems_text)?;
        self.install(resolved, Source::Seed)?;
        *self.shared.confirmed.lock().unwrap() = (rt::monotonic(), seed.staleness);
        self.shared.changed();
        self.confirmed_ms = Some(kept.confirmed_ms);
        Ok(())
    }

    /// Confirms the store's state `resolved` as read now, or, when a proxy marked it, as of the time the
    /// mark names, and writes the copy with that time.
    pub(super) fn confirm_store(&mut self, resolved: &Resolved, stale_confirmed_ms: Option<u64>) {
        // A mark older than the reader's own confirmation tells it nothing newer: its own stands, copy included.
        if self.older_than_run(stale_confirmed_ms) {
            return;
        }
        let at_ms = stale_confirmed_ms.unwrap_or_else(rt::wall_ms);
        let age = Duration::from_millis(rt::wall_ms().saturating_sub(at_ms));
        *self.shared.confirmed.lock().unwrap() = (rt::monotonic().saturating_sub(age), self.options.staleness);
        self.confirmed_ms = Some(at_ms);
        self.shared.changed();
        self.shared.keep(&resolved.hash, Kept::new(resolved, at_ms), self.options.program_checks);
    }

    /// Whether a state a proxy marked as confirmed earlier than the state the reader runs is one it
    /// keeps out: a replica of the proxy cut off from the store may hold an older state than another.
    pub(super) fn older_than_run(&self, stale_confirmed_ms: Option<u64>) -> bool {
        stale_confirmed_ms.zip(self.confirmed_ms).is_some_and(|(mark, own)| mark < own)
    }

    /// Decodes a resolved configuration and swaps it in.
    pub(super) fn install(&mut self, resolved: Resolved, source: Source) -> Result<(), String> {
        let mut refused = resolved.refused.clone();
        if !self.options.program_checks {
            refused.extend(resolved.left_out.iter().cloned());
        }
        if !refused.is_empty() {
            for r in &refused {
                tracing::warn!(at = %r.at, reason = %r.reason, "a part cannot be read: the state is refused");
            }
            *self.shared.refused_state.lock().unwrap() = refused.clone();
            let parts: Vec<String> = refused.iter().map(|r| format!("{} ({})", r.at, r.reason)).collect();
            return Err(format!("the state {} is refused, as these parts cannot be read: {}", resolved.state, parts.join(", ")));
        }
        let mut value = resolved.value.clone();
        if let (Some(identity), Some(compiled)) = (&self.identity, &self.compiled) {
            for mount in compiled.mounts.iter().filter(|m| m.secret) {
                let Some(slot) = pointer_mut(&mut value, &mount.path) else { continue };
                let result = match mount.kind {
                    MountKind::Single => crate::secret::unseal_tree(&mount.field, slot, identity),
                    MountKind::Map => slot
                        .as_object_mut()
                        .map(|m| m.values_mut().try_for_each(|v| crate::secret::unseal_tree(&mount.field, v, identity)))
                        .unwrap_or(Ok(())),
                };
                result.map_err(|e| format!("{}: {e}", mount.path))?;
            }
        }
        let config: T = serde_json::from_value(value).map_err(|e| format!("does not decode into the program's type: {e}"))?;
        for r in &resolved.restrictive {
            tracing::warn!(at = %r.at, reason = %r.reason, "resolved on the restrictive side");
        }
        for r in &resolved.from_history {
            tracing::warn!(at = %r.at, reason = %r.reason, "read from an older version");
        }
        for r in &resolved.left_out {
            tracing::warn!(at = %r.at, reason = %r.reason, "a part cannot be read: left out for the program to refuse");
        }
        let snapshot = Snapshot {
            config,
            hash: resolved.hash.clone(),
            state: resolved.state.clone(),
            schema: resolved.schema.clone(),
            source,
            restrictive: resolved.restrictive.clone(),
            left_out: resolved.left_out.clone(),
            from_history: resolved.from_history.clone(),
            versions: resolved.versions.clone(),
        };
        let outgoing = self.shared.current.write().unwrap().replace(Arc::new(snapshot));
        // A program that does not check ran each configuration it was handed and did not refuse: what it
        // runs while it refuses this one.
        if !self.options.program_checks
            && let Some(outgoing) = outgoing
            && !self.shared.refused(&outgoing.hash)
        {
            *self.shared.taken.lock().unwrap() = Some(outgoing.hash.clone());
        }
        self.shared.refused_state.lock().unwrap().clear();
        self.state_of.push_back((resolved.hash.clone(), resolved.state.clone()));
        if self.state_of.len() > STATES_KEPT {
            self.state_of.pop_front();
        }
        self.shared.changed();
        Ok(())
    }
}
