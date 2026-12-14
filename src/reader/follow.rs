// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::files::with_timeout;
use super::*;

/// How soon a reader writes its acknowledgement again after a first failed write of it.
pub(super) const ACK_RETRY: Duration = Duration::from_secs(5);

pub(super) enum Read {
    /// The state, the listing ETag, and the time a proxy's mark names when the store did not confirm it.
    Resolved(Box<Resolved>, Option<String>, Option<u64>),
    Unconfirmed(&'static str, Option<String>),
}

impl<T: DeserializeOwned + Send + Sync + 'static, S: Store + 'static> Follower<T, S> {
    /// Collects and resolves the store's current state.
    pub(super) async fn read(&mut self) -> Result<Read, String> {
        let conf = self.options.location.conf();
        let blobs = self.options.location.blobs();
        for _ in 0..COLLECT_ATTEMPTS {
            let outcome = collect(self.store.as_ref(), &conf, &self.known, COLLECT_ATTEMPTS).await.map_err(|e| e.to_string())?;
            let collected = match outcome {
                Outcome::State(c) => c,
                Outcome::Unconfirmed { reason, listing_etag } => return Ok(Read::Unconfirmed(reason, listing_etag)),
            };
            let resolver = Resolver {
                store: self.store.as_ref(),
                conf: &conf,
                blobs: &blobs,
                compiled: self.compiled.as_ref(),
                identity: self.identity.as_ref(),
            };
            match resolver.resolve(&collected, &mut self.packs).await {
                Ok(resolved) => {
                    // The versions read back are got after the second listing: a write then an expiry in
                    // between would make two readers of one state resolve apart. A listing that still
                    // names the state shows the versions were that state's. A `program` part left out was
                    // refused first, so it counts as one.
                    let verdicts = [&resolved.from_history, &resolved.restrictive, &resolved.refused, &resolved.left_out];
                    if verdicts.iter().any(|v| !v.is_empty()) {
                        let page = self.store.list(&conf, None).await.map_err(|e| e.to_string())?;
                        if page.truncated || state_name(&page.entries, &conf) != collected.state {
                            continue;
                        }
                    }
                    self.known = collected.objects.iter().chain(&collected.tombstones).map(|(k, f)| (k.clone(), f.clone())).collect();
                    let wanted: BTreeSet<String> = packs_named(&collected.objects);
                    self.packs.retain(|name, _| wanted.contains(name));
                    return Ok(Read::Resolved(Box::new(resolved), collected.listing_etag, collected.stale_confirmed_ms));
                }
                Err(ResolveError::Relist) => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("the store kept changing while it was read".into())
    }

    /// Follows the store for as long as the program runs.
    pub async fn run(mut self) {
        let mut backoff = Duration::from_millis(100);
        loop {
            let (store, conf, interval) = (self.store.clone(), self.options.location.conf(), self.options.interval);
            let (scheme, wait_etag) = (self.options.location.scheme, self.listing_etag.clone());
            let wait = async move {
                match scheme {
                    Scheme::H3 => {
                        let hold = Hold { wait_etag, seconds: MAX_HOLD.as_secs() as u32 };
                        let page = store.list(&conf, Some(hold)).await?;
                        match page.listing_etag {
                            Some(etag) => Ok((Some(etag), page.stale_confirmed_ms)),
                            None => Err(StoreError::Transport(
                                "a held listing answered with no x-herald-listing-etag: not an h3:// store".into(),
                            )),
                        }
                    }
                    Scheme::S3 => {
                        rt::sleep(interval.expect("checked at open")).await;
                        Ok((None, None))
                    }
                }
            };
            let mut wait = std::pin::pin!(wait);
            let waited = loop {
                let Some(due) = self.ack_due() else { break wait.as_mut().await };
                match with_timeout(due, wait.as_mut()).await {
                    Some(waited) => break waited,
                    None => self.acknowledge().await,
                }
            };
            let result = match waited {
                Ok((etag, stale)) if etag.is_some() && etag == self.listing_etag && self.held_read.is_some() => {
                    // The held listing came back on the page this reader read whole and runs: the state is confirmed.
                    if let Some(read) = self.held_read.take() {
                        self.confirm_store(&read, stale);
                        self.held_read = Some(read);
                    }
                    Ok(())
                }
                Ok((etag, _)) => self.refresh(etag).await,
                Err(e) => Err(e),
            };
            match result {
                Ok(()) => {
                    backoff = Duration::from_millis(100);
                    self.acknowledge().await;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "reading the store failed");
                    self.sleep_acknowledging(backoff + rt::jitter(backoff)).await;
                    backoff = (backoff * 2).min(self.options.backoff_cap);
                }
            }
        }
    }

    /// Reads the store again after a held listing came back on another page, `held` that listing's
    /// ETag: a plain listing names none on Herald, so the next hold waits on it, and comes back at once
    /// should the page have changed since.
    async fn refresh(&mut self, held: Option<String>) -> Result<(), StoreError> {
        match self.read().await {
            Ok(Read::Resolved(resolved, etag, stale)) => {
                let etag = etag.or(held);
                let changed =
                    self.shared.current.read().unwrap().as_ref().is_none_or(|c| c.state != resolved.state || c.source != Source::Store);
                if changed && self.older_than_run(stale) {
                    // It keeps its own listing ETag, and backs off: a replica that holds an older state answers
                    // that ETag at once, and readers that alternate between replicas would read in a tight loop.
                    return Err(StoreError::Transport(format!(
                        "a proxy served state {} confirmed before the one this reader runs: running on",
                        resolved.state
                    )));
                }
                if changed && let Err(e) = self.install((*resolved).clone(), Source::Store) {
                    tracing::error!(error = %e, "the store's configuration is not run: running the previous one");
                    self.listing_etag = etag;
                    self.held_read = None;
                    return Ok(());
                }
                self.listing_etag = etag;
                self.confirm_store(&resolved, stale);
                self.held_read = Some(resolved);
                Ok(())
            }
            Ok(Read::Unconfirmed(reason, etag)) => {
                tracing::warn!(reason, "the store's state is no configuration: running the previous one");
                self.listing_etag = etag.or(held);
                self.held_read = None;
                Ok(())
            }
            Err(e) => Err(StoreError::Transport(e)),
        }
    }

    async fn acknowledge(&mut self) {
        let (Some(acks), Some(instance)) = (self.options.acks.clone(), self.instance.clone()) else { return };
        let now = rt::monotonic();
        let Some(current) = self.shared.current.read().unwrap().clone() else { return };
        let day = rt::utc_day(rt::wall_ms());
        let root = self.options.location.acks();
        if self.seen.insert((day.clone(), current.hash.clone())) {
            let key = format!("{root}seen/{}/{day}/{}.json", acks.group, current.hash);
            match self.store.put(&key, b"{}".to_vec(), Put::IfAbsent).await {
                Ok(_) | Err(StoreError::PreconditionFailed) => {}
                Err(e) => {
                    self.seen.remove(&(day, current.hash.clone()));
                    tracing::warn!(error = %e, "cannot write the seen acknowledgement");
                }
            }
        }
        if self.ack_at.is_some_and(|due| now < due) {
            return;
        }
        let mut restrictive = current.restrictive.clone();
        restrictive.extend(current.left_out.iter().cloned());
        restrictive.extend(self.shared.refused_state.lock().unwrap().iter().cloned());
        let refused = self.shared.refused_by_program.lock().unwrap().clone().filter(|r| r.hash == current.hash);
        let refused = refused.map(|r| json!({"hash": r.hash, "reasons": r.reasons, "state": current.state}));
        // A program that checks what it runs runs what it took: until it takes or refuses the
        // current configuration, the one it runs is the one it took before.
        let running = if refused.is_some() || self.options.program_checks {
            self.shared.taken.lock().unwrap().clone()
        } else {
            Some(current.hash.clone())
        };
        let state = if self.options.program_checks {
            // The program may yet take a configuration installed after the one it runs: only those
            // installed before it are dropped.
            if let Some(at) = running.as_ref().and_then(|h| self.state_of.iter().position(|(k, _)| k == h)) {
                self.state_of.drain(..at);
            }
            running.as_ref().and_then(|h| self.state_of.iter().rev().find(|(k, _)| k == h)).map(|(_, s)| s.clone())
        } else {
            Some(current.state.clone())
        };
        let body = json!({
            "state": state,
            "hash": running,
            "refused": refused,
            "schema": current.schema,
            "compiled": self.compiled.as_ref().map(ReaderForm::name),
            "code_version": acks.code_version,
            "interval_ms": acks.interval.as_millis() as u64,
            "source": current.source,
            "restrictive": restrictive,
        });
        let key = format!("{root}live/{}/{instance}.json", acks.group);
        match self.store.put(&key, serde_json::to_vec(&body).expect("json"), Put::Any).await {
            Ok(_) => {
                self.ack_at = Some(now + acks.interval / 2);
                self.ack_retry = ACK_RETRY;
            }
            Err(e) => {
                // A store that answers SlowDown to a fleet's acknowledgements gets fewer of them at each failure.
                let retry = self.ack_retry.min(acks.interval / 2);
                self.ack_at = Some(now + retry);
                self.ack_retry = (retry * 2).min(acks.interval / 2);
                tracing::warn!(error = %e, "cannot write the live acknowledgement");
            }
        }
    }

    /// How long until the acknowledgement is due again: at once before its first write.
    fn ack_due(&self) -> Option<Duration> {
        self.options.acks.as_ref()?;
        let Some(due) = self.ack_at else { return Some(Duration::ZERO) };
        Some(due.saturating_sub(rt::monotonic()))
    }

    /// Sleeps for `d`, writing the acknowledgement whenever it falls due meanwhile.
    async fn sleep_acknowledging(&mut self, d: Duration) {
        let until = rt::monotonic() + d;
        loop {
            let left = until.saturating_sub(rt::monotonic());
            if left.is_zero() {
                return;
            }
            match self.ack_due() {
                Some(due) if due < left => {
                    rt::sleep(due).await;
                    self.acknowledge().await;
                }
                _ => {
                    rt::sleep(left).await;
                    return;
                }
            }
        }
    }
}

fn packs_named(objects: &BTreeMap<String, Fetched>) -> BTreeSet<String> {
    objects
        .iter()
        .filter(|(k, _)| k.ends_with(&format!("/{}.json", crate::resolve::BASE_KEY)))
        .filter_map(|(_, f)| crate::part::Envelope::parse(&f.body))
        .flat_map(|e| e.value.get("packs").and_then(Value::as_array).cloned().unwrap_or_default())
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}
