// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Listings: answered from a confirmed state, held listings joined into one upstream hold, and the states a reader's collection confirms.

use super::*;

impl Proxy {
    pub(super) async fn list(&self, base: &str, request: &Received, grant: GrantKey, hold: Option<(Option<String>, u64)>) -> Answer {
        let location = grant.location.clone();
        let (valid, granted) = self.grant_state(&grant);
        if valid && self.reachable(base) {
            if let Some(answer) = self.list_from_state(&location, hold.as_ref()) {
                return answer;
            }
            if let Some((Some(wait), _)) = &hold
                && let Some(answer) = self.join_hold(base, request, &grant, wait).await
            {
                return answer;
            }
        }
        match self.forward(base, request).await {
            Forwarded::Answer(answer) => {
                self.take_grant(&grant, &answer);
                if answer.status == 200 {
                    self.observe(&location, &answer);
                }
                answer
            }
            Forwarded::Down => {
                if !granted {
                    return unavailable();
                }
                let served = self.stale_listing(&location, hold.as_ref()).await;
                self.degraded(request, &location, outage_reason(valid), served)
            }
        }
    }

    /// A listing answered from the confirmed state while the store still holds it.
    pub(super) fn list_from_state(&self, location: &LocId, hold: Option<&(Option<String>, u64)>) -> Option<Answer> {
        let held = self.confirmed_is_held(location);
        let inner = self.inner.lock().unwrap();
        let current = inner.locations.get(location)?.current(Instant::now(), held)?;
        match hold {
            None => Some(listing(&current.page, false)),
            // A reader holding on no ETag yet learns of this state at once; a reader holding on one waits
            // on the store, which answers at once when it names another state.
            Some((None, _)) => current.page.listing_etag.is_some().then(|| listing(&current.page, true)),
            Some((Some(_), _)) => None,
        }
    }

    /// Whether a listing the proxy holds on the store waits on the state it confirmed of `location`.
    pub(super) fn confirmed_is_held(&self, location: &LocId) -> bool {
        let etag = self.inner.lock().unwrap().locations.get(location).and_then(|l| l.confirmed.as_ref()?.page.listing_etag.clone());
        etag.is_some_and(|e| self.holds.lock().unwrap().contains_key(&(location.clone(), e)))
    }

    /// Waits with the other readers on the listing held on the store for `wait`, holding it with this
    /// reader's request when none is; none when this reader must go to the store on its own.
    pub(super) async fn join_hold(&self, base: &str, request: &Received, grant: &GrantKey, wait: &str) -> Option<Answer> {
        let slot_key = (grant.location.clone(), wait.to_string());
        let (tx, joined) = {
            let mut holds = self.holds.lock().unwrap();
            match holds.get(&slot_key) {
                Some(slot) => (None, Some(slot.clone())),
                None => {
                    let (tx, rx) = watch::channel(None);
                    holds.insert(slot_key.clone(), rx);
                    (Some(tx), None)
                }
            }
        };
        if let Some(mut slot) = joined {
            let result = loop {
                if let Some(result) = slot.borrow().clone() {
                    break result;
                }
                if slot.changed().await.is_err() {
                    break slot.borrow().clone().unwrap_or(Err(()));
                }
            };
            // A SlowDown is the store's word to every caller, so it is shared: readers that each went on their
            // own would bring the load it answers. Any other refusal is the holding reader's alone.
            return result.ok().filter(|a| a.status == 200 || a.status == 503);
        }
        let tx = tx.expect("a slot of its own when it joined none");
        let holding = Holding { proxy: self, key: slot_key };
        let forwarded = self.forward(base, request).await;
        drop(holding);
        let answer = match forwarded {
            Forwarded::Answer(answer) => {
                self.take_grant(grant, &answer);
                if answer.status == 200 {
                    self.observe(&grant.location, &answer);
                }
                answer
            }
            Forwarded::Down => {
                // Each reader then goes on its own, and is served the confirmed state as the store is down.
                let _ = tx.send(Some(Err(())));
                return None;
            }
        };
        let _ = tx.send(Some(Ok(answer.clone())));
        Some(answer)
    }

    /// The confirmed listing while the store is down: a held one waits as the store would have, when it
    /// waits on the state the proxy holds.
    pub(super) async fn stale_listing(&self, location: &LocId, hold: Option<&(Option<String>, u64)>) -> Option<Answer> {
        let (page, current) = {
            let inner = self.inner.lock().unwrap();
            let confirmed = inner.locations.get(location)?.confirmed.as_ref()?;
            (confirmed.page.clone(), confirmed.page.listing_etag.clone())
        };
        match hold {
            None => Some(listing(&page, false)),
            // A state confirmed from plain listings has no listing ETag yet, and a held listing without one
            // tells the reader it reads no h3:// store: none is served, so the reader backs off and retries.
            Some(_) if current.is_none() => None,
            Some((wait, seconds)) => {
                if wait.is_some() && *wait == current {
                    tokio::time::sleep(Duration::from_secs(*seconds)).await;
                }
                Some(listing(&page, true))
            }
        }
    }

    pub(super) fn observe(&self, location: &LocId, answer: &Answer) {
        let Some(page) = Page::parse(&location.conf(), answer) else { return };
        let mut inner = self.inner.lock().unwrap();
        // A location is kept once the store answered a listing of it, so made-up tokens grow nothing.
        let loc = inner.locations.entry(location.clone()).or_insert_with(|| Location::new(location.clone()));
        let before = loc.confirmed.as_ref().map(|c| c.confirmed_ms);
        let confirmed_new = loc.observe(page, Instant::now(), now_ms());
        let reconfirmed = loc.confirmed.as_ref().map(|c| c.confirmed_ms) != before;
        if confirmed_new || reconfirmed {
            if confirmed_new {
                tracing::info!(prefix = %location.conf(), state = %loc.confirmed.as_ref().map(|c| c.page.state.as_str()).unwrap_or(""), "confirmed a state");
            }
            if let Err(e) = self.volume.save_location(loc) {
                tracing::warn!(error = %e, "cannot keep the confirmed state on the volume");
            }
        }
    }
}

/// A listing held on the store for the readers of one ETag: its slot goes when it ends, answered or
/// dropped, so a reader gone before the store answered leaves no slot the others would wait on.
struct Holding<'a> {
    proxy: &'a Proxy,
    key: (LocId, String),
}

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        self.proxy.holds.lock().unwrap().remove(&self.key);
    }
}

pub(super) fn listing(page: &Page, held: bool) -> Answer {
    let mut headers = vec![("content-type".to_string(), "application/xml".to_string())];
    if held && let Some(etag) = &page.listing_etag {
        headers.push(("x-herald-listing-etag".to_string(), etag.clone()));
    }
    Answer { status: 200, headers, body: page.body.clone() }
}
