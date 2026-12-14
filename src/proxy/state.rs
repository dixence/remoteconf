// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! What the proxy knows of each location and caller: the states it observed and confirmed, the objects
//! the store answered, the grants, and how they are kept on its volume.

use crate::canon::sha256_hex;
use crate::collect::state_name;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// A configuration's location, as the requests that reach the proxy name it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LocId {
    /// The store's host, as requests are signed for it.
    pub host: String,
    pub bucket: String,
    /// The prefix under which `conf/` and `blobs/` lie, empty or ending with `/`.
    pub root: String,
}

impl LocId {
    pub fn conf(&self) -> String {
        format!("{}conf/", self.root)
    }

    pub fn blobs(&self) -> String {
        format!("{}blobs/", self.root)
    }

    fn file_name(&self) -> String {
        format!("{}.json", &sha256_hex(serde_json::to_string(self).expect("json").as_bytes())[..32])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    List,
    Get,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Area {
    Conf,
    Blobs,
}

/// What the store granted one session token: an action on one location's `conf/` or `blobs/`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GrantKey {
    /// The sha256 of the session token, never the token.
    pub token: String,
    pub action: Action,
    pub location: LocId,
    pub area: Area,
}

/// An answer of the store, or one the proxy serves from what it kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub status: u16,
    /// Names in lowercase.
    pub headers: Vec<(String, String)>,
    #[serde(with = "b64")]
    pub body: Vec<u8>,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// A page of `conf/` the store answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    /// The sha256 of its keys and ETags, as a reader names a state.
    pub state: String,
    /// Keys and their ETags.
    pub entries: Vec<(String, String)>,
    /// The store's listing ETag, which a held listing answers with.
    pub listing_etag: Option<String>,
    /// The listing as the store answered it.
    #[serde(with = "b64")]
    pub body: Vec<u8>,
}

impl Page {
    /// A page from a listing the store answered, none when it does not parse or is truncated.
    pub fn parse(conf: &str, answer: &Answer) -> Option<Page> {
        let (entries, truncated) = crate::s3::xml::list_objects(&answer.body).ok()?;
        if truncated {
            return None;
        }
        Some(Page {
            state: state_name(&entries, conf),
            entries: entries.into_iter().map(|e| (e.key, e.etag)).collect(),
            listing_etag: answer.header("x-herald-listing-etag").map(String::from),
            body: answer.body.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmed {
    pub page: Page,
    /// The wall time the store last showed this state, in milliseconds since the epoch.
    pub confirmed_ms: u64,
}

pub struct Location {
    pub id: LocId,
    /// The last page a forwarded listing answered, and when.
    pub observed: Option<(Page, Instant)>,
    pub confirmed: Option<Confirmed>,
    /// When the store last showed the confirmed state, on this process's clock.
    pub confirmed_at: Option<Instant>,
    /// Objects of `conf/` by key and ETag: an ETag names one write's bytes.
    pub objects: BTreeMap<(String, String), Answer>,
    /// Packs by key, which names their bytes.
    pub blobs: BTreeMap<String, Answer>,
}

impl Location {
    pub fn new(id: LocId) -> Self {
        Self { id, observed: None, confirmed: None, confirmed_at: None, objects: BTreeMap::new(), blobs: BTreeMap::new() }
    }

    /// Takes a page a forwarded listing answered, and answers whether it confirmed a new state.
    pub fn observe(&mut self, page: Page, now: Instant, now_ms: u64) -> bool {
        let mut confirmed_new = false;
        let again = self.observed.as_ref().is_some_and(|(p, _)| p.state == page.state);
        let held = page.entries.iter().all(|(k, e)| self.objects.contains_key(&(k.clone(), e.clone())));
        let same_as_confirmed = self.confirmed.as_ref().is_some_and(|c| c.page.state == page.state);
        if same_as_confirmed {
            let confirmed = self.confirmed.as_mut().expect("checked");
            confirmed.confirmed_ms = now_ms;
            if confirmed.page.listing_etag.is_none() {
                confirmed.page.listing_etag = page.listing_etag.clone();
            }
            self.confirmed_at = Some(now);
        } else if again && held {
            let mut page = page.clone();
            if page.listing_etag.is_none() {
                page.listing_etag = self.observed.as_ref().and_then(|(p, _)| p.listing_etag.clone());
            }
            self.confirmed = Some(Confirmed { page, confirmed_ms: now_ms });
            self.confirmed_at = Some(now);
            confirmed_new = true;
        }
        self.observed = Some((page, now));
        self.prune();
        confirmed_new
    }

    /// Keeps the objects the observed or the confirmed page names, and the packs a confirmed object names.
    fn prune(&mut self) {
        let mut named: BTreeSet<(String, String)> = BTreeSet::new();
        for page in self.observed.iter().map(|(p, _)| p).chain(self.confirmed.iter().map(|c| &c.page)) {
            named.extend(page.entries.iter().cloned());
        }
        self.objects.retain(|k, _| named.contains(k));
        if let Some(confirmed) = &self.confirmed {
            let base = format!("/{}.json", crate::resolve::BASE_KEY);
            let packs: BTreeSet<String> = confirmed
                .page
                .entries
                .iter()
                .filter(|(k, _)| k.ends_with(&base))
                .filter_map(|(k, e)| self.objects.get(&(k.clone(), e.clone())))
                .filter_map(|a| crate::part::Envelope::parse(&a.body))
                .flat_map(|e| e.value.get("packs").and_then(serde_json::Value::as_array).cloned().unwrap_or_default())
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            self.blobs.retain(|key, _| packs.contains(key.rsplit('/').next().unwrap_or(key)));
        }
    }

    /// The confirmed state, when the store still holds it: `held`, a listing forwarded to the store waits
    /// on it, or it was confirmed within [`super::FRESH`].
    pub fn current(&self, now: Instant, held: bool) -> Option<&Confirmed> {
        let confirmed = self.confirmed.as_ref()?;
        // A newer page was seen: the state is no longer the store's.
        if self.observed.as_ref().is_some_and(|(p, _)| p.state != confirmed.page.state) {
            return None;
        }
        let recent = self.confirmed_at.is_some_and(|at| now.saturating_duration_since(at) < super::FRESH);
        (held || recent).then_some(confirmed)
    }

    /// The object of `conf/` the confirmed state names under `key`.
    pub fn confirmed_object(&self, key: &str) -> Option<&Answer> {
        let confirmed = self.confirmed.as_ref()?;
        let (_, etag) = confirmed.page.entries.iter().find(|(k, _)| k == key)?;
        self.objects.get(&(key.to_string(), etag.clone()))
    }
}

/// What a location keeps on the volume: its confirmed state with the objects and packs it names.
#[derive(Serialize, Deserialize)]
struct Kept {
    id: LocId,
    confirmed: Confirmed,
    objects: Vec<(String, String, Answer)>,
    blobs: Vec<(String, Answer)>,
}

#[derive(Serialize, Deserialize)]
struct KeptGrant {
    key: GrantKey,
    granted_ms: u64,
}

/// The proxy's volume: one file per location, and one of grants.
pub struct Volume {
    dir: PathBuf,
}

impl Volume {
    pub fn open(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir.join("locations")).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self { dir: dir.to_path_buf() })
    }

    pub fn save_location(&self, location: &Location) -> Result<(), String> {
        let Some(confirmed) = &location.confirmed else { return Ok(()) };
        let kept = Kept {
            id: location.id.clone(),
            confirmed: confirmed.clone(),
            objects: confirmed
                .page
                .entries
                .iter()
                .filter_map(|(k, e)| location.objects.get(&(k.clone(), e.clone())).map(|a| (k.clone(), e.clone(), a.clone())))
                .collect(),
            blobs: location.blobs.iter().map(|(k, a)| (k.clone(), a.clone())).collect(),
        };
        write_whole(&self.dir.join("locations").join(location.id.file_name()), &serde_json::to_vec(&kept).expect("json"))
    }

    pub fn save_grants(&self, grants: &BTreeMap<GrantKey, u64>) -> Result<(), String> {
        let kept: Vec<KeptGrant> = grants.iter().map(|(key, ms)| KeptGrant { key: key.clone(), granted_ms: *ms }).collect();
        write_whole(&self.dir.join("grants.json"), &serde_json::to_vec(&kept).expect("json"))
    }

    /// The locations and grants kept, a file that does not read is left out with a warning.
    pub fn load(&self) -> (BTreeMap<LocId, Location>, BTreeMap<GrantKey, u64>) {
        let mut locations = BTreeMap::new();
        if let Ok(dir) = std::fs::read_dir(self.dir.join("locations")) {
            for entry in dir.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let kept: Kept = match std::fs::read(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
                {
                    Ok(kept) => kept,
                    Err(e) => {
                        tracing::warn!(path = %path.display(), error = %e, "a kept location does not read: left out");
                        continue;
                    }
                };
                let mut location = Location::new(kept.id.clone());
                location.objects = kept.objects.into_iter().map(|(k, e, a)| ((k, e), a)).collect();
                location.blobs = kept.blobs.into_iter().collect();
                location.confirmed = Some(kept.confirmed);
                // Kept from before the restart: the store has not shown it to this process.
                location.confirmed_at = None;
                locations.insert(kept.id, location);
            }
        }
        let grants = std::fs::read(self.dir.join("grants.json"))
            .ok()
            .and_then(|b| match serde_json::from_slice::<Vec<KeptGrant>>(&b) {
                Ok(g) => Some(g),
                Err(e) => {
                    tracing::warn!(error = %e, "the kept grants do not read: left out");
                    None
                }
            })
            .unwrap_or_default()
            .into_iter()
            .map(|g| (g.key, g.granted_ms))
            .collect();
        (locations, grants)
    }
}

/// Writes a new file then renames it over the old one, so a crash leaves one or the other.
fn write_whole(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

mod b64 {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}
