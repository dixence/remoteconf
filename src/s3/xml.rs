// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The S3 and STS answers the store reads, parsed into a small tree first.

use super::sigv4::{Keys, days_from_civil};
use crate::store::{Entry, Lifecycle, StoreError, Version};
use quick_xml::Reader;
use quick_xml::events::Event;

#[derive(Debug, Default)]
struct Node {
    name: String,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    fn text_of(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }

    fn required(&self, name: &str) -> Result<&str, StoreError> {
        self.text_of(name).ok_or_else(|| malformed(format!("{} has no {name}", self.name)))
    }

    fn flag(&self, name: &str) -> Result<bool, StoreError> {
        match self.text_of(name) {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(other) => Err(malformed(format!("{name} is {other:?}"))),
        }
    }

    fn number<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, StoreError> {
        self.text_of(name).map(|text| text.trim().parse().map_err(|_| malformed(format!("{name} is {text:?}")))).transpose()
    }
}

fn malformed(what: String) -> StoreError {
    StoreError::Transport(format!("malformed answer: {what}"))
}

/// The document's root element.
fn parse(xml: &[u8]) -> Result<Node, StoreError> {
    let mut reader = Reader::from_reader(xml);
    let mut stack = vec![Node::default()];
    let mut buf = Vec::new();
    loop {
        let event = reader.read_event_into(&mut buf).map_err(|e| malformed(e.to_string()))?;
        match event {
            Event::Start(start) => {
                stack.push(Node { name: String::from_utf8_lossy(start.local_name().as_ref()).into_owned(), ..Node::default() })
            }
            Event::Empty(empty) => {
                let node = Node { name: String::from_utf8_lossy(empty.local_name().as_ref()).into_owned(), ..Node::default() };
                stack.last_mut().expect("the document node stays").children.push(node);
            }
            Event::End(_) => {
                let node = stack.pop().expect("quick-xml checks the nesting");
                stack.last_mut().ok_or_else(|| malformed("unbalanced document".into()))?.children.push(node);
            }
            Event::Text(text) => {
                let text = text.xml11_content().map_err(|e| malformed(e.to_string()))?;
                stack.last_mut().expect("the document node stays").text.push_str(&text);
            }
            Event::CData(data) => {
                let text = data.decode().map_err(|e| malformed(e.to_string()))?;
                stack.last_mut().expect("the document node stays").text.push_str(&text);
            }
            Event::GeneralRef(reference) => {
                let resolved = match reference.resolve_char_ref().map_err(|e| malformed(e.to_string()))? {
                    Some(c) => c.to_string(),
                    None => {
                        let name = reference.decode().map_err(|e| malformed(e.to_string()))?;
                        quick_xml::escape::resolve_predefined_entity(&name)
                            .ok_or_else(|| malformed(format!("unknown entity &{name};")))?
                            .to_string()
                    }
                };
                stack.last_mut().expect("the document node stays").text.push_str(&resolved);
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    if stack.len() != 1 {
        return Err(malformed("unclosed element".into()));
    }
    stack.pop().unwrap().children.into_iter().next().ok_or_else(|| malformed("empty document".into()))
}

fn root(xml: &[u8], name: &str) -> Result<Node, StoreError> {
    let root = parse(xml)?;
    if root.name != name {
        return Err(malformed(format!("expected {name}, got {}", root.name)));
    }
    Ok(root)
}

/// A `ListObjectsV2` page: its entries and whether it is truncated.
pub fn list_objects(xml: &[u8]) -> Result<(Vec<Entry>, bool), StoreError> {
    let root = root(xml, "ListBucketResult")?;
    let entries = root
        .all("Contents")
        .map(|c| {
            Ok(Entry {
                key: c.required("Key")?.to_string(),
                etag: c.required("ETag")?.to_string(),
                size: c.number("Size")?.ok_or_else(|| malformed("Contents has no Size".into()))?,
            })
        })
        .collect::<Result<_, StoreError>>()?;
    Ok((entries, root.flag("IsTruncated")?))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedVersion {
    pub key: String,
    pub is_latest: bool,
    pub version: Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionsPage {
    /// Versions and delete markers in the order of the document.
    pub versions: Vec<ListedVersion>,
    pub truncated: bool,
    pub next_key_marker: Option<String>,
    pub next_version_id_marker: Option<String>,
}

pub fn list_versions(xml: &[u8]) -> Result<VersionsPage, StoreError> {
    let root = root(xml, "ListVersionsResult")?;
    let versions = root
        .children
        .iter()
        .filter(|c| c.name == "Version" || c.name == "DeleteMarker")
        .map(|c| {
            let delete_marker = c.name == "DeleteMarker";
            Ok(ListedVersion {
                key: c.required("Key")?.to_string(),
                is_latest: c.flag("IsLatest")?,
                version: Version {
                    version_id: c.required("VersionId")?.to_string(),
                    etag: if delete_marker { String::new() } else { c.required("ETag")?.to_string() },
                    delete_marker,
                    last_modified_ms: timestamp_ms(c.required("LastModified")?)?,
                },
            })
        })
        .collect::<Result<_, StoreError>>()?;
    Ok(VersionsPage {
        versions,
        truncated: root.flag("IsTruncated")?,
        next_key_marker: root.text_of("NextKeyMarker").map(String::from),
        next_version_id_marker: root.text_of("NextVersionIdMarker").map(String::from),
    })
}

/// `Enabled`, `Suspended`, or none for a bucket whose versioning was never set.
pub fn versioning_status(xml: &[u8]) -> Result<Option<String>, StoreError> {
    Ok(root(xml, "VersioningConfiguration")?.text_of("Status").map(String::from))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleRule {
    /// The prefix the rule covers whole; none when its filter also asks for tags or sizes.
    pub prefix: Option<String>,
    pub enabled: bool,
    pub lifecycle: Lifecycle,
}

pub fn lifecycle_rules(xml: &[u8]) -> Result<Vec<LifecycleRule>, StoreError> {
    root(xml, "LifecycleConfiguration")?
        .all("Rule")
        .map(|rule| {
            let prefix = match rule.child("Filter") {
                None => Some(rule.text_of("Prefix").unwrap_or_default().to_string()),
                Some(filter) if filter.children.iter().all(|c| c.name == "Prefix") => {
                    Some(filter.text_of("Prefix").unwrap_or_default().to_string())
                }
                Some(_) => None,
            };
            let expiration = rule.child("Expiration");
            let noncurrent = rule.child("NoncurrentVersionExpiration");
            Ok(LifecycleRule {
                prefix,
                enabled: rule.required("Status")? == "Enabled",
                lifecycle: Lifecycle {
                    newer_noncurrent_versions: noncurrent.map(|n| n.number("NewerNoncurrentVersions")).transpose()?.flatten(),
                    expiration_days: expiration.map(|e| e.number("Days")).transpose()?.flatten(),
                    noncurrent_days: noncurrent.map(|n| n.number("NoncurrentDays")).transpose()?.flatten(),
                    expired_delete_markers: expiration.map(|e| e.flag("ExpiredObjectDeleteMarker")).transpose()?.unwrap_or(false),
                },
            })
        })
        .collect()
}

/// The `Code` and `Message` of an S3 `Error` or an STS `ErrorResponse`, none when the body holds neither.
pub fn error(xml: &[u8]) -> Option<(String, String)> {
    let root = parse(xml).ok()?;
    let error = if root.name == "Error" { &root } else { root.child("Error")? };
    Some((error.text_of("Code")?.to_string(), error.text_of("Message").unwrap_or_default().to_string()))
}

/// The keys of an `AssumeRoleWithWebIdentity` answer and when they expire, in milliseconds since the epoch.
pub fn assumed_role(xml: &[u8]) -> Result<(Keys, u64), StoreError> {
    let root = root(xml, "AssumeRoleWithWebIdentityResponse")?;
    let credentials = root
        .child("AssumeRoleWithWebIdentityResult")
        .and_then(|r| r.child("Credentials"))
        .ok_or_else(|| malformed("the answer holds no Credentials".into()))?;
    Ok((
        Keys {
            access_key_id: credentials.required("AccessKeyId")?.to_string(),
            secret_access_key: credentials.required("SecretAccessKey")?.to_string(),
            session_token: Some(credentials.required("SessionToken")?.to_string()),
        },
        timestamp_ms(credentials.required("Expiration")?)?,
    ))
}

/// An ISO 8601 UTC time, `2009-10-12T17:50:30.000Z`, in milliseconds since the epoch.
pub fn timestamp_ms(text: &str) -> Result<u64, StoreError> {
    let bad = || malformed(format!("the time {text:?}"));
    let rest = text.strip_suffix('Z').or_else(|| text.strip_suffix("+00:00")).ok_or_else(bad)?;
    let (date, time) = rest.split_once('T').ok_or_else(bad)?;
    let mut date_parts = date.splitn(3, '-');
    let next =
        |parts: &mut std::str::SplitN<'_, char>| -> Result<u32, StoreError> { parts.next().and_then(|p| p.parse().ok()).ok_or_else(bad) };
    let (year, month, day) = (next(&mut date_parts)?, next(&mut date_parts)?, next(&mut date_parts)?);
    let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
    let mut clock_parts = clock.splitn(3, ':');
    let (hour, minute, second) = (next(&mut clock_parts)?, next(&mut clock_parts)?, next(&mut clock_parts)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return Err(bad());
    }
    let millis: u64 = if fraction.is_empty() {
        0
    } else {
        if !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        format!("{fraction:0<3}")[..3].parse().map_err(|_| bad())?
    };
    let days = days_from_civil(year.into(), month, day);
    let secs = days * 86_400 + i64::from(hour * 3600 + minute * 60 + second);
    u64::try_from(secs).map(|s| s * 1000 + millis).map_err(|_| bad())
}

#[cfg(test)]
#[path = "xml_tests.rs"]
mod tests;
