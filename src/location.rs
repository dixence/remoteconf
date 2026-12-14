// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Where a configuration lies: `s3://<bucket>/<root>` or `h3://<bucket>/<root>`.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// A plain S3 store: readers list at an interval.
    S3,
    /// An S3 store that holds a listing until its page changes.
    H3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub scheme: Scheme,
    pub bucket: String,
    /// The prefix under which `conf/`, `blobs/`, `schemas/`, `leases/`, `acks/` and `probes/` lie, no slash at either end.
    pub root: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("not a location, `s3://<bucket>/<root>` or `h3://<bucket>/<root>`: {0}")]
pub struct LocationError(pub String);

impl Location {
    pub fn parse(text: &str) -> Result<Self, LocationError> {
        let err = || LocationError(text.to_string());
        let (scheme, rest) = if let Some(rest) = text.strip_prefix("s3://") {
            (Scheme::S3, rest)
        } else if let Some(rest) = text.strip_prefix("h3://") {
            (Scheme::H3, rest)
        } else {
            return Err(err());
        };
        let (bucket, root) = rest.split_once('/').ok_or_else(err)?;
        let root = root.trim_end_matches('/');
        if bucket.is_empty() || root.is_empty() || root.starts_with('/') || root.split('/').any(str::is_empty) {
            return Err(err());
        }
        Ok(Self { scheme, bucket: bucket.to_string(), root: root.to_string() })
    }

    pub fn conf(&self) -> String {
        format!("{}/conf/", self.root)
    }

    pub fn blobs(&self) -> String {
        format!("{}/blobs/", self.root)
    }

    pub fn schemas(&self) -> String {
        format!("{}/schemas/", self.root)
    }

    pub fn leases(&self) -> String {
        format!("{}/leases/", self.root)
    }

    pub fn acks(&self) -> String {
        format!("{}/acks/", self.root)
    }

    pub fn probes(&self) -> String {
        format!("{}/probes/", self.root)
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.scheme {
            Scheme::S3 => "s3",
            Scheme::H3 => "h3",
        };
        write!(f, "{scheme}://{}/{}", self.bucket, self.root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_schemes() {
        let l = Location::parse("h3://configs/app/prod").unwrap();
        assert_eq!((l.scheme, l.bucket.as_str(), l.root.as_str()), (Scheme::H3, "configs", "app/prod"));
        assert_eq!(l.conf(), "app/prod/conf/");
        assert_eq!(l.to_string(), "h3://configs/app/prod");
        assert_eq!(Location::parse("s3://b/r/").unwrap().root, "r");
    }

    #[test]
    fn refuses_a_location_with_no_root() {
        for bad in ["s3://b", "s3://b/", "http://b/r", "s3:///r", "s3://b//r"] {
            assert!(Location::parse(bad).is_err(), "{bad}");
        }
    }
}
