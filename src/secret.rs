// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Secrets: age ciphertexts to the recipients the schema lists, with the recipients' hash and an HMAC of
//! the plaintext beside them, so a writer rewrites a secret only when it changed.

use crate::form::{Field, Type};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sha2::Sha256;
use std::fmt;
use std::io::{Read, Write};
use std::str::FromStr;

/// A secret handed to the program: its formatting never prints the plaintext.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Secret)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SecretError {
    #[error("the environment variable {0} is unset")]
    Unset(String),
    #[error("{0}")]
    Key(String),
    #[error("cannot decrypt {0}")]
    Decrypt(String),
    #[error("cannot encrypt: {0}")]
    Encrypt(String),
}

/// The age identity a reader decrypts with, from the variable its program names.
pub fn identity_from_env(var: &str) -> Result<age::pq::Identity, SecretError> {
    let text = std::env::var(var).map_err(|_| SecretError::Unset(var.to_string()))?;
    age::pq::Identity::from_str(text.trim()).map_err(|e| SecretError::Key(format!("{var}: {e}")))
}

/// The writer's HMAC key, from the variable its program names.
pub fn hmac_key_from_env(var: &str) -> Result<Vec<u8>, SecretError> {
    let text = std::env::var(var).map_err(|_| SecretError::Unset(var.to_string()))?;
    if text.len() < 32 {
        return Err(SecretError::Key(format!("{var}: an HMAC key holds at least 32 characters")));
    }
    Ok(text.into_bytes())
}

pub fn recipients_hash(recipients: &[String]) -> String {
    let mut sorted = recipients.to_vec();
    sorted.sort();
    crate::canon::sha256_hex(sorted.join("\n").as_bytes())
}

pub fn hmac_hex(key: &[u8], plaintext: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(plaintext.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Encrypts a plaintext to the recipients, with their hash and the plaintext's HMAC beside it.
pub fn seal(plaintext: &str, recipients: &[String], hmac_key: &[u8]) -> Result<Value, SecretError> {
    let parsed: Vec<age::pq::Recipient> = recipients
        .iter()
        .map(|r| age::pq::Recipient::from_str(r).map_err(|e| SecretError::Key(format!("recipient {r}: {e}"))))
        .collect::<Result<_, _>>()?;
    let encryptor = age::Encryptor::with_recipients(parsed.iter().map(|r| r as &dyn age::Recipient))
        .map_err(|e| SecretError::Encrypt(e.to_string()))?;
    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out).map_err(|e| SecretError::Encrypt(e.to_string()))?;
    writer.write_all(plaintext.as_bytes()).map_err(|e| SecretError::Encrypt(e.to_string()))?;
    writer.finish().map_err(|e| SecretError::Encrypt(e.to_string()))?;
    Ok(json!({
        "age": STANDARD.encode(out),
        "recipients": recipients_hash(recipients),
        "hmac": hmac_hex(hmac_key, plaintext),
    }))
}

/// Whether a sealed secret already holds `plaintext` for `recipients`, so no write is needed.
pub fn unchanged(sealed: &Value, plaintext: &str, recipients: &[String], hmac_key: &[u8]) -> bool {
    sealed.get("recipients").and_then(Value::as_str) == Some(recipients_hash(recipients).as_str())
        && sealed.get("hmac").and_then(Value::as_str) == Some(hmac_hex(hmac_key, plaintext).as_str())
}

pub fn unseal(sealed: &Value, identity: &age::pq::Identity) -> Result<String, SecretError> {
    let text = sealed.get("age").and_then(Value::as_str).ok_or_else(|| SecretError::Decrypt("a value with no ciphertext".into()))?;
    let bytes = STANDARD.decode(text).map_err(|e| SecretError::Decrypt(e.to_string()))?;
    let decryptor = age::Decryptor::new(&bytes[..]).map_err(|e| SecretError::Decrypt(e.to_string()))?;
    let mut reader = decryptor.decrypt(std::iter::once(identity as &dyn age::Identity)).map_err(|e| SecretError::Decrypt(e.to_string()))?;
    let mut plaintext = String::new();
    reader.read_to_string(&mut plaintext).map_err(|e| SecretError::Decrypt(e.to_string()))?;
    Ok(plaintext)
}

/// Replaces every sealed secret of a value by its plaintext.
pub fn unseal_tree(field: &Field, value: &mut Value, identity: &age::pq::Identity) -> Result<(), SecretError> {
    match (&field.ty, value) {
        (Type::Secret, v @ Value::Object(_)) => {
            *v = Value::String(unseal(v, identity)?);
            Ok(())
        }
        (Type::Map { values }, Value::Object(map)) => map.values_mut().try_for_each(|v| unseal_tree(values, v, identity)),
        (Type::Object { fields }, Value::Object(map)) => {
            for (name, f) in fields {
                if let Some(v) = map.get_mut(name) {
                    unseal_tree(f, v, identity)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    #[test]
    fn seal_then_unseal_gives_the_plaintext_back() {
        let identity = age::pq::Identity::generate();
        let recipients = vec![identity.to_public().to_string()];
        let key = b"0123456789abcdef0123456789abcdef";
        let sealed = seal("hunter2", &recipients, key).unwrap();
        assert_eq!(unseal(&sealed, &identity).unwrap(), "hunter2");
        assert!(unchanged(&sealed, "hunter2", &recipients, key));
        assert!(!unchanged(&sealed, "hunter3", &recipients, key));
        let other = age::pq::Identity::generate();
        assert!(!unchanged(&sealed, "hunter2", &[other.to_public().to_string()], key));
        assert!(unseal(&sealed, &other).is_err());
        let _ = identity.to_string().expose_secret().len();
    }

    #[test]
    fn an_x25519_recipient_is_refused() {
        let classical = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".to_string();
        let key = b"0123456789abcdef0123456789abcdef";
        assert!(matches!(seal("x", &[classical], key), Err(SecretError::Key(_))));
    }

    #[test]
    fn two_seals_of_one_plaintext_differ_but_hmac_matches() {
        let identity = age::pq::Identity::generate();
        let recipients = vec![identity.to_public().to_string()];
        let key = b"0123456789abcdef0123456789abcdef";
        let a = seal("x", &recipients, key).unwrap();
        let b = seal("x", &recipients, key).unwrap();
        assert_ne!(a["age"], b["age"]);
        assert_eq!(a["hmac"], b["hmac"]);
    }

    #[test]
    fn a_secret_prints_no_plaintext() {
        let s = Secret("hunter2".into());
        assert!(!format!("{s:?} {s}").contains("hunter2"));
    }
}
