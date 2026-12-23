use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{AeadCore, Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use zeroize::Zeroizing;

use crate::storage;

const ENC_PREFIX: &str = "enc:v1:";

static CACHED_KEY: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();

fn key_file_path() -> PathBuf {
    storage::app_data_dir().join(".master.key")
}

#[cfg(not(windows))]
fn load_or_create_keyring_key() -> Result<Zeroizing<[u8; 32]>, String> {
    let entry = keyring::Entry::new("animeshield", "master-key")
        .map_err(|e| format!("keyring init failed: {e}"))?;
    match entry.get_password() {
        Ok(b64_str) => {
            let raw = B64
                .decode(b64_str.trim())
                .map_err(|e| format!("keyring key decode failed: {e}"))?;
            if raw.len() != 32 {
                return Err("keyring key has invalid length".into());
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&raw);
            Ok(key)
        }
        Err(keyring::Error::NoEntry) => {
            // Reuse existing local key file if migrating from file fallback.
            let path = key_file_path();
            let key = if let Ok(bytes) = fs::read(&path)
                && bytes.len() == 32
            {
                let mut k = Zeroizing::new([0u8; 32]);
                k.copy_from_slice(&bytes);
                k
            } else {
                Zeroizing::new(generate_key_bytes())
            };
            let encoded = B64.encode(*key);
            entry
                .set_password(&encoded)
                .map_err(|e| format!("keyring store failed: {e}"))?;
            Ok(key)
        }
        Err(e) => Err(format!("keyring unavailable: {e}")),
    }
}

fn generate_key_bytes() -> [u8; 32] {
    let raw = Aes256Gcm::generate_key(&mut OsRng);
    let mut out = [0u8; 32];
    out.copy_from_slice(raw.as_slice());
    out
}

fn load_or_create_master_key() -> Result<Zeroizing<[u8; 32]>, String> {
    if let Some(cached) = CACHED_KEY.get() {
        return Ok(Zeroizing::new(**cached));
    }

    #[cfg(not(windows))]
    let key = match load_or_create_keyring_key() {
        Ok(k) => k,
        Err(err) => {
            // Only fall back to local key file if keyring has no usable backend and file exists,
            // or if there is no keyring at all; never overwrite an existing locked keyring key.
            let path = key_file_path();
            if let Ok(bytes) = fs::read(&path)
                && bytes.len() == 32
            {
                let mut k = Zeroizing::new([0u8; 32]);
                k.copy_from_slice(&bytes);
                k
            } else {
                return Err(err);
            }
        }
    };

    #[cfg(windows)]
    let key = {
        let path = key_file_path();
        if let Ok(bytes) = fs::read(&path)
            && bytes.len() == 32
        {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&bytes);
            k
        } else {
            let k = Zeroizing::new(generate_key_bytes());
            let _ = storage::atomic_write_public(&path, &*k, true);
            k
        }
    };

    let _ = CACHED_KEY.set(Zeroizing::new(*key));
    Ok(key)
}

/// Encrypts UTF-8 plaintext with AES-256-GCM, returning an error instead of failing open to plaintext.
pub fn try_encrypt_string(plaintext: &str) -> Result<String, String> {
    let key = load_or_create_master_key()?;
    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|e| format!("cipher init failed: {e}"))?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ct = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| format!("encryption failed: {e}"))?;
    let mut blob = Vec::with_capacity(12 + ct.len());
    blob.extend_from_slice(nonce.as_slice());
    blob.extend_from_slice(&ct);
    Ok(format!("{ENC_PREFIX}{}", B64.encode(blob)))
}

/// Encrypts UTF-8 plaintext with AES-256-GCM. Returns `"enc:v1:<base64(nonce||ciphertext)>"`.
#[allow(dead_code)]
pub fn encrypt_string(plaintext: &str) -> String {
    match try_encrypt_string(plaintext) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("animeshield: {e}");
            plaintext.to_string()
        }
    }
}

/// Decrypts strings prefixed with `"enc:v1:"`. Legacy plaintext strings are returned as-is.
pub fn decrypt_string(input: &str) -> Option<String> {
    let Some(rest) = input.strip_prefix(ENC_PREFIX) else {
        return Some(input.to_string());
    };
    let blob = B64.decode(rest.trim()).ok()?;
    if blob.len() < 13 {
        return None;
    }
    let key = load_or_create_master_key().ok()?;
    let cipher = Aes256Gcm::new_from_slice(&*key).ok()?;
    let nonce = Nonce::from_slice(&blob[..12]);
    let pt = cipher.decrypt(nonce, &blob[12..]).ok()?;
    String::from_utf8(pt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_encrypt_decrypt_roundtrip_and_plaintext_passthrough() {
        let secret = "https://example.com/sub/secret-token";
        // Plaintext passthrough for legacy files
        assert_eq!(decrypt_string(secret).as_deref(), Some(secret));

        // Reject malformed/truncated enc:v1: payloads
        assert!(decrypt_string("enc:v1:!!!not-base64!!!").is_none());
        assert!(decrypt_string(&format!("{ENC_PREFIX}{}", B64.encode([0u8; 8]))).is_none());

        let key = Zeroizing::new(generate_key_bytes());
        let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = cipher.encrypt(&nonce, secret.as_bytes()).unwrap();
        let mut blob = Vec::with_capacity(12 + ct.len());
        blob.extend_from_slice(nonce.as_slice());
        blob.extend_from_slice(&ct);
        let encoded = B64.encode(&blob);
        let decoded = B64.decode(&encoded).unwrap();
        assert_eq!(decoded.len(), 12 + ct.len());
        let pt = cipher
            .decrypt(Nonce::from_slice(&decoded[..12]), &decoded[12..])
            .unwrap();
        assert_eq!(String::from_utf8(pt).unwrap(), secret);
    }
}
