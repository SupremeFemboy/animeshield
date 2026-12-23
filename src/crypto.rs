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

/// Encrypts UTF-8 plaintext with AES-256-GCM. Returns `"enc:v1:<base64(nonce||ciphertext)>"`.
pub fn encrypt_string(plaintext: &str) -> String {
    let Ok(key) = load_or_create_master_key() else {
        eprintln!("animeshield: master key unavailable; refusing to overwrite with a new key");
        return plaintext.to_string();
    };
    let Ok(cipher) = Aes256Gcm::new_from_slice(&*key) else {
        return plaintext.to_string();
    };
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let Ok(ct) = cipher.encrypt(&nonce, plaintext.as_bytes()) else {
        return plaintext.to_string();
    };
    let mut blob = Vec::with_capacity(12 + ct.len());
    blob.extend_from_slice(nonce.as_slice());
    blob.extend_from_slice(&ct);
    format!("{ENC_PREFIX}{}", B64.encode(blob))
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

        let key = Zeroizing::new(generate_key_bytes());
        let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = cipher.encrypt(&nonce, secret.as_bytes()).unwrap();
        let pt = cipher.decrypt(&nonce, ct.as_slice()).unwrap();
        assert_eq!(String::from_utf8(pt).unwrap(), secret);
    }
}
