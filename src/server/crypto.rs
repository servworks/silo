use std::{fmt, path::Path};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Context, Result, anyhow, bail};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Kek {
    version: i32,
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for Kek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kek")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl Kek {
    pub fn from_bytes(version: i32, key: [u8; 32]) -> Self {
        Self {
            version,
            key: Zeroizing::new(key),
        }
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("reading S3 KEK file {}", path.display()))?,
        );
        let key = Zeroizing::new(
            parse_kek_bytes(&raw)
                .with_context(|| format!("parsing S3 KEK file {}", path.display()))?,
        );
        Ok(Self::from_bytes(1, *key))
    }

    pub fn version(&self) -> i32 {
        self.version
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let cipher = Aes256Gcm::new_from_slice(self.key.as_ref())
            .map_err(|e| anyhow!("invalid KEK: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::fill(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("AEAD encryption failed"))?;
        Ok((ciphertext, nonce_bytes.to_vec()))
    }

    pub fn open(
        &self,
        aad: &[u8],
        ciphertext: &[u8],
        nonce_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let nonce_arr: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid AEAD nonce length"))?;
        let cipher = Aes256Gcm::new_from_slice(self.key.as_ref())
            .map_err(|e| anyhow!("invalid KEK: {e}"))?;
        let nonce = Nonce::from(nonce_arr);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("AEAD decryption failed (wrong KEK or tampered ciphertext)"))?;
        Ok(Zeroizing::new(plaintext))
    }
}

pub fn generate_kek_b64() -> String {
    let mut buf = Zeroizing::new([0u8; 32]);
    rand::fill(&mut *buf);
    URL_SAFE_NO_PAD.encode(*buf)
}

pub fn parse_kek_bytes(raw: &[u8]) -> Result<[u8; 32]> {
    if raw.len() == 32 {
        return raw.try_into().map_err(|_| anyhow!("invalid KEK length"));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        for decoded in [
            URL_SAFE_NO_PAD.decode(trimmed).ok(),
            STANDARD.decode(trimmed).ok(),
            hex::decode(trimmed).ok(),
        ]
        .into_iter()
        .flatten()
        {
            let decoded = Zeroizing::new(decoded);
            if decoded.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&decoded);
                return Ok(out);
            }
        }
    }
    bail!("S3 KEK must be 32 raw bytes or base64/base64url/hex-encoded 32 bytes")
}

pub fn s3_key_aad(access_key_id: &str, subject: &str) -> Vec<u8> {
    format!("silo:s3-key:v1:{access_key_id}:{subject}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kek_roundtrip_and_tamper_rejection() {
        let b64 = generate_kek_b64();
        let kek = Kek::from_bytes(1, parse_kek_bytes(b64.as_bytes()).unwrap());
        let aad = s3_key_aad("SILOTESTKEY", "alice");
        let secret = b"super-secret-s3-key-material-0123456789";

        let (ct, nonce) = kek.seal(&aad, secret).unwrap();
        let pt = kek.open(&aad, &ct, &nonce).unwrap();
        assert_eq!(pt.as_slice(), secret);

        assert!(
            kek.open(&s3_key_aad("SILOTESTKEY", "bob"), &ct, &nonce)
                .is_err()
        );

        let other_kek = Kek::from_bytes(1, [7u8; 32]);
        assert!(other_kek.open(&aad, &ct, &nonce).is_err());
    }
}
