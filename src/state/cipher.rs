use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow};
use base64::Engine;
use std::path::Path;
use zeroize::Zeroizing;

pub struct RuntimeStateCipher {
    cipher: Aes256Gcm,
}

impl RuntimeStateCipher {
    pub fn load(path: &Path) -> Result<Self> {
        const LABEL: &str = "Node state encryption key";
        const LIMIT: usize = 128;
        let encoding = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        if let Err(error) = std::fs::symlink_metadata(path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error).context("inspect Node state encryption key");
            }
            let mut key = Zeroizing::new([0_u8; 32]);
            getrandom::fill(&mut key[..]).context("secure randomness unavailable")?;
            let encoded = Zeroizing::new(encoding.encode(&key[..]));
            crate::secure_file::write_private_new(path, LABEL, encoded.as_bytes(), LIMIT)?;
        }
        let encoded = crate::secure_file::read_private_string(path, LABEL, LIMIT)?;
        let decoded = Zeroizing::new(
            encoding
                .decode(encoded.as_bytes())
                .map_err(|_| anyhow!("Node state encryption key is invalid"))?,
        );
        let cipher = Aes256Gcm::new_from_slice(&decoded)
            .map_err(|_| anyhow!("Node state encryption key is invalid"))?;
        Ok(Self { cipher })
    }

    pub fn encrypt_runtime_secret(
        &self,
        runtime_id: &str,
        owner: &str,
        secret: &crate::access::RuntimeAccessSecret,
    ) -> Result<Vec<u8>> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).context("secure randomness unavailable")?;
        let aad = runtime_secret_aad(runtime_id, owner);
        let ciphertext = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: secret.expose().as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("Runtime state encryption failed"))?;
        let mut envelope = nonce.to_vec();
        envelope.extend_from_slice(&ciphertext);
        Ok(envelope)
    }

    pub fn decrypt_runtime_secret(
        &self,
        runtime_id: &str,
        owner: &str,
        envelope: &[u8],
    ) -> Result<crate::access::RuntimeAccessSecret> {
        let (nonce, ciphertext) = envelope
            .split_at_checked(12)
            .context("stored Runtime secret is invalid")?;
        let aad = runtime_secret_aad(runtime_id, owner);
        let decoded = self
            .cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("Runtime state decryption failed"))?;
        let decoded = Zeroizing::new(decoded);
        let value = std::str::from_utf8(&decoded)
            .map_err(|_| anyhow!("stored Runtime secret is invalid"))?;
        crate::access::RuntimeAccessSecret::from_encoded(value.to_owned())
            .map_err(|_| anyhow!("stored Runtime secret is invalid"))
    }
}

fn runtime_secret_aad(runtime: &str, owner: &str) -> Vec<u8> {
    let mut aad = b"praxis-node-runtime-state-secret-v1\0".to_vec();
    aad.extend_from_slice(&(runtime.len() as u64).to_be_bytes());
    aad.extend_from_slice(runtime.as_bytes());
    aad.extend_from_slice(owner.as_bytes());
    aad
}
