use crate::error::{BreakerError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub type PublicKeyText = String;

const IDENTITY_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub public_key: PublicKeyText,
    signing_key: SigningKey,
}

#[derive(Debug, Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    public_key: String,
    private_key: String,
}

impl Identity {
    pub fn generate() -> Self {
        let mut secret = [0_u8; 32];
        getrandom::fill(&mut secret).expect("OS randomness is unavailable");
        let signing_key = SigningKey::from_bytes(&secret);
        let public_key = encode_public_key(&signing_key.verifying_key());
        Self {
            public_key,
            signing_key,
        }
    }

    /// Deterministic identity, used to pin cross-implementation protocol vectors.
    #[cfg(test)]
    pub(crate) fn from_secret(secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret);
        Self {
            public_key: encode_public_key(&signing_key.verifying_key()),
            signing_key,
        }
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn verify(public_key: &str, message: &[u8], signature: &[u8; 64]) -> Result<()> {
        let verifying_key = decode_public_key(public_key)?;
        let signature = ed25519_dalek::Signature::from_bytes(signature);
        verifying_key
            .verify_strict(message, &signature)
            .map_err(|error| BreakerError::Crypto(error.to_string()))
    }

    pub fn validate_public_key(public_key: &str) -> Result<()> {
        decode_public_key(public_key).map(|_| ())
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        let file = IdentityFile {
            version: IDENTITY_VERSION,
            public_key: self.public_key.clone(),
            private_key: encode_bytes(self.signing_key.to_bytes()),
        };
        let content = toml::to_string_pretty(&file)?;
        write_private_file(path, content.as_bytes())
    }

    pub(crate) fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                BreakerError::NotInitialized
            } else {
                BreakerError::Io(error)
            }
        })?;
        let file: IdentityFile = toml::from_str(&content)?;
        if file.version != IDENTITY_VERSION {
            return Err(BreakerError::InvalidToken(format!(
                "unsupported identity version {}",
                file.version
            )));
        }
        let private_key = decode_bytes(&file.private_key, 32)?;
        let mut secret = [0_u8; 32];
        secret.copy_from_slice(&private_key);
        let signing_key = SigningKey::from_bytes(&secret);
        let expected_public = encode_public_key(&signing_key.verifying_key());
        if expected_public != file.public_key {
            return Err(BreakerError::Crypto(
                "identity public key does not match private key".to_owned(),
            ));
        }
        Ok(Self {
            public_key: file.public_key,
            signing_key,
        })
    }
}

pub(crate) fn encode_bytes(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn decode_bytes(value: &str, expected_len: usize) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|error| BreakerError::InvalidToken(error.to_string()))?;
    if bytes.len() != expected_len {
        return Err(BreakerError::InvalidToken(format!(
            "expected {expected_len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

pub(crate) fn encode_public_key(key: &VerifyingKey) -> String {
    format!("brpk_{}", encode_bytes(key.to_bytes()))
}

pub(crate) fn decode_public_key(value: &str) -> Result<VerifyingKey> {
    let encoded = value
        .strip_prefix("brpk_")
        .ok_or_else(|| BreakerError::InvalidPublicKey("missing brpk_ prefix".to_owned()))?;
    let bytes = decode_bytes(encoded, 32)
        .map_err(|error| BreakerError::InvalidPublicKey(error.to_string()))?;
    let mut key = [0_u8; 32];
    key.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&key)
        .map_err(|error| BreakerError::InvalidPublicKey(error.to_string()))
}

pub(crate) fn random_id(prefix: &str) -> String {
    let mut bytes = [0_u8; 12];
    getrandom::fill(&mut bytes).expect("OS randomness is unavailable");
    format!("{prefix}{}", encode_bytes(bytes))
}

/// 256 bits of URL- and HTML-attribute-safe randomness. Used for the local
/// console's per-process session token; the restricted alphabet is relied upon
/// when the token is substituted into the served HTML.
pub fn random_secret(prefix: &str) -> String {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).expect("OS randomness is unavailable");
    format!("{prefix}{}", encode_bytes(bytes))
}

/// Atomic, owner-only write: temp file with `0600`, fsync, then rename. Every
/// file under the Breaker home goes through this — `RELIABILITY.md` requires
/// that an interrupted write cannot corrupt state.
pub(crate) fn write_private_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp_path = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(temp_path, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
