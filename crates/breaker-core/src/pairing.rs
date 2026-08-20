use crate::crypto::{Identity, decode_bytes, encode_bytes, random_id};
use crate::error::{BreakerError, Result};
use crate::preferences::validate_display_name;
use ciborium::{de::from_reader, ser::into_writer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Cursor;

const PAIRING_PREFIX: &str = "BRPAIR1-";
const PAIRING_VERSION: u8 = 1;
const SIGNATURE_LEN: usize = 64;
pub const DEFAULT_PAIRING_TTL_SECS: u64 = 10 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingCode {
    pub payload: PairingPayload,
    signature: [u8; SIGNATURE_LEN],
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PairingPayload {
    pub version: u8,
    pub pairing_id: String,
    pub public_key: String,
    pub display_name: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Serialize)]
struct PairingWire<'a>(u8, &'a str, &'a str, &'a str, u64, u64);

#[derive(Deserialize)]
struct PairingWireOwned(u8, String, String, String, u64, u64);

impl PairingCode {
    pub fn create(identity: &Identity, display_name: &str, now: u64) -> Result<Self> {
        validate_display_name(display_name)?;
        let payload = PairingPayload {
            version: PAIRING_VERSION,
            pairing_id: random_id("pair_"),
            public_key: identity.public_key.clone(),
            display_name: display_name.to_owned(),
            issued_at: now,
            expires_at: now.saturating_add(DEFAULT_PAIRING_TTL_SECS),
        };
        let bytes = encode_payload(&payload)?;
        Ok(Self {
            signature: identity.sign(&bytes),
            payload,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_payload(identity: &Identity, payload: PairingPayload) -> Result<Self> {
        validate_payload(&payload)?;
        let bytes = encode_payload(&payload)?;
        Ok(Self {
            signature: identity.sign(&bytes),
            payload,
        })
    }

    #[cfg(test)]
    pub(crate) fn payload_bytes(&self) -> Result<Vec<u8>> {
        encode_payload(&self.payload)
    }

    pub fn encode(&self) -> Result<String> {
        let mut bytes = encode_payload(&self.payload)?;
        bytes.extend_from_slice(&self.signature);
        Ok(format!("{PAIRING_PREFIX}{}", encode_bytes(bytes)))
    }

    pub fn decode(token: &str) -> Result<Self> {
        let encoded = token
            .strip_prefix(PAIRING_PREFIX)
            .ok_or_else(|| BreakerError::InvalidToken("missing BRPAIR1 prefix".to_owned()))?;
        let bytes = decode_bytes_any(encoded)?;
        if bytes.len() <= SIGNATURE_LEN {
            return Err(BreakerError::InvalidToken(
                "pairing code is shorter than its signature".to_owned(),
            ));
        }
        let split = bytes.len() - SIGNATURE_LEN;
        let payload_bytes = &bytes[..split];
        let mut signature = [0_u8; SIGNATURE_LEN];
        signature.copy_from_slice(&bytes[split..]);
        let wire: PairingWireOwned = from_reader(Cursor::new(payload_bytes))
            .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
        let payload = PairingPayload {
            version: wire.0,
            pairing_id: wire.1,
            public_key: wire.2,
            display_name: wire.3,
            issued_at: wire.4,
            expires_at: wire.5,
        };
        validate_payload(&payload)?;
        let code = Self { payload, signature };
        code.verify()?;
        Ok(code)
    }

    pub fn verify(&self) -> Result<()> {
        validate_payload(&self.payload)?;
        Identity::verify(
            &self.payload.public_key,
            &encode_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn inspect(&self, now: u64) -> Result<()> {
        self.verify()?;
        if now < self.payload.issued_at || now >= self.payload.expires_at {
            return Err(BreakerError::PairingExpired);
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.payload.public_key.as_bytes());
        digest[..6]
            .chunks(2)
            .map(|chunk| format!("{:02X}{:02X}", chunk[0], chunk[1]))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn encode_payload(payload: &PairingPayload) -> Result<Vec<u8>> {
    let wire = PairingWire(
        payload.version,
        &payload.pairing_id,
        &payload.public_key,
        &payload.display_name,
        payload.issued_at,
        payload.expires_at,
    );
    let mut bytes = Vec::new();
    into_writer(&wire, &mut bytes).map_err(|error| BreakerError::CborEncode(error.to_string()))?;
    Ok(bytes)
}

fn validate_payload(payload: &PairingPayload) -> Result<()> {
    if payload.version != PAIRING_VERSION
        || !payload.pairing_id.starts_with("pair_")
        || payload.expires_at <= payload.issued_at
        || payload.expires_at - payload.issued_at > DEFAULT_PAIRING_TTL_SECS
    {
        return Err(BreakerError::InvalidToken(
            "invalid pairing payload".to_owned(),
        ));
    }
    Identity::validate_public_key(&payload.public_key)?;
    validate_display_name(&payload.display_name)
}

fn decode_bytes_any(value: &str) -> Result<Vec<u8>> {
    // Reuse the strict base64url decoder while deriving the decoded length from
    // the alphabet. The result is revalidated by CBOR arity and signature.
    let expected = value.len().saturating_mul(3) / 4;
    decode_bytes(value, expected).or_else(|_| decode_bytes(value, expected.saturating_sub(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_pairing_codes_round_trip_and_expire() {
        let identity = Identity::generate();
        let code = PairingCode::create(&identity, "Alice", 1_000).expect("create");
        let decoded = PairingCode::decode(&code.encode().expect("encode")).expect("decode");
        assert_eq!(decoded.payload.display_name, "Alice");
        decoded.inspect(1_599).expect("still valid");
        assert!(matches!(
            decoded.inspect(1_600),
            Err(BreakerError::PairingExpired)
        ));
        assert_eq!(decoded.fingerprint().split_whitespace().count(), 3);
    }

    #[test]
    fn pairing_tampering_is_rejected() {
        let identity = Identity::generate();
        let mut code = PairingCode::create(&identity, "Alice", 1_000).expect("create");
        code.payload.display_name = "Mallory".to_owned();
        assert!(code.verify().is_err());
    }
}
