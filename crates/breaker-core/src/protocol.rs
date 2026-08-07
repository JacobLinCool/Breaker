use crate::crypto::{Identity, random_id};
use crate::error::{BreakerError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::{de::from_reader, ser::into_writer};
use serde::{Deserialize, Serialize};
use std::io::Cursor;

const REQUEST_PREFIX: &str = "BRREQ1-";
const GRANT_PREFIX: &str = "BRGRANT1-";
const SIGNATURE_LEN: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub payload: RequestPayload,
    signature: [u8; SIGNATURE_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestPayload {
    pub version: u8,
    pub request_id: String,
    pub requester: String,
    pub partner: String,
    pub policy_id: String,
    pub period_start: u64,
    pub grant_index: u32,
    pub max_turns: u32,
    pub grant_expiry_secs: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSpec {
    pub partner: String,
    pub policy_id: String,
    pub period_start: u64,
    pub grant_index: u32,
    pub max_turns: u32,
    pub grant_expiry_secs: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub payload: GrantPayload,
    signature: [u8; SIGNATURE_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantPayload {
    pub version: u8,
    pub grant_id: String,
    pub request_id: String,
    pub requester: String,
    pub issuer: String,
    pub policy_id: String,
    pub period_start: u64,
    pub grant_index: u32,
    pub turns: u32,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct RequestWire<'a>(
    u8,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    u64,
    u32,
    u32,
    u64,
    u64,
    u64,
);

#[derive(Serialize, Deserialize)]
struct GrantWire<'a>(
    u8,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    u64,
    u32,
    u32,
    u64,
    u64,
);

#[derive(Serialize, Deserialize)]
struct RequestWireOwned(
    u8,
    String,
    String,
    String,
    String,
    u64,
    u32,
    u32,
    u64,
    u64,
    u64,
);

#[derive(Serialize, Deserialize)]
struct GrantWireOwned(
    u8,
    String,
    String,
    String,
    String,
    String,
    u64,
    u32,
    u32,
    u64,
    u64,
);

impl Request {
    pub fn create(identity: &Identity, spec: RequestSpec) -> Self {
        let payload = RequestPayload {
            version: 1,
            request_id: random_id("req_"),
            requester: identity.public_key.clone(),
            partner: spec.partner,
            policy_id: spec.policy_id,
            period_start: spec.period_start,
            grant_index: spec.grant_index,
            max_turns: spec.max_turns,
            grant_expiry_secs: spec.grant_expiry_secs,
            issued_at: spec.issued_at,
            expires_at: spec.expires_at,
        };
        let bytes = encode_request_payload(&payload).expect("request payload is serializable");
        Self {
            signature: identity.sign(&bytes),
            payload,
        }
    }

    pub fn encode(&self) -> Result<String> {
        encode_token(
            REQUEST_PREFIX,
            &encode_request_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn decode(token: &str) -> Result<Self> {
        let (payload_bytes, signature) = decode_token(REQUEST_PREFIX, token)?;
        let wire: RequestWireOwned = from_reader(Cursor::new(payload_bytes.as_slice()))
            .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
        let payload = RequestPayload {
            version: wire.0,
            request_id: wire.1,
            requester: wire.2,
            partner: wire.3,
            policy_id: wire.4,
            period_start: wire.5,
            grant_index: wire.6,
            max_turns: wire.7,
            grant_expiry_secs: wire.8,
            issued_at: wire.9,
            expires_at: wire.10,
        };
        if payload.version != 1 {
            return Err(BreakerError::InvalidToken(format!(
                "unsupported request version {}",
                payload.version
            )));
        }
        Ok(Self { payload, signature })
    }

    pub fn verify(&self) -> Result<()> {
        Identity::verify(
            &self.payload.requester,
            &encode_request_payload(&self.payload)?,
            &self.signature,
        )
    }
}

impl Grant {
    pub fn create(
        issuer: &Identity,
        request: &Request,
        turns: u32,
        issued_at: u64,
        expires_at: u64,
    ) -> Self {
        let payload = GrantPayload {
            version: 1,
            grant_id: random_id("gr_"),
            request_id: request.payload.request_id.clone(),
            requester: request.payload.requester.clone(),
            issuer: issuer.public_key.clone(),
            policy_id: request.payload.policy_id.clone(),
            period_start: request.payload.period_start,
            grant_index: request.payload.grant_index,
            turns,
            issued_at,
            expires_at,
        };
        let bytes = encode_grant_payload(&payload).expect("grant payload is serializable");
        Self {
            signature: issuer.sign(&bytes),
            payload,
        }
    }

    pub fn encode(&self) -> Result<String> {
        encode_token(
            GRANT_PREFIX,
            &encode_grant_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn decode(token: &str) -> Result<Self> {
        let (payload_bytes, signature) = decode_token(GRANT_PREFIX, token)?;
        let wire: GrantWireOwned = from_reader(Cursor::new(payload_bytes.as_slice()))
            .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
        let payload = GrantPayload {
            version: wire.0,
            grant_id: wire.1,
            request_id: wire.2,
            requester: wire.3,
            issuer: wire.4,
            policy_id: wire.5,
            period_start: wire.6,
            grant_index: wire.7,
            turns: wire.8,
            issued_at: wire.9,
            expires_at: wire.10,
        };
        if payload.version != 1 {
            return Err(BreakerError::InvalidToken(format!(
                "unsupported grant version {}",
                payload.version
            )));
        }
        Ok(Self { payload, signature })
    }

    pub fn verify(&self) -> Result<()> {
        Identity::verify(
            &self.payload.issuer,
            &encode_grant_payload(&self.payload)?,
            &self.signature,
        )
    }
}

fn encode_request_payload(payload: &RequestPayload) -> Result<Vec<u8>> {
    let wire = RequestWire(
        payload.version,
        &payload.request_id,
        &payload.requester,
        &payload.partner,
        &payload.policy_id,
        payload.period_start,
        payload.grant_index,
        payload.max_turns,
        payload.grant_expiry_secs,
        payload.issued_at,
        payload.expires_at,
    );
    let mut bytes = Vec::new();
    into_writer(&wire, &mut bytes).map_err(|error| BreakerError::CborEncode(error.to_string()))?;
    Ok(bytes)
}

fn encode_grant_payload(payload: &GrantPayload) -> Result<Vec<u8>> {
    let wire = GrantWire(
        payload.version,
        &payload.grant_id,
        &payload.request_id,
        &payload.requester,
        &payload.issuer,
        &payload.policy_id,
        payload.period_start,
        payload.grant_index,
        payload.turns,
        payload.issued_at,
        payload.expires_at,
    );
    let mut bytes = Vec::new();
    into_writer(&wire, &mut bytes).map_err(|error| BreakerError::CborEncode(error.to_string()))?;
    Ok(bytes)
}

fn encode_token(prefix: &str, payload: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Result<String> {
    let mut bytes = Vec::with_capacity(payload.len() + SIGNATURE_LEN);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(signature);
    Ok(format!(
        "{prefix}{}",
        URL_SAFE_NO_PAD.encode(bytes.as_slice())
    ))
}

fn decode_token(prefix: &str, token: &str) -> Result<(Vec<u8>, [u8; SIGNATURE_LEN])> {
    let encoded = token
        .strip_prefix(prefix)
        .ok_or_else(|| BreakerError::InvalidToken(format!("expected {prefix} prefix")))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|error| BreakerError::InvalidToken(error.to_string()))?;
    if bytes.len() <= SIGNATURE_LEN {
        return Err(BreakerError::InvalidToken("empty payload".to_owned()));
    }
    let payload_len = bytes.len() - SIGNATURE_LEN;
    let mut signature = [0_u8; SIGNATURE_LEN];
    signature.copy_from_slice(&bytes[payload_len..]);
    Ok((bytes[..payload_len].to_vec(), signature))
}
