use crate::crypto::{Identity, decode_bytes, encode_bytes, random_id};
use crate::error::{BreakerError, Result};
use crate::preferences::{validate_display_name, validate_relay_url};
use ciborium::{de::from_reader, ser::into_writer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use url::Url;

const INVITATION_PREFIX: &str = "BRPAIR1-";
const ACCEPTANCE_PREFIX: &str = "BRPAIRACCEPT1-";
const PAIRING_VERSION: u8 = 1;
const SIGNATURE_LEN: usize = 64;
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LENGTH: usize = 12;
pub const DEFAULT_PAIRING_TTL_SECS: u64 = 10 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingInvitation {
    pub payload: PairingInvitationPayload,
    signature: [u8; SIGNATURE_LEN],
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PairingInvitationPayload {
    pub version: u8,
    pub pairing_id: String,
    pub requester: String,
    pub requester_display_name: String,
    pub relay_origin: String,
    pub code_hash: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingAcceptance {
    pub payload: PairingAcceptancePayload,
    signature: [u8; SIGNATURE_LEN],
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PairingAcceptancePayload {
    pub version: u8,
    pub pairing_id: String,
    pub requester: String,
    pub partner: String,
    pub partner_display_name: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Serialize)]
struct InvitationWire<'a>(u8, &'a str, &'a str, &'a str, &'a str, &'a str, u64, u64);

#[derive(Deserialize)]
struct InvitationWireOwned(u8, String, String, String, String, String, u64, u64);

#[derive(Serialize)]
struct AcceptanceWire<'a>(u8, &'a str, &'a str, &'a str, &'a str, u64, u64);

#[derive(Deserialize)]
struct AcceptanceWireOwned(u8, String, String, String, String, u64, u64);

impl PairingInvitation {
    pub fn create(
        identity: &Identity,
        display_name: &str,
        relay_url: &str,
        code_hash: &str,
        now: u64,
    ) -> Result<Self> {
        let payload = PairingInvitationPayload {
            version: PAIRING_VERSION,
            pairing_id: random_id("pair_"),
            requester: identity.public_key.clone(),
            requester_display_name: display_name.to_owned(),
            relay_origin: canonical_relay_origin(relay_url)?,
            code_hash: code_hash.to_owned(),
            issued_at: now,
            expires_at: now.saturating_add(DEFAULT_PAIRING_TTL_SECS),
        };
        Self::from_payload(identity, payload)
    }

    pub(crate) fn from_payload(
        identity: &Identity,
        payload: PairingInvitationPayload,
    ) -> Result<Self> {
        validate_invitation_payload(&payload)?;
        if payload.requester != identity.public_key {
            return Err(BreakerError::InvalidToken(
                "pairing invitation requester does not match signer".to_owned(),
            ));
        }
        let bytes = encode_invitation_payload(&payload)?;
        Ok(Self {
            signature: identity.sign(&bytes),
            payload,
        })
    }

    #[cfg(test)]
    pub(crate) fn payload_bytes(&self) -> Result<Vec<u8>> {
        encode_invitation_payload(&self.payload)
    }

    pub fn encode(&self) -> Result<String> {
        encode_signed(
            INVITATION_PREFIX,
            encode_invitation_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn decode(token: &str) -> Result<Self> {
        let (payload_bytes, signature) = decode_signed(token, INVITATION_PREFIX)?;
        let wire: InvitationWireOwned = from_reader(Cursor::new(&payload_bytes))
            .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
        let payload = PairingInvitationPayload {
            version: wire.0,
            pairing_id: wire.1,
            requester: wire.2,
            requester_display_name: wire.3,
            relay_origin: wire.4,
            code_hash: wire.5,
            issued_at: wire.6,
            expires_at: wire.7,
        };
        validate_invitation_payload(&payload)?;
        let invitation = Self { payload, signature };
        invitation.verify()?;
        Ok(invitation)
    }

    pub fn verify(&self) -> Result<()> {
        validate_invitation_payload(&self.payload)?;
        Identity::verify(
            &self.payload.requester,
            &encode_invitation_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn inspect(&self, now: u64) -> Result<()> {
        self.verify()?;
        inspect_window(self.payload.issued_at, self.payload.expires_at, now)
    }

    pub fn requester_fingerprint(&self) -> String {
        fingerprint(&self.payload.requester)
    }
}

impl PairingAcceptance {
    pub fn create(
        partner: &Identity,
        invitation: &PairingInvitation,
        display_name: &str,
        now: u64,
    ) -> Result<Self> {
        invitation.inspect(now)?;
        let payload = PairingAcceptancePayload {
            version: PAIRING_VERSION,
            pairing_id: invitation.payload.pairing_id.clone(),
            requester: invitation.payload.requester.clone(),
            partner: partner.public_key.clone(),
            partner_display_name: display_name.to_owned(),
            issued_at: now,
            expires_at: invitation.payload.expires_at,
        };
        Self::from_payload(partner, payload)
    }

    pub(crate) fn from_payload(
        partner: &Identity,
        payload: PairingAcceptancePayload,
    ) -> Result<Self> {
        validate_acceptance_payload(&payload)?;
        if payload.partner != partner.public_key {
            return Err(BreakerError::InvalidToken(
                "pairing acceptance partner does not match signer".to_owned(),
            ));
        }
        let bytes = encode_acceptance_payload(&payload)?;
        Ok(Self {
            signature: partner.sign(&bytes),
            payload,
        })
    }

    #[cfg(test)]
    pub(crate) fn payload_bytes(&self) -> Result<Vec<u8>> {
        encode_acceptance_payload(&self.payload)
    }

    pub fn encode(&self) -> Result<String> {
        encode_signed(
            ACCEPTANCE_PREFIX,
            encode_acceptance_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn decode(token: &str) -> Result<Self> {
        let (payload_bytes, signature) = decode_signed(token, ACCEPTANCE_PREFIX)?;
        let wire: AcceptanceWireOwned = from_reader(Cursor::new(&payload_bytes))
            .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
        let payload = PairingAcceptancePayload {
            version: wire.0,
            pairing_id: wire.1,
            requester: wire.2,
            partner: wire.3,
            partner_display_name: wire.4,
            issued_at: wire.5,
            expires_at: wire.6,
        };
        validate_acceptance_payload(&payload)?;
        let acceptance = Self { payload, signature };
        acceptance.verify()?;
        Ok(acceptance)
    }

    pub fn verify(&self) -> Result<()> {
        validate_acceptance_payload(&self.payload)?;
        Identity::verify(
            &self.payload.partner,
            &encode_acceptance_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn inspect_for(&self, invitation: &PairingInvitation, now: u64) -> Result<()> {
        self.verify()?;
        invitation.inspect(now)?;
        if self.payload.pairing_id != invitation.payload.pairing_id
            || self.payload.requester != invitation.payload.requester
            || self.payload.issued_at < invitation.payload.issued_at
            || self.payload.expires_at != invitation.payload.expires_at
        {
            return Err(BreakerError::InvalidToken(
                "pairing acceptance does not match its invitation".to_owned(),
            ));
        }
        if self.payload.partner == invitation.payload.requester {
            return Err(BreakerError::InvalidToken(
                "cannot pair this identity with itself".to_owned(),
            ));
        }
        inspect_window(self.payload.issued_at, self.payload.expires_at, now)
    }

    pub fn partner_fingerprint(&self) -> String {
        fingerprint(&self.payload.partner)
    }
}

pub fn generate_pairing_code() -> String {
    let mut random = [0_u8; CODE_LENGTH];
    getrandom::fill(&mut random).expect("OS randomness is unavailable");
    random
        .iter()
        .map(|byte| CODE_ALPHABET[(byte & 31) as usize] as char)
        .collect()
}

pub fn normalize_pairing_code(value: &str) -> Result<String> {
    let normalized = value
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '-')
        .map(|character| character.to_ascii_uppercase())
        .collect::<String>();
    if normalized.len() != CODE_LENGTH
        || !normalized.bytes().all(|byte| CODE_ALPHABET.contains(&byte))
    {
        return Err(BreakerError::InvalidToken(
            "pairing code must contain 12 Crockford characters".to_owned(),
        ));
    }
    Ok(normalized)
}

pub fn pairing_code_hash(value: &str) -> Result<String> {
    let normalized = normalize_pairing_code(value)?;
    Ok(Sha256::digest(normalized.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub fn format_pairing_code(value: &str) -> Result<String> {
    let normalized = normalize_pairing_code(value)?;
    Ok(normalized
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).expect("pairing code is ASCII"))
        .collect::<Vec<_>>()
        .join("-"))
}

fn canonical_relay_origin(value: &str) -> Result<String> {
    validate_relay_url(value)?;
    let url = Url::parse(value).map_err(|_| BreakerError::InvalidRelayUrl)?;
    Ok(url.origin().ascii_serialization())
}

fn encode_invitation_payload(payload: &PairingInvitationPayload) -> Result<Vec<u8>> {
    let wire = InvitationWire(
        payload.version,
        &payload.pairing_id,
        &payload.requester,
        &payload.requester_display_name,
        &payload.relay_origin,
        &payload.code_hash,
        payload.issued_at,
        payload.expires_at,
    );
    let mut bytes = Vec::new();
    into_writer(&wire, &mut bytes).map_err(|error| BreakerError::CborEncode(error.to_string()))?;
    Ok(bytes)
}

fn encode_acceptance_payload(payload: &PairingAcceptancePayload) -> Result<Vec<u8>> {
    let wire = AcceptanceWire(
        payload.version,
        &payload.pairing_id,
        &payload.requester,
        &payload.partner,
        &payload.partner_display_name,
        payload.issued_at,
        payload.expires_at,
    );
    let mut bytes = Vec::new();
    into_writer(&wire, &mut bytes).map_err(|error| BreakerError::CborEncode(error.to_string()))?;
    Ok(bytes)
}

fn encode_signed(
    prefix: &str,
    mut payload: Vec<u8>,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<String> {
    payload.extend_from_slice(signature);
    Ok(format!("{prefix}{}", encode_bytes(payload)))
}

fn decode_signed(token: &str, prefix: &str) -> Result<(Vec<u8>, [u8; SIGNATURE_LEN])> {
    if token.len() > 32_768 {
        return Err(BreakerError::InvalidToken(
            "pairing token exceeds the size limit".to_owned(),
        ));
    }
    let encoded = token
        .strip_prefix(prefix)
        .ok_or_else(|| BreakerError::InvalidToken(format!("missing {prefix} prefix")))?;
    let bytes = decode_bytes(encoded, encoded.len().saturating_mul(3) / 4)?;
    if bytes.len() <= SIGNATURE_LEN {
        return Err(BreakerError::InvalidToken(
            "pairing token is shorter than its signature".to_owned(),
        ));
    }
    let split = bytes.len() - SIGNATURE_LEN;
    let mut signature = [0_u8; SIGNATURE_LEN];
    signature.copy_from_slice(&bytes[split..]);
    Ok((bytes[..split].to_vec(), signature))
}

fn validate_invitation_payload(payload: &PairingInvitationPayload) -> Result<()> {
    if payload.version != PAIRING_VERSION
        || !valid_pairing_id(&payload.pairing_id)
        || !is_lower_hex_digest(&payload.code_hash)
    {
        return Err(BreakerError::InvalidToken(
            "invalid pairing invitation payload".to_owned(),
        ));
    }
    Identity::validate_public_key(&payload.requester)?;
    validate_display_name(&payload.requester_display_name)?;
    let relay_url = format!("{}/", payload.relay_origin.trim_end_matches('/'));
    if canonical_relay_origin(&relay_url)? != payload.relay_origin {
        return Err(BreakerError::InvalidToken(
            "pairing relay origin is not canonical".to_owned(),
        ));
    }
    validate_window(payload.issued_at, payload.expires_at)
}

fn validate_acceptance_payload(payload: &PairingAcceptancePayload) -> Result<()> {
    if payload.version != PAIRING_VERSION || !valid_pairing_id(&payload.pairing_id) {
        return Err(BreakerError::InvalidToken(
            "invalid pairing acceptance payload".to_owned(),
        ));
    }
    Identity::validate_public_key(&payload.requester)?;
    Identity::validate_public_key(&payload.partner)?;
    validate_display_name(&payload.partner_display_name)?;
    validate_window(payload.issued_at, payload.expires_at)
}

fn validate_window(issued_at: u64, expires_at: u64) -> Result<()> {
    if expires_at <= issued_at || expires_at - issued_at > DEFAULT_PAIRING_TTL_SECS {
        return Err(BreakerError::InvalidToken(
            "invalid pairing time window".to_owned(),
        ));
    }
    Ok(())
}

fn inspect_window(issued_at: u64, expires_at: u64, now: u64) -> Result<()> {
    validate_window(issued_at, expires_at)?;
    if now < issued_at || now >= expires_at {
        return Err(BreakerError::PairingExpired);
    }
    Ok(())
}

fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_pairing_id(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("pair_") else {
        return false;
    };
    (8..=64).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn fingerprint(public_key: &str) -> String {
    let digest = Sha256::digest(public_key.as_bytes());
    digest[..6]
        .chunks(2)
        .map(|chunk| format!("{:02X}{:02X}", chunk[0], chunk[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invitation(owner: &Identity) -> PairingInvitation {
        PairingInvitation::create(
            owner,
            "Jacob",
            "https://breaker.example/",
            &pairing_code_hash("0123-4567-89AB").expect("hash"),
            1_000,
        )
        .expect("invitation")
    }

    #[test]
    fn owner_invitation_and_partner_acceptance_round_trip() {
        let owner = Identity::generate();
        let partner = Identity::generate();
        let invitation = invitation(&owner);
        let decoded = PairingInvitation::decode(&invitation.encode().expect("encode invitation"))
            .expect("decode invitation");
        decoded.inspect(1_599).expect("invitation is active");
        assert_eq!(decoded.payload.requester_display_name, "Jacob");
        assert_eq!(decoded.payload.relay_origin, "https://breaker.example");

        let acceptance =
            PairingAcceptance::create(&partner, &decoded, "Alex 林", 1_100).expect("acceptance");
        let decoded_acceptance =
            PairingAcceptance::decode(&acceptance.encode().expect("encode acceptance"))
                .expect("decode acceptance");
        decoded_acceptance
            .inspect_for(&decoded, 1_101)
            .expect("acceptance matches invitation");
        assert_eq!(decoded_acceptance.payload.partner_display_name, "Alex 林");
        assert_eq!(
            decoded_acceptance
                .partner_fingerprint()
                .split_whitespace()
                .count(),
            3
        );
    }

    #[test]
    fn tampering_expiry_and_cross_invitation_acceptance_are_rejected() {
        let owner = Identity::generate();
        let partner = Identity::generate();
        let invitation = invitation(&owner);
        let mut tampered = invitation.clone();
        tampered.payload.requester_display_name = "Mallory".to_owned();
        assert!(tampered.verify().is_err());
        assert!(matches!(
            invitation.inspect(1_600),
            Err(BreakerError::PairingExpired)
        ));

        let acceptance =
            PairingAcceptance::create(&partner, &invitation, "Alex", 1_100).expect("acceptance");
        let other = PairingInvitation::create(
            &owner,
            "Jacob",
            "https://breaker.example/",
            &pairing_code_hash("CDEF-GHJK-MNPQ").expect("hash"),
            1_000,
        )
        .expect("other invitation");
        assert!(acceptance.inspect_for(&other, 1_101).is_err());
    }

    #[test]
    fn short_codes_are_normalized_and_hashed_canonically() {
        let code = generate_pairing_code();
        assert_eq!(code.len(), CODE_LENGTH);
        assert_eq!(normalize_pairing_code(&code).expect("normalize"), code);
        assert_eq!(
            pairing_code_hash("0123-4567-89ab").expect("grouped hash"),
            pairing_code_hash("0123456789AB").expect("plain hash")
        );
        assert_eq!(
            format_pairing_code("0123456789ab").expect("format"),
            "0123-4567-89AB"
        );
        assert!(normalize_pairing_code("short").is_err());
        assert!(normalize_pairing_code("IIII-IIII-IIII").is_err());
    }
}
