use crate::crypto::{Identity, random_id};
use crate::error::{BreakerError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::{de::from_reader, ser::into_writer};
use serde::{Deserialize, Serialize};
use std::io::Cursor;

const REQUEST_PREFIX: &str = "BRREQ1-";
const GRANT_PREFIX: &str = "BRGRANT1-";
const DENIAL_PREFIX: &str = "BRDENY1-";
const SIGNATURE_LEN: usize = 64;

/// Requests use version 2 and always carry the `reason` slot. Grants stay at version 1:
/// a grant is already bound to its request by `request_id`, and `redeem_grant`
/// re-checks the locally stored request, so echoing the reason back would only
/// create a second copy that can disagree with the first.
const REQUEST_VERSION: u8 = 2;
const GRANT_VERSION: u8 = 1;
const DENIAL_VERSION: u8 = 1;

const MAX_TEXT_BYTES: usize = 4096;
/// Counted in UTF-8 bytes so the Rust and TypeScript limits are the same rule.
pub const MAX_REASON_BYTES: usize = 4096;

pub fn relay_deny_message(request_id: &str) -> String {
    format!("BRRELAY1-DENY:{request_id}")
}

pub fn relay_push_message(
    action: &str,
    partner: &str,
    endpoint_hash: &str,
    timestamp: &str,
) -> String {
    format!("BRRELAY1-PUSH-{action}:{partner}:{endpoint_hash}:{timestamp}")
}

pub fn relay_pairing_message(pairing_id: &str, timestamp: &str) -> String {
    format!("BRRELAY1-PAIRING:{pairing_id}:{timestamp}")
}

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
    /// Empty means "no reason given".
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestSpec {
    pub partner: String,
    pub policy_id: String,
    pub period_start: u64,
    pub grant_index: u32,
    pub max_turns: u32,
    pub grant_expiry_secs: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub reason: String,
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

/// A portable proof that the named partner declined a specific request.
/// The signature deliberately uses the same `BRRELAY1-DENY` message as the
/// relay flow, so transport does not change what the partner attests to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    pub payload: DenialPayload,
    signature: [u8; SIGNATURE_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenialPayload {
    pub version: u8,
    pub request_id: String,
    pub partner: String,
}

#[derive(Serialize)]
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
    &'a str,
);

#[derive(Serialize)]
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

#[derive(Deserialize)]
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
    String,
);

#[derive(Deserialize)]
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

#[derive(Serialize)]
struct DenialWire<'a>(u8, &'a str, &'a str);

#[derive(Deserialize)]
struct DenialWireOwned(u8, String, String);

impl Request {
    pub fn create(identity: &Identity, spec: RequestSpec) -> Result<Self> {
        let payload = RequestPayload {
            version: REQUEST_VERSION,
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
            reason: spec.reason,
        };
        let bytes = encode_request_payload(&payload)?;
        Ok(Self {
            signature: identity.sign(&bytes),
            payload,
        })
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
        let payload = decode_request_payload(&payload_bytes)?;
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
    ) -> Result<Self> {
        let payload = GrantPayload {
            version: GRANT_VERSION,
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
        let bytes = encode_grant_payload(&payload)?;
        Ok(Self {
            signature: issuer.sign(&bytes),
            payload,
        })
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
        if payload.version != GRANT_VERSION {
            return Err(BreakerError::InvalidToken(format!(
                "unsupported grant version {}",
                payload.version
            )));
        }
        validate_grant_payload(&payload)?;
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

impl Denial {
    pub fn create(partner: &Identity, request_id: &str) -> Result<Self> {
        let payload = DenialPayload {
            version: DENIAL_VERSION,
            request_id: request_id.to_owned(),
            partner: partner.public_key.clone(),
        };
        validate_denial_payload(&payload)?;
        Ok(Self {
            signature: partner.sign(relay_deny_message(request_id).as_bytes()),
            payload,
        })
    }

    pub fn encode(&self) -> Result<String> {
        encode_token(
            DENIAL_PREFIX,
            &encode_denial_payload(&self.payload)?,
            &self.signature,
        )
    }

    pub fn decode(token: &str) -> Result<Self> {
        let (payload_bytes, signature) = decode_token(DENIAL_PREFIX, token)?;
        let wire: DenialWireOwned = from_reader(Cursor::new(payload_bytes.as_slice()))
            .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
        let payload = DenialPayload {
            version: wire.0,
            request_id: wire.1,
            partner: wire.2,
        };
        if payload.version != DENIAL_VERSION {
            return Err(BreakerError::InvalidToken(format!(
                "unsupported denial version {}",
                payload.version
            )));
        }
        validate_denial_payload(&payload)?;
        Ok(Self { payload, signature })
    }

    pub fn verify(&self) -> Result<()> {
        Identity::verify(
            &self.payload.partner,
            relay_deny_message(&self.payload.request_id).as_bytes(),
            &self.signature,
        )
    }

    pub fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signature
    }
}

fn decode_request_payload(bytes: &[u8]) -> Result<RequestPayload> {
    let wire: RequestWireOwned = from_reader(Cursor::new(bytes))
        .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
    if wire.0 != REQUEST_VERSION {
        return Err(BreakerError::InvalidToken(format!(
            "unsupported request version {}",
            wire.0
        )));
    }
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
        reason: wire.11,
    };
    validate_request_payload(&payload)?;
    Ok(payload)
}

fn encode_request_payload(payload: &RequestPayload) -> Result<Vec<u8>> {
    validate_request_payload(payload)?;
    let mut bytes = Vec::new();
    into_writer(
        &RequestWire(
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
            &payload.reason,
        ),
        &mut bytes,
    )
    .map_err(|error| BreakerError::CborEncode(error.to_string()))?;
    Ok(bytes)
}

fn encode_grant_payload(payload: &GrantPayload) -> Result<Vec<u8>> {
    validate_grant_payload(payload)?;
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

fn encode_denial_payload(payload: &DenialPayload) -> Result<Vec<u8>> {
    validate_denial_payload(payload)?;
    let mut bytes = Vec::new();
    into_writer(
        &DenialWire(payload.version, &payload.request_id, &payload.partner),
        &mut bytes,
    )
    .map_err(|error| BreakerError::CborEncode(error.to_string()))?;
    Ok(bytes)
}

fn validate_request_payload(payload: &RequestPayload) -> Result<()> {
    if payload.version != REQUEST_VERSION {
        return Err(BreakerError::InvalidToken(format!(
            "unsupported request version {}",
            payload.version
        )));
    }
    validate_text(&payload.request_id, "request_id")?;
    validate_text(&payload.requester, "requester")?;
    validate_text(&payload.partner, "partner")?;
    validate_text(&payload.policy_id, "policy_id")?;
    validate_reason(&payload.reason)
}

fn validate_grant_payload(payload: &GrantPayload) -> Result<()> {
    validate_text(&payload.grant_id, "grant_id")?;
    validate_text(&payload.request_id, "request_id")?;
    validate_text(&payload.requester, "requester")?;
    validate_text(&payload.issuer, "issuer")?;
    validate_text(&payload.policy_id, "policy_id")
}

fn validate_denial_payload(payload: &DenialPayload) -> Result<()> {
    validate_text(&payload.request_id, "request_id")?;
    validate_text(&payload.partner, "partner")
}

fn validate_text(value: &str, field: &'static str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_TEXT_BYTES {
        return Err(BreakerError::InvalidTextField {
            field,
            max: MAX_TEXT_BYTES,
        });
    }
    Ok(())
}

/// Unlike the structured fields, a reason may be empty — it is optional context.
pub(crate) fn validate_reason(reason: &str) -> Result<()> {
    if reason.len() > MAX_REASON_BYTES {
        return Err(BreakerError::ReasonTooLong {
            max: MAX_REASON_BYTES,
        });
    }
    if reason.chars().any(is_disallowed_text) {
        return Err(BreakerError::InvalidReason);
    }
    Ok(())
}

/// Control characters and Unicode bidi overrides. A partner reads the reason in
/// order to decide on it, so text that renders differently from what was signed
/// is an attack on that decision: U+202E reverses displayed order, and a bare
/// carriage return can overwrite the "Maximum grant" line above it in a
/// terminal. Tab and newline are the only whitespace controls allowed.
fn is_disallowed_text(character: char) -> bool {
    matches!(character,
        '\u{0}'..='\u{8}'
        | '\u{b}'..='\u{1f}'
        | '\u{7f}'..='\u{9f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}')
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encode_bytes;

    fn spec(reason: &str) -> RequestSpec {
        RequestSpec {
            partner: Identity::generate().public_key,
            policy_id: "brpol_test".to_owned(),
            period_start: 1_700_000_000,
            grant_index: 0,
            max_turns: 20,
            grant_expiry_secs: 600,
            issued_at: 1_700_000_001,
            expires_at: 1_700_000_601,
            reason: reason.to_owned(),
        }
    }

    #[test]
    fn version_2_round_trips_with_and_without_a_reason() {
        let identity = Identity::generate();
        for reason in ["", "rebuilding the CBOR layer\nwith tabs\there"] {
            let request = Request::create(&identity, spec(reason)).expect("create");
            assert_eq!(request.payload.version, 2);
            let decoded = Request::decode(&request.encode().expect("encode")).expect("decode");
            decoded.verify().expect("verify");
            assert_eq!(decoded.payload.reason, reason);
        }
    }

    #[test]
    fn version_1_request_payloads_are_rejected() {
        let identity = Identity::generate();
        let partner = Identity::generate().public_key;
        let legacy = (
            1_u8,
            "req_legacy",
            identity.public_key.as_str(),
            partner.as_str(),
            "brpol_test",
            1_700_000_000_u64,
            0_u32,
            20_u32,
            600_u64,
            1_700_000_001_u64,
            1_700_000_601_u64,
        );
        let mut bytes = Vec::new();
        into_writer(&legacy, &mut bytes).expect("encode legacy request");
        let token = encode_token(REQUEST_PREFIX, &bytes, &identity.sign(&bytes)).expect("token");
        assert!(Request::decode(&token).is_err());

        let mut request = Request::create(&identity, spec("please")).expect("create v2");
        request.payload.version = 1;
        assert!(matches!(
            encode_request_payload(&request.payload),
            Err(BreakerError::InvalidToken(_))
        ));
    }

    #[test]
    fn oversized_and_control_bearing_reasons_are_rejected() {
        let identity = Identity::generate();
        assert!(matches!(
            Request::create(&identity, spec(&"x".repeat(MAX_REASON_BYTES + 1))),
            Err(BreakerError::ReasonTooLong { .. })
        ));
        for reason in ["over\u{202e}written", "carriage\rreturn", "null\u{0}byte"] {
            assert!(
                matches!(
                    Request::create(&identity, spec(reason)),
                    Err(BreakerError::InvalidReason)
                ),
                "expected {reason:?} to be rejected"
            );
        }
    }

    #[test]
    fn tampering_with_the_reason_breaks_the_signature() {
        let identity = Identity::generate();
        let request = Request::create(&identity, spec("original")).expect("create");
        let mut tampered = request.clone();
        tampered.payload.reason = "tampered".to_owned();
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn portable_denials_round_trip_and_bind_partner_and_request() {
        let partner = Identity::generate();
        let denial = Denial::create(&partner, "req_manual_denial").expect("create denial");
        let token = denial.encode().expect("encode denial");
        let decoded = Denial::decode(&token).expect("decode denial");
        decoded.verify().expect("verify denial");
        assert_eq!(decoded.payload.request_id, "req_manual_denial");
        assert_eq!(decoded.payload.partner, partner.public_key);

        let mut tampered = decoded;
        tampered.payload.request_id = "req_other".to_owned();
        assert!(tampered.verify().is_err());
    }

    /// Rust encodes these tokens; the TypeScript relay decodes them independently
    /// with a hand-written CBOR reader. Nothing else in the build binds the two
    /// implementations together, so the vectors are the contract between them.
    /// Regenerate with `BREAKER_UPDATE_VECTORS=1 cargo test -p breaker-core`.
    #[test]
    fn protocol_vectors_match_the_committed_file() {
        use crate::pairing::{
            PairingAcceptance, PairingAcceptancePayload, PairingInvitation,
            PairingInvitationPayload,
        };
        use std::fmt::Write as _;

        let requester = Identity::from_secret([7_u8; 32]);
        let partner = Identity::from_secret([11_u8; 32]);

        let invitation = PairingInvitation::from_payload(
            &requester,
            PairingInvitationPayload {
                version: 1,
                pairing_id: "pair_vector000000001".to_owned(),
                requester: requester.public_key.clone(),
                requester_display_name: "Jacob".to_owned(),
                relay_origin: "https://breaker.example".to_owned(),
                code_hash: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                    .to_owned(),
                issued_at: 1_700_000_042,
                expires_at: 1_700_000_642,
            },
        )
        .expect("pairing invitation vector");
        let invitation_bytes = invitation
            .payload_bytes()
            .expect("pairing invitation payload bytes");
        let acceptance = PairingAcceptance::from_payload(
            &partner,
            PairingAcceptancePayload {
                version: 1,
                pairing_id: invitation.payload.pairing_id.clone(),
                requester: requester.public_key.clone(),
                partner: partner.public_key.clone(),
                partner_display_name: "Alex 林".to_owned(),
                issued_at: 1_700_000_100,
                expires_at: invitation.payload.expires_at,
            },
        )
        .expect("pairing acceptance vector");
        let acceptance_bytes = acceptance
            .payload_bytes()
            .expect("pairing acceptance payload bytes");

        let base = RequestPayload {
            version: 2,
            request_id: "req_vector0000000001".to_owned(),
            requester: requester.public_key.clone(),
            partner: partner.public_key.clone(),
            policy_id: "brpol_vector0000000001".to_owned(),
            period_start: 1_700_000_000,
            grant_index: 1,
            max_turns: 10,
            grant_expiry_secs: 600,
            issued_at: 1_700_000_042,
            expires_at: 1_700_000_642,
            reason: String::new(),
        };

        let mut cases = Vec::new();
        let mut push_request = |name: &str, payload: RequestPayload| {
            let bytes = encode_request_payload(&payload).expect("encode vector payload");
            let request = Request {
                signature: requester.sign(&bytes),
                payload,
            };
            cases.push((
                name.to_owned(),
                "request".to_owned(),
                request.encode().expect("encode vector token"),
                hex(&bytes),
            ));
        };

        push_request("request-v2-empty-reason", base.clone());
        push_request(
            "request-v2-with-reason",
            RequestPayload {
                reason: "重構 CBOR 層\n\tstill unsure about the arity".to_owned(),
                ..base.clone()
            },
        );

        let grant_payload = GrantPayload {
            version: 1,
            grant_id: "gr_vector00000000001".to_owned(),
            request_id: base.request_id.clone(),
            requester: requester.public_key.clone(),
            issuer: partner.public_key.clone(),
            policy_id: base.policy_id.clone(),
            period_start: base.period_start,
            grant_index: base.grant_index,
            turns: 5,
            issued_at: 1_700_000_100,
            expires_at: 1_700_000_700,
        };
        let grant_bytes = encode_grant_payload(&grant_payload).expect("encode grant vector");
        let grant = Grant {
            signature: partner.sign(&grant_bytes),
            payload: grant_payload,
        };
        cases.push((
            "grant-v1".to_owned(),
            "grant".to_owned(),
            grant.encode().expect("encode grant token"),
            hex(&grant_bytes),
        ));

        let denial_payload = DenialPayload {
            version: 1,
            request_id: base.request_id.clone(),
            partner: partner.public_key.clone(),
        };
        let denial_bytes = encode_denial_payload(&denial_payload).expect("encode denial vector");
        let denial = Denial {
            signature: partner.sign(relay_deny_message(&base.request_id).as_bytes()),
            payload: denial_payload,
        };
        cases.push((
            "denial-v1".to_owned(),
            "denial".to_owned(),
            denial.encode().expect("encode denial token"),
            hex(&denial_bytes),
        ));

        // The BRRELAY1-* literals are duplicated between Rust and TypeScript with
        // nothing else holding them in agreement.
        let mut relay = Vec::new();
        for (name, message, signer) in [
            (
                "deny",
                format!("BRRELAY1-DENY:{}", base.request_id),
                &partner,
            ),
            (
                "inbox",
                format!("BRRELAY1-INBOX:{}:1700000042", partner.public_key),
                &partner,
            ),
            (
                "sync",
                format!("BRRELAY1-SYNC:{}:1700000042", requester.public_key),
                &requester,
            ),
            (
                "request",
                format!("BRRELAY1-REQUEST:{}:1700000042", base.request_id),
                &partner,
            ),
            (
                "pairing",
                relay_pairing_message(&invitation.payload.pairing_id, "1700000042"),
                &requester,
            ),
            (
                "push-subscribe",
                relay_push_message(
                    "SUBSCRIBE",
                    &partner.public_key,
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    "1700000042",
                ),
                &partner,
            ),
            (
                "push-unsubscribe",
                relay_push_message(
                    "UNSUBSCRIBE",
                    &partner.public_key,
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    "1700000042",
                ),
                &partner,
            ),
        ] {
            relay.push((
                name.to_owned(),
                message.clone(),
                encode_bytes(signer.sign(message.as_bytes())),
                signer.public_key.clone(),
            ));
        }

        let mut document = String::new();
        document.push_str("{\n");
        let _ = writeln!(
            document,
            "  \"note\": \"Generated by breaker-core protocol_vectors_match_the_committed_file. Regenerate with BREAKER_UPDATE_VECTORS=1.\",",
        );
        let _ = writeln!(
            document,
            "  \"requesterPublicKey\": \"{}\",",
            requester.public_key
        );
        let _ = writeln!(
            document,
            "  \"partnerPublicKey\": \"{}\",",
            partner.public_key
        );
        let _ = writeln!(
            document,
            "  \"pairingInvitation\": {{ \"token\": \"{}\", \"payloadHex\": \"{}\" }},",
            invitation.encode().expect("pairing invitation token"),
            hex(&invitation_bytes),
        );
        let _ = writeln!(
            document,
            "  \"pairingAcceptance\": {{ \"token\": \"{}\", \"payloadHex\": \"{}\" }},",
            acceptance.encode().expect("pairing acceptance token"),
            hex(&acceptance_bytes),
        );
        document.push_str("  \"tokens\": [\n");
        for (index, (name, kind, token, payload_hex)) in cases.iter().enumerate() {
            let comma = if index + 1 == cases.len() { "" } else { "," };
            let _ = writeln!(
                document,
                "    {{ \"name\": \"{name}\", \"kind\": \"{kind}\", \"token\": \"{token}\", \"payloadHex\": \"{payload_hex}\" }}{comma}",
            );
        }
        document.push_str("  ],\n  \"relayMessages\": [\n");
        for (index, (name, message, signature, signer)) in relay.iter().enumerate() {
            let comma = if index + 1 == relay.len() { "" } else { "," };
            let _ = writeln!(
                document,
                "    {{ \"name\": \"{name}\", \"message\": {}, \"signature\": \"{signature}\", \"signer\": \"{signer}\" }}{comma}",
                json_string(message),
            );
        }
        document.push_str("  ]\n}\n");

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/vectors/protocol.json");
        if std::env::var_os("BREAKER_UPDATE_VECTORS").is_some() {
            std::fs::create_dir_all(path.parent().expect("vector directory"))
                .expect("create vector directory");
            std::fs::write(&path, &document).expect("write vectors");
        }
        let committed = std::fs::read_to_string(&path).expect("read vectors");
        assert_eq!(
            committed, document,
            "protocol vectors drifted; rerun with BREAKER_UPDATE_VECTORS=1 and review the diff",
        );
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        })
    }

    fn json_string(value: &str) -> String {
        let mut output = String::with_capacity(value.len() + 2);
        output.push('"');
        for character in value.chars() {
            match character {
                '"' => output.push_str("\\\""),
                '\\' => output.push_str("\\\\"),
                '\n' => output.push_str("\\n"),
                '\r' => output.push_str("\\r"),
                '\t' => output.push_str("\\t"),
                character if character.is_control() => {
                    let _ = std::fmt::Write::write_fmt(
                        &mut output,
                        format_args!("\\u{:04x}", character as u32),
                    );
                }
                character => output.push(character),
            }
        }
        output.push('"');
        output
    }
}
