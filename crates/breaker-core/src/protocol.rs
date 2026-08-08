use crate::crypto::{Identity, random_id};
use crate::error::{BreakerError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::{de::from_reader, ser::into_writer};
use serde::{Deserialize, Serialize};
use std::io::Cursor;

const REQUEST_PREFIX: &str = "BRREQ1-";
const GRANT_PREFIX: &str = "BRGRANT1-";
const SIGNATURE_LEN: usize = 64;

/// Requests carry a `reason` from version 2 onward. Grants stay at version 1:
/// a grant is already bound to its request by `request_id`, and `redeem_grant`
/// re-checks the locally stored request, so echoing the reason back would only
/// create a second copy that can disagree with the first.
const REQUEST_VERSION: u8 = 2;
const GRANT_VERSION: u8 = 1;

const MAX_TEXT_BYTES: usize = 4096;
/// Counted in UTF-8 bytes so the Rust and TypeScript limits are the same rule.
pub const MAX_REASON_BYTES: usize = 4096;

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
    /// Empty means "no reason given". `serde(default)` is load-bearing: this
    /// struct also deserializes relay JSON, which may come from an older relay.
    #[serde(default)]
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

#[derive(Serialize)]
struct RequestWireV1<'a>(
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

/// `reason` is appended last so positions 0..10 are byte-identical between the
/// two versions, which is what lets both decoders share their positional reads.
#[derive(Serialize)]
struct RequestWireV2<'a>(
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
struct RequestWireV1Owned(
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

#[derive(Deserialize)]
struct RequestWireV2Owned(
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

fn decode_request_payload(bytes: &[u8]) -> Result<RequestPayload> {
    // Try the longer arity first: an 11-element array cannot satisfy a 12-tuple,
    // so the fallback is unambiguous. Version is then pinned to arity in both
    // directions, otherwise a 12-element payload claiming version 1 would
    // re-encode as 11 elements and fail as an opaque signature error.
    let payload = match from_reader::<RequestWireV2Owned, _>(Cursor::new(bytes)) {
        Ok(wire) => {
            if wire.0 != 2 {
                return Err(BreakerError::InvalidToken(format!(
                    "request version {} does not match its 12-element payload",
                    wire.0
                )));
            }
            RequestPayload {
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
            }
        }
        Err(_) => {
            let wire: RequestWireV1Owned = from_reader(Cursor::new(bytes))
                .map_err(|error| BreakerError::CborDecode(error.to_string()))?;
            if wire.0 != 1 {
                return Err(BreakerError::InvalidToken(format!(
                    "request version {} does not match its 11-element payload",
                    wire.0
                )));
            }
            RequestPayload {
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
                reason: String::new(),
            }
        }
    };
    validate_request_payload(&payload)?;
    Ok(payload)
}

fn encode_request_payload(payload: &RequestPayload) -> Result<Vec<u8>> {
    validate_request_payload(payload)?;
    let mut bytes = Vec::new();
    let outcome = match payload.version {
        1 => into_writer(
            &RequestWireV1(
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
            ),
            &mut bytes,
        ),
        2 => into_writer(
            &RequestWireV2(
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
        ),
        other => {
            return Err(BreakerError::InvalidToken(format!(
                "unsupported request version {other}"
            )));
        }
    };
    outcome.map_err(|error| BreakerError::CborEncode(error.to_string()))?;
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

fn validate_request_payload(payload: &RequestPayload) -> Result<()> {
    validate_text(&payload.request_id, "request_id")?;
    validate_text(&payload.requester, "requester")?;
    validate_text(&payload.partner, "partner")?;
    validate_text(&payload.policy_id, "policy_id")?;
    // A version 1 payload has nowhere to put a reason, so signing one would
    // silently drop the text the partner is meant to read.
    if payload.version == 1 && !payload.reason.is_empty() {
        return Err(BreakerError::InvalidToken(
            "version 1 requests cannot carry a reason".to_owned(),
        ));
    }
    validate_reason(&payload.reason)
}

fn validate_grant_payload(payload: &GrantPayload) -> Result<()> {
    validate_text(&payload.grant_id, "grant_id")?;
    validate_text(&payload.request_id, "request_id")?;
    validate_text(&payload.requester, "requester")?;
    validate_text(&payload.issuer, "issuer")?;
    validate_text(&payload.policy_id, "policy_id")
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
    fn version_1_payloads_still_decode_and_verify() {
        let identity = Identity::generate();
        let mut request = Request::create(&identity, spec("")).expect("create");
        // Re-sign the same payload in the legacy 11-element shape.
        request.payload.version = 1;
        let bytes = encode_request_payload(&request.payload).expect("encode v1");
        assert_eq!(bytes[0], 0x8b, "v1 payloads are an 11-element CBOR array");
        let request = Request {
            signature: identity.sign(&bytes),
            payload: request.payload,
        };
        let decoded = Request::decode(&request.encode().expect("encode")).expect("decode");
        decoded.verify().expect("verify");
        assert_eq!(decoded.payload.version, 1);
        assert!(decoded.payload.reason.is_empty());
    }

    #[test]
    fn a_version_1_payload_cannot_carry_a_reason() {
        let identity = Identity::generate();
        let mut request = Request::create(&identity, spec("please")).expect("create");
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

    /// Rust encodes these tokens; the TypeScript relay decodes them independently
    /// with a hand-written CBOR reader. Nothing else in the build binds the two
    /// implementations together, so the vectors are the contract between them.
    /// Regenerate with `BREAKER_UPDATE_VECTORS=1 cargo test -p breaker-core`.
    #[test]
    fn protocol_vectors_match_the_committed_file() {
        use std::fmt::Write as _;

        let requester = Identity::from_secret([7_u8; 32]);
        let partner = Identity::from_secret([11_u8; 32]);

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

        push_request(
            "request-v1-no-reason",
            RequestPayload {
                version: 1,
                ..base.clone()
            },
        );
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
