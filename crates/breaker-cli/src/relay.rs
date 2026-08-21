//! Untrusted relay transport. Every object that leaves this module has been
//! decoded and verified locally; advisory relay fields never become authority.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use breaker_core::{
    Breaker, BreakerError, Grant, Identity, PairingInvitation, Request as SignedRequest, Result,
    now, relay_deny_message, validate_relay_url,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayEnvelope {
    token: String,
    status: String,
    grant_token: Option<String>,
    denial: Option<RelayDenial>,
}

#[derive(Debug, Deserialize)]
struct RelayDenial {
    partner: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct RelayList {
    requests: Vec<RelayEnvelope>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelayHealth {
    pub service: String,
    pub protocol: u32,
    pub relay_api: u32,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairingRelayStatus {
    pub status: String,
    pub acceptance_token: Option<String>,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSummary {
    pub redeemed: Vec<RedeemedGrant>,
    pub denied_request_ids: Vec<String>,
    pub pending: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedeemedGrant {
    pub request_id: String,
    pub turns: u32,
    pub already_redeemed: bool,
}

pub struct VerifiedRequest {
    pub position: u32,
    pub request: SignedRequest,
    pub token: String,
    pub relay_status: String,
    pub granted_turns: Option<u32>,
    pub expired: bool,
}

impl VerifiedRequest {
    pub fn actionable(&self) -> bool {
        self.granted_turns.is_none() && !self.expired && self.relay_status == "pending"
    }
}

pub fn check_health(relay: &str) -> Result<RelayHealth> {
    validate_relay_url(relay)?;
    let health: RelayHealth = unsigned_get(relay, "/api/health")?;
    if health.service != "breaker-relay" || health.protocol != 1 || health.relay_api != 3 {
        return Err(BreakerError::Relay(format!(
            "unsupported relay: service={}, protocol={}, relayApi={}",
            health.service, health.protocol, health.relay_api
        )));
    }
    Ok(health)
}

pub fn publish_pairing_invitation(
    relay: &str,
    invitation: &PairingInvitation,
    code: &str,
) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({
        "token": invitation.encode()?,
        "code": code,
    }))
    .map_err(|error| BreakerError::Relay(error.to_string()))?;
    expect_success(relay_post(relay, "/api/pairing/invitations", &body)?)
}

pub fn poll_pairing_acceptance(
    relay: &str,
    pairing_id: &str,
    identity: &Identity,
) -> Result<PairingRelayStatus> {
    relay_get(
        relay,
        &format!("/api/pairing/invitations/{pairing_id}/acceptance"),
        identity,
        "PAIRING",
        pairing_id,
    )
}

pub fn publish_request(relay: &str, token: &str) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({ "token": token }))
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    expect_success(relay_post(relay, "/api/requests", &body)?)
}

pub fn publish_grant(relay: &str, request_id: &str, grant_token: &str) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({ "token": grant_token }))
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    expect_success(relay_post(
        relay,
        &format!("/api/requests/{request_id}/grant"),
        &body,
    )?)
}

pub fn publish_denial(relay: &str, request_id: &str, identity: &Identity) -> Result<()> {
    let signature =
        URL_SAFE_NO_PAD.encode(identity.sign(relay_deny_message(request_id).as_bytes()));
    let body = serde_json::to_string(&serde_json::json!({
        "partner": identity.public_key,
        "signature": signature,
    }))
    .map_err(|error| BreakerError::Relay(error.to_string()))?;
    expect_success(relay_post(
        relay,
        &format!("/api/requests/{request_id}/deny"),
        &body,
    )?)
}

pub fn sync(breaker: &Breaker, relay: &str) -> Result<SyncSummary> {
    let identity = breaker.identity()?;
    let list: RelayList = relay_get(
        relay,
        &format!("/api/sync?requester={}", identity.public_key),
        &identity,
        "SYNC",
        &identity.public_key,
    )?;
    let mut summary = SyncSummary::default();
    for envelope in list.requests {
        if let Some(grant_token) = envelope.grant_token {
            match breaker.redeem_grant(&grant_token, now()) {
                Ok(grant) => summary.redeemed.push(RedeemedGrant {
                    request_id: grant.payload.request_id,
                    turns: grant.payload.turns,
                    already_redeemed: false,
                }),
                Err(BreakerError::GrantAlreadyRedeemed) => {
                    let grant = Grant::decode(&grant_token)?;
                    grant.verify()?;
                    summary.redeemed.push(RedeemedGrant {
                        request_id: grant.payload.request_id,
                        turns: grant.payload.turns,
                        already_redeemed: true,
                    });
                }
                Err(error) => return Err(error),
            }
            continue;
        }
        if let Some(denial) = envelope.denial {
            let bytes = URL_SAFE_NO_PAD
                .decode(&denial.signature)
                .map_err(|error| BreakerError::Relay(format!("invalid denial proof: {error}")))?;
            let signature: [u8; 64] = bytes.try_into().map_err(|bytes: Vec<u8>| {
                BreakerError::Relay(format!("invalid denial signature length: {}", bytes.len()))
            })?;
            let request =
                breaker.apply_relay_denial(&envelope.token, &denial.partner, &signature)?;
            summary.denied_request_ids.push(request.payload.request_id);
            continue;
        }
        if envelope.status == "denied" {
            return Err(BreakerError::Relay(
                "relay reported a denial without a verifiable partner proof".to_owned(),
            ));
        }
        if envelope.status == "pending" {
            summary.pending = summary.pending.saturating_add(1);
        }
    }
    Ok(summary)
}

pub fn fetch_inbox(
    breaker: &Breaker,
    relay: &str,
    include_all: bool,
    current_time: u64,
) -> Result<Vec<VerifiedRequest>> {
    let identity = breaker.identity()?;
    let list: RelayList = relay_get(
        relay,
        &format!("/api/inbox?partner={}", identity.public_key),
        &identity,
        "INBOX",
        &identity.public_key,
    )?;
    let mut entries = Vec::new();
    for envelope in list.requests {
        let request = match breaker.verify_request(&envelope.token) {
            Ok(request) => request,
            Err(_) => continue,
        };
        if request.payload.partner != identity.public_key {
            continue;
        }
        let granted_turns = envelope.grant_token.as_deref().and_then(|token| {
            let grant = Grant::decode(token).ok()?;
            grant.verify().ok()?;
            (grant.payload.issuer == identity.public_key
                && grant.payload.request_id == request.payload.request_id
                && grant.payload.turns <= request.payload.max_turns)
                .then_some(grant.payload.turns)
        });
        entries.push(VerifiedRequest {
            position: 0,
            expired: current_time >= request.payload.expires_at,
            token: envelope.token,
            relay_status: envelope.status,
            granted_turns,
            request,
        });
    }
    if !include_all {
        entries.retain(VerifiedRequest::actionable);
    }
    entries.sort_by(|left, right| {
        left.request
            .payload
            .expires_at
            .cmp(&right.request.payload.expires_at)
            .then_with(|| {
                left.request
                    .payload
                    .request_id
                    .cmp(&right.request.payload.request_id)
            })
    });
    for (index, entry) in entries.iter_mut().enumerate() {
        entry.position = index as u32 + 1;
    }
    Ok(entries)
}

fn signed_read_headers(identity: &Identity, scope: &str, subject: &str) -> (String, String) {
    let timestamp = now().to_string();
    let message = format!("BRRELAY1-{scope}:{subject}:{timestamp}");
    let signature = URL_SAFE_NO_PAD.encode(identity.sign(message.as_bytes()));
    (timestamp, signature)
}

fn relay_get<T: for<'de> Deserialize<'de>>(
    relay: &str,
    path: &str,
    identity: &Identity,
    scope: &str,
    subject: &str,
) -> Result<T> {
    validate_relay_url(relay)?;
    let (timestamp, signature) = signed_read_headers(identity, scope, subject);
    let mut response = ureq::get(&relay_url(relay, path))
        .header("X-Breaker-Timestamp", &timestamp)
        .header("X-Breaker-Signature", &signature)
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    decode_response(&mut response)
}

fn unsigned_get<T: for<'de> Deserialize<'de>>(relay: &str, path: &str) -> Result<T> {
    let mut response = ureq::get(&relay_url(relay, path))
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    decode_response(&mut response)
}

fn decode_response<T: for<'de> Deserialize<'de>>(
    response: &mut ureq::http::Response<ureq::Body>,
) -> Result<T> {
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    if !(200..300).contains(&status) {
        return Err(BreakerError::Relay(format!(
            "relay returned {status}: {body}"
        )));
    }
    serde_json::from_str(&body).map_err(|error| BreakerError::Relay(error.to_string()))
}

struct RelayResponse {
    status: u16,
    body: String,
}

fn relay_post(relay: &str, path: &str, body: &str) -> Result<RelayResponse> {
    validate_relay_url(relay)?;
    let mut response = ureq::post(&relay_url(relay, path))
        .header("Content-Type", "application/json")
        .config()
        .http_status_as_error(false)
        .build()
        .send(body)
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    Ok(RelayResponse { status, body })
}

fn expect_success(response: RelayResponse) -> Result<()> {
    if !(200..300).contains(&response.status) {
        return Err(BreakerError::Relay(format!(
            "relay returned {}: {}",
            response.status, response.body
        )));
    }
    Ok(())
}

fn relay_url(relay: &str, path: &str) -> String {
    format!("{}{}", relay.trim_end_matches('/'), path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_message_is_pinned_to_the_protocol_literal() {
        assert_eq!(
            relay_deny_message("req_vector0000000001"),
            "BRRELAY1-DENY:req_vector0000000001"
        );
    }
}
