//! The partner console and the relay client.
//!
//! Two rules govern everything here:
//!
//! - **The relay is untrusted.** Nothing it says about a request is shown to a
//!   human or acted upon; every field is decoded from the signed token instead.
//! - **What you saw is what you sign.** Granting uses the exact token bytes the
//!   console rendered, so the relay cannot show request A and have the partner
//!   authorize request B.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use breaker_core::{
    Breaker, BreakerError, Grant, Identity, Request as SignedRequest, Result, now, random_secret,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");
const MAX_LOCAL_BODY: u64 = 8 * 1024;
const SESSION_PLACEHOLDER: &str = "__BREAKER_SESSION__";
const SESSION_HEADER: &str = "X-Breaker-Session";

/// What the relay hands back. `payload` is deliberately absent: serde ignores
/// unknown fields, so not naming it makes it structurally impossible for a later
/// change to start trusting the relay's copy of the request.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayEnvelope {
    /// Advisory. Never rendered and never used as a key — the authoritative id
    /// comes from inside the signed token.
    #[allow(dead_code)]
    id: String,
    token: String,
    status: String,
    grant_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RelayList {
    requests: Vec<RelayEnvelope>,
}

#[derive(Debug, Deserialize)]
struct GrantInput {
    turns: u32,
}

/// A request that this machine decoded and signature-checked itself.
pub struct VerifiedRequest {
    pub position: u32,
    pub request: SignedRequest,
    pub token: String,
    /// What the relay claims. Shown as such, never acted on.
    pub relay_status: String,
    pub granted_turns: Option<u32>,
    pub expired: bool,
}

impl VerifiedRequest {
    fn state(&self) -> &'static str {
        if self.granted_turns.is_some() {
            "granted"
        } else if self.expired {
            "expired"
        } else {
            "pending"
        }
    }

    fn actionable(&self) -> bool {
        self.state() == "pending"
    }
}

struct Console<'a> {
    breaker: &'a Breaker,
    identity: Identity,
    relay: String,
    session: String,
    index_html: String,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    /// request_id -> the exact token bytes last rendered for it.
    tokens: Mutex<HashMap<String, String>>,
}

impl<'a> Console<'a> {
    fn new(breaker: &'a Breaker, relay: &str, listen: &str) -> Result<Self> {
        let identity = breaker.identity()?;
        let session = random_secret("brs_");
        debug_assert!(
            session
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'),
            "the session token is substituted into an HTML attribute unescaped",
        );
        let allowed_hosts = allowed_hosts(listen);
        Ok(Self {
            breaker,
            identity,
            relay: relay.trim_end_matches('/').to_owned(),
            index_html: INDEX_HTML.replace(SESSION_PLACEHOLDER, &session),
            session,
            allowed_origins: allowed_hosts
                .iter()
                .map(|host| format!("http://{host}"))
                .collect(),
            allowed_hosts,
            tokens: Mutex::new(HashMap::new()),
        })
    }

    fn remember(&self, entries: &[VerifiedRequest]) {
        let mut tokens = self
            .tokens
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        tokens.clear();
        for entry in entries {
            tokens.insert(
                entry.request.payload.request_id.clone(),
                entry.token.clone(),
            );
        }
    }

    /// Only tokens this console has actually displayed may be signed.
    fn displayed_token(&self, request_id: &str) -> Result<String> {
        self.tokens
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(request_id)
            .cloned()
            .ok_or_else(|| {
                BreakerError::Relay(
                    "that request was not in the inbox you last loaded; refresh and try again"
                        .to_owned(),
                )
            })
    }
}

pub fn serve(breaker: &Breaker, relay: &str, listen: &str) -> Result<()> {
    let console = Console::new(breaker, relay, listen)?;
    let server = Server::http(listen).map_err(|error| BreakerError::Relay(error.to_string()))?;
    println!("Breaker web interface: http://{listen}");
    println!("Relay: {}", console.relay);
    println!("Partner identity: {}", console.identity.public_key);
    if !is_loopback(listen) {
        eprintln!(
            "warning: {listen} is not a loopback address. The console's session token is readable\n\
             by anyone who can reach this port, and holding it is enough to sign grants as you."
        );
    }
    println!("Press Ctrl-C to stop.");

    for request in server.incoming_requests() {
        if let Err(error) = handle_request(request, &console) {
            eprintln!("breaker web: {error}");
        }
    }
    Ok(())
}

pub fn publish_request(relay: &str, token: &str) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({ "token": token }))
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    expect_success(relay_post(relay, "/api/requests", &body)?)
}

/// Hand a signed grant back to the relay so the requester can collect it.
pub fn publish_grant(
    relay: &str,
    request_id: &str,
    grant_token: &str,
    _identity: &Identity,
) -> Result<()> {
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

fn expect_success(response: RelayResponse) -> Result<()> {
    if !(200..300).contains(&response.status) {
        return Err(BreakerError::Relay(format!(
            "relay returned {}: {}",
            response.status, response.body
        )));
    }
    Ok(())
}

pub fn sync(breaker: &Breaker, relay: &str) -> Result<()> {
    let identity = breaker.identity()?;
    let list: RelayList = relay_get(
        relay,
        &format!("/api/sync?requester={}", identity.public_key),
        &identity,
        "SYNC",
        &identity.public_key,
    )?;
    let mut found = false;
    for envelope in list.requests {
        let Some(grant_token) = envelope.grant_token else {
            continue;
        };
        found = true;
        match breaker.redeem_grant(&grant_token, now()) {
            // Identify the grant by what it is signed as, not by the relay's label.
            Ok(grant) => println!(
                "Redeemed {} turns for {}.",
                grant.payload.turns, grant.payload.request_id
            ),
            Err(BreakerError::GrantAlreadyRedeemed) => {
                println!("A grant in the relay was already redeemed locally.")
            }
            Err(error) => return Err(error),
        }
    }
    if !found {
        println!("No grants are waiting in the relay.");
    }
    Ok(())
}

/// Fetch, verify and number the requests addressed to this identity.
///
/// Ordering is decided here rather than by the relay: position 1 is always the
/// request that expires soonest.
pub fn fetch_inbox(
    breaker: &Breaker,
    relay: &str,
    include_all: bool,
    now: u64,
) -> Result<Vec<VerifiedRequest>> {
    let identity = breaker.identity()?;
    let list: RelayList = relay_get(
        relay,
        &format!("/api/inbox?partner={}", identity.public_key),
        &identity,
        "INBOX",
        &identity.public_key,
    )?;
    let mut entries = verify_envelopes(breaker, &identity, list.requests, now);
    if !include_all {
        entries.retain(|entry| entry.actionable());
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

fn verify_envelopes(
    breaker: &Breaker,
    identity: &Identity,
    envelopes: Vec<RelayEnvelope>,
    now: u64,
) -> Vec<VerifiedRequest> {
    let mut entries = Vec::new();
    for envelope in envelopes {
        let request = match breaker.verify_request(&envelope.token) {
            Ok(request) => request,
            Err(error) => {
                eprintln!("breaker: ignoring an unverifiable relay entry: {error}");
                continue;
            }
        };
        if request.payload.partner != identity.public_key {
            eprintln!("breaker: ignoring a relay entry addressed to somebody else");
            continue;
        }
        // A grant counts only once this machine has checked its signature, that
        // we issued it, that it belongs to this request, and that it is in range.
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
            expired: now >= request.payload.expires_at,
            token: envelope.token,
            relay_status: envelope.status,
            granted_turns,
            request,
        });
    }
    entries
}

// ---------------------------------------------------------------------------
// Local console HTTP
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum ConsoleAuth {
    Allowed,
    HostRejected,
    OriginRejected,
    SessionRejected,
    ContentTypeRejected,
}

impl ConsoleAuth {
    fn message(&self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::HostRejected => "unexpected Host header",
            Self::OriginRejected => "cross-origin request refused",
            Self::SessionRejected => "missing or invalid session token",
            Self::ContentTypeRejected => "request body must be application/json",
        }
    }
}

fn handle_request(request: Request, console: &Console<'_>) -> Result<()> {
    let method = request.method().clone();
    let path = request
        .url()
        .split('?')
        .next()
        .unwrap_or(request.url())
        .to_owned();

    // Checked on every route, static assets included. This is the DNS-rebinding
    // defence: once `evil.example` resolves to 127.0.0.1 it is same-origin with
    // the console, so an Origin check alone would still let the attacker read
    // the session token straight out of the served HTML.
    if !host_allowed(&request, &console.allowed_hosts) {
        return respond_refusal(request, ConsoleAuth::HostRejected);
    }

    // Answered before the session check so the response is an honest 405 rather
    // than a 403 about a token no preflight would ever carry. It must NEVER gain
    // an Access-Control-* header: the custom session header forces cross-origin
    // callers into a preflight, and this failing is what stops them.
    if method == Method::Options {
        return respond(request, 405, "text/plain; charset=utf-8", "\n");
    }

    if path.starts_with("/api/") {
        let verdict = check_console_auth(&method, &request, console);
        if verdict != ConsoleAuth::Allowed {
            return respond_refusal(request, verdict);
        }
    }

    match (method, path.as_str()) {
        (Method::Get, "/") => respond(
            request,
            200,
            "text/html; charset=utf-8",
            &console.index_html.clone(),
        ),
        (Method::Get, "/app.js") => respond(request, 200, "text/javascript; charset=utf-8", APP_JS),
        (Method::Get, "/style.css") => respond(request, 200, "text/css; charset=utf-8", STYLE_CSS),
        (Method::Get, "/api/state") => local_state(request, console),
        (Method::Post, path) if path.starts_with("/api/requests/") => {
            let path = path.to_owned();
            handle_action(request, console, &path)
        }
        _ => respond(request, 404, "text/plain; charset=utf-8", "Not found\n"),
    }
}

fn check_console_auth(method: &Method, request: &Request, console: &Console<'_>) -> ConsoleAuth {
    // Browsers always attach Origin to cross-origin fetches and cross-site form
    // posts, so its absence means this is not a cross-site browser context.
    // `Origin: null` (sandboxed iframe, file://) is not in the list and so fails.
    if let Some(origin) = header_value(request, "Origin")
        && !console
            .allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    {
        return ConsoleAuth::OriginRejected;
    }
    match header_value(request, SESSION_HEADER) {
        Some(value) if constant_time_eq(value, &console.session) => {}
        _ => return ConsoleAuth::SessionRejected,
    }
    // text/plain is CORS-safelisted and application/json is not, so requiring
    // JSON independently blocks the simple-request CSRF and every HTML form.
    if method == &Method::Post {
        let content_type = header_value(request, "Content-Type").unwrap_or_default();
        let base = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if base != "application/json" {
            return ConsoleAuth::ContentTypeRejected;
        }
    }
    ConsoleAuth::Allowed
}

fn local_state(request: Request, console: &Console<'_>) -> Result<()> {
    let entries = match fetch_inbox(console.breaker, &console.relay, true, now()) {
        Ok(entries) => entries,
        Err(error) => return respond_error(request, &error),
    };
    console.remember(&entries);
    let contacts = console.breaker.contacts().unwrap_or_default();
    let requests: Vec<_> = entries
        .iter()
        .map(|entry| {
            let payload = &entry.request.payload;
            serde_json::json!({
                "id": payload.request_id,
                "requester": payload.requester,
                "requesterLabel": contacts.label(&payload.requester),
                "policyId": payload.policy_id,
                "grantRound": payload.grant_index + 1,
                "maxTurns": payload.max_turns,
                "expiresAt": payload.expires_at,
                "reason": payload.reason,
                "state": entry.state(),
                "relayStatus": entry.relay_status,
                "grantedTurns": entry.granted_turns,
                "actionable": entry.actionable(),
            })
        })
        .collect();
    let body = serde_json::to_string(&serde_json::json!({
        "identity": console.identity.public_key,
        "requests": requests,
    }))
    .map_err(|error| BreakerError::Relay(error.to_string()))?;
    respond(request, 200, "application/json; charset=utf-8", &body)
}

fn handle_action(mut request: Request, console: &Console<'_>, path: &str) -> Result<()> {
    match handle_action_inner(&mut request, console, path) {
        Ok(response) => respond(
            request,
            response.status,
            "application/json; charset=utf-8",
            &response.body,
        ),
        Err(error) => respond_error(request, &error),
    }
}

fn handle_action_inner(
    request: &mut Request,
    console: &Console<'_>,
    path: &str,
) -> Result<RelayResponse> {
    let action_path = path.trim_start_matches("/api/requests/");
    let (request_id, action) = action_path
        .split_once('/')
        .ok_or_else(|| BreakerError::Relay("expected a request action".to_owned()))?;
    if request_id.is_empty() {
        return Err(BreakerError::Relay("missing request id".to_owned()));
    }
    // Both actions resolve through the displayed-token cache, so a relay cannot
    // point an id at a different request between rendering and signing.
    let token = console.displayed_token(request_id)?;

    match action {
        "grant" => {
            let body = read_body(request)?;
            let input: GrantInput = serde_json::from_str(&body)
                .map_err(|error| BreakerError::Relay(format!("invalid grant input: {error}")))?;
            if input.turns == 0 {
                return Err(BreakerError::Relay("turns must be positive".to_owned()));
            }
            let grant = console.breaker.grant_request(&token, input.turns, now())?;
            let payload = serde_json::json!({ "token": grant.encode()? });
            let body = serde_json::to_string(&payload)
                .map_err(|error| BreakerError::Relay(error.to_string()))?;
            relay_post(
                &console.relay,
                &format!("/api/requests/{request_id}/grant"),
                &body,
            )
        }
        "deny" => {
            let signature = URL_SAFE_NO_PAD.encode(
                console
                    .identity
                    .sign(relay_deny_message(request_id).as_bytes()),
            );
            let payload = serde_json::json!({
                "partner": console.identity.public_key,
                "signature": signature,
            });
            let body = serde_json::to_string(&payload)
                .map_err(|error| BreakerError::Relay(error.to_string()))?;
            relay_post(
                &console.relay,
                &format!("/api/requests/{request_id}/deny"),
                &body,
            )
        }
        _ => Err(BreakerError::Relay("unknown action".to_owned())),
    }
}

// ---------------------------------------------------------------------------
// Relay client
// ---------------------------------------------------------------------------

/// Signed proof that the caller holds the key whose data they are reading.
///
/// The credentials go in headers rather than the query string so they stay out
/// of the relay's request logs; log retention would otherwise stretch the replay
/// window well past the relay's clock-skew allowance.
fn signed_read_headers(identity: &Identity, scope: &str, subject: &str) -> (String, String) {
    let timestamp = now().to_string();
    let message = format!("BRRELAY1-{scope}:{subject}:{timestamp}");
    let signature = URL_SAFE_NO_PAD.encode(identity.sign(message.as_bytes()));
    (timestamp, signature)
}

pub(crate) fn relay_deny_message(request_id: &str) -> String {
    format!("BRRELAY1-DENY:{request_id}")
}

fn relay_get<T: for<'de> Deserialize<'de>>(
    relay: &str,
    path: &str,
    identity: &Identity,
    scope: &str,
    subject: &str,
) -> Result<T> {
    let (timestamp, signature) = signed_read_headers(identity, scope, subject);
    let mut response = ureq::get(&relay_url(relay, path))
        .header("X-Breaker-Timestamp", &timestamp)
        .header("X-Breaker-Signature", &signature)
        .config()
        .http_status_as_error(false)
        .build()
        .call()
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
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

fn relay_url(relay: &str, path: &str) -> String {
    format!("{}{}", relay.trim_end_matches('/'), path)
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

fn header_value<'r>(request: &'r Request, name: &'static str) -> Option<&'r str> {
    request
        .headers()
        .iter()
        .find(|header| header.field.equiv(name))
        .map(|header| header.value.as_str())
}

fn host_allowed(request: &Request, allowed: &[String]) -> bool {
    match header_value(request, "Host") {
        Some(host) => allowed.contains(&normalize_host(host)),
        None => false,
    }
}

/// Lowercase, and drop the fully-qualified trailing dot — `localhost.:8788` is
/// a real rebinding trick, not a typo.
fn normalize_host(host: &str) -> String {
    let host = host.trim().to_ascii_lowercase();
    match host.rsplit_once(':') {
        Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            format!("{}:{port}", name.trim_end_matches('.'))
        }
        _ => host.trim_end_matches('.').to_owned(),
    }
}

fn allowed_hosts(listen: &str) -> Vec<String> {
    let mut hosts = vec![normalize_host(listen)];
    if let Some((_, port)) = listen.rsplit_once(':') {
        for name in ["127.0.0.1", "localhost", "[::1]"] {
            let host = format!("{name}:{port}");
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    hosts
}

fn is_loopback(listen: &str) -> bool {
    let host = normalize_host(listen);
    let name = host.rsplit_once(':').map(|(name, _)| name).unwrap_or(&host);
    matches!(name, "127.0.0.1" | "localhost" | "[::1]") || name.starts_with("127.")
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0_u8, |accumulator, (a, b)| accumulator | (a ^ b))
            == 0
}

fn read_body(request: &mut Request) -> Result<String> {
    let mut body = String::new();
    request
        .as_reader()
        .take(MAX_LOCAL_BODY + 1)
        .read_to_string(&mut body)?;
    if body.len() as u64 > MAX_LOCAL_BODY {
        return Err(BreakerError::Relay(
            "local request body is too large".to_owned(),
        ));
    }
    Ok(body)
}

fn respond_refusal(request: Request, verdict: ConsoleAuth) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({ "error": verdict.message() }))
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    respond(request, 403, "application/json; charset=utf-8", &body)
}

fn respond_error(request: Request, error: &BreakerError) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({ "error": error.to_string() }))
        .map_err(|serialize_error| BreakerError::Relay(serialize_error.to_string()))?;
    respond(request, 500, "application/json; charset=utf-8", &body)
}

fn respond(request: Request, status: u16, content_type: &str, body: &str) -> Result<()> {
    // `script-src 'self'` is the backstop for the console's own rendering: even
    // if a future change reintroduced unescaped interpolation of relay data, an
    // injected inline handler could not run and steal the session token.
    // `frame-ancestors` closes the clickjack route to the same outcome.
    let headers = [
        ("Content-Type", content_type),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
             img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ];
    let mut response = Response::from_string(body).with_status_code(StatusCode(status));
    for (name, value) in headers {
        let header = Header::from_bytes(name.as_bytes(), value.as_bytes())
            .map_err(|error| BreakerError::Relay(format!("invalid response header: {error:?}")))?;
        response = response.with_header(header);
    }
    request.respond(response).map_err(BreakerError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_normalized_before_comparison() {
        assert_eq!(normalize_host("127.0.0.1:8788"), "127.0.0.1:8788");
        assert_eq!(normalize_host("LOCALHOST:8788"), "localhost:8788");
        assert_eq!(normalize_host("localhost.:8788"), "localhost:8788");
        assert_eq!(normalize_host(" Evil.Example:8788 "), "evil.example:8788");
    }

    #[test]
    fn the_allow_list_covers_every_name_for_the_listen_port() {
        let hosts = allowed_hosts("127.0.0.1:8788");
        for expected in ["127.0.0.1:8788", "localhost:8788", "[::1]:8788"] {
            assert!(hosts.contains(&expected.to_owned()), "missing {expected}");
        }
        assert!(!hosts.contains(&"evil.example:8788".to_owned()));
    }

    #[test]
    fn only_loopback_listen_addresses_are_silent() {
        assert!(is_loopback("127.0.0.1:8788"));
        assert!(is_loopback("localhost:8788"));
        assert!(is_loopback("[::1]:8788"));
        assert!(!is_loopback("0.0.0.0:8788"));
        assert!(!is_loopback("192.168.1.20:8788"));
    }

    #[test]
    fn constant_time_comparison_still_compares() {
        assert!(constant_time_eq("brs_abc", "brs_abc"));
        assert!(!constant_time_eq("brs_abc", "brs_abd"));
        assert!(!constant_time_eq("brs_abc", "brs_ab"));
        assert!(!constant_time_eq("", "x"));
    }

    #[test]
    fn the_deny_message_matches_the_published_vector() {
        // Pinned against tests/vectors/protocol.json, which the relay also reads.
        assert_eq!(
            relay_deny_message("req_vector0000000001"),
            "BRRELAY1-DENY:req_vector0000000001"
        );
    }

    #[test]
    fn relay_status_is_advisory_and_cannot_hide_an_actionable_request() {
        let requester = Identity::generate();
        let partner = Identity::generate();
        let request = SignedRequest::create(
            &requester,
            breaker_core::RequestSpec {
                partner: partner.public_key,
                policy_id: "brpol_test".to_owned(),
                period_start: 1_700_000_000,
                grant_index: 0,
                max_turns: 5,
                grant_expiry_secs: 600,
                issued_at: 1_700_000_001,
                expires_at: 1_700_000_601,
                reason: "review this request".to_owned(),
            },
        )
        .expect("create request");
        let entry = VerifiedRequest {
            position: 1,
            token: request.encode().expect("encode request"),
            request,
            relay_status: "denied".to_owned(),
            granted_turns: None,
            expired: false,
        };

        assert_eq!(entry.state(), "pending");
        assert!(entry.actionable());
        assert_eq!(
            entry.relay_status, "denied",
            "the advisory label is retained"
        );
    }
}
