use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use breaker_core::{Breaker, BreakerError, Identity, RequestPayload, Result, now};
use serde::{Deserialize, Serialize};
use std::io::Read;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");
const MAX_LOCAL_BODY: u64 = 8 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RelayRequest {
    id: String,
    token: String,
    status: String,
    payload: RequestPayload,
    grant_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RelayList {
    requests: Vec<RelayRequest>,
}

#[derive(Debug, Deserialize)]
struct GrantInput {
    turns: u32,
}

pub fn serve(breaker: &Breaker, relay: &str, listen: &str) -> Result<()> {
    let identity = breaker.identity()?;
    let server = Server::http(listen).map_err(|error| BreakerError::Relay(error.to_string()))?;
    println!("Breaker web interface: http://{listen}");
    println!("Relay: {}", relay.trim_end_matches('/'));
    println!("Partner identity: {}", identity.public_key);
    println!("Press Ctrl-C to stop.");

    for request in server.incoming_requests() {
        if let Err(error) = handle_request(request, breaker, &identity, relay) {
            eprintln!("breaker web: {error}");
        }
    }
    Ok(())
}

pub fn publish_request(relay: &str, token: &str) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({ "token": token }))
        .map_err(|error| BreakerError::Relay(error.to_string()))?;
    let response = relay_post(relay, "/api/requests", &body)?;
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
    let list: RelayList = relay_json(
        relay,
        &format!("/api/sync?requester={}", identity.public_key),
    )?;
    let mut found = false;
    for request in list.requests {
        let Some(grant_token) = request.grant_token else {
            continue;
        };
        found = true;
        match breaker.redeem_grant(&grant_token, now()) {
            Ok(grant) => println!("Redeemed {} turns for {}.", grant.payload.turns, request.id),
            Err(BreakerError::GrantAlreadyRedeemed) => {
                println!("Grant for {} was already redeemed locally.", request.id)
            }
            Err(error) => return Err(error),
        }
    }
    if !found {
        println!("No grants are waiting in the relay.");
    }
    Ok(())
}

fn handle_request(
    request: Request,
    breaker: &Breaker,
    identity: &Identity,
    relay: &str,
) -> Result<()> {
    let method = request.method().clone();
    let path = request
        .url()
        .split('?')
        .next()
        .unwrap_or(request.url())
        .to_owned();
    match (method, path.as_str()) {
        (Method::Get, "/") => respond_text(request, 200, "text/html; charset=utf-8", INDEX_HTML),
        (Method::Get, "/app.js") => {
            respond_text(request, 200, "text/javascript; charset=utf-8", APP_JS)
        }
        (Method::Get, "/style.css") => {
            respond_text(request, 200, "text/css; charset=utf-8", STYLE_CSS)
        }
        (Method::Get, "/api/state") => local_state(request, identity, relay),
        (Method::Post, path) if path.starts_with("/api/requests/") => {
            handle_action(request, breaker, identity, relay, path)
        }
        _ => respond_text(request, 404, "text/plain; charset=utf-8", "Not found\n"),
    }
}

fn local_state(request: Request, identity: &Identity, relay: &str) -> Result<()> {
    let path = format!("/api/inbox?partner={}", identity.public_key);
    let list: RelayList = match relay_json(relay, &path) {
        Ok(list) => list,
        Err(error) => return respond_error(request, &error),
    };
    let body = serde_json::to_string(&serde_json::json!({
        "identity": identity.public_key,
        "requests": list.requests,
    }))
    .map_err(|error| BreakerError::Relay(error.to_string()))?;
    respond_json(request, 200, &body)
}

fn handle_action(
    mut request: Request,
    breaker: &Breaker,
    identity: &Identity,
    relay: &str,
    path: &str,
) -> Result<()> {
    match handle_action_inner(&mut request, breaker, identity, relay, path) {
        Ok(response) => respond_json(request, response.status, &response.body),
        Err(error) => respond_error(request, &error),
    }
}

fn handle_action_inner(
    request: &mut Request,
    breaker: &Breaker,
    identity: &Identity,
    relay: &str,
    path: &str,
) -> Result<RelayResponse> {
    let action_path = path.trim_start_matches("/api/requests/");
    let (request_id, action) = action_path
        .split_once('/')
        .ok_or_else(|| BreakerError::Relay("expected a request action".to_owned()))?;
    if request_id.is_empty() {
        return Err(BreakerError::Relay("missing request id".to_owned()));
    }

    match action {
        "grant" => {
            let body = read_body(request)?;
            let input: GrantInput = serde_json::from_str(&body)
                .map_err(|error| BreakerError::Relay(format!("invalid grant input: {error}")))?;
            if input.turns == 0 {
                return Err(BreakerError::Relay("turns must be positive".to_owned()));
            }
            let remote: RelayRequest = relay_json(relay, &format!("/api/requests/{request_id}"))?;
            let grant = breaker.grant_request(&remote.token, input.turns, now())?;
            let grant_token = grant.encode()?;
            let payload = serde_json::json!({ "token": grant_token });
            let body = serde_json::to_string(&payload)
                .map_err(|error| BreakerError::Relay(error.to_string()))?;
            relay_post(relay, &format!("/api/requests/{request_id}/grant"), &body)
        }
        "deny" => {
            let signature = URL_SAFE_NO_PAD
                .encode(identity.sign(format!("BRRELAY1-DENY:{request_id}").as_bytes()));
            let payload = serde_json::json!({
                "partner": identity.public_key,
                "signature": signature,
            });
            let body = serde_json::to_string(&payload)
                .map_err(|error| BreakerError::Relay(error.to_string()))?;
            relay_post(relay, &format!("/api/requests/{request_id}/deny"), &body)
        }
        _ => Err(BreakerError::Relay("unknown action".to_owned())),
    }
}

fn relay_json<T: for<'de> Deserialize<'de>>(relay: &str, path: &str) -> Result<T> {
    let mut response = ureq::get(&relay_url(relay, path))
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

fn respond_json(request: Request, status: u16, body: &str) -> Result<()> {
    respond_text(request, status, "application/json; charset=utf-8", body)
}

fn respond_error(request: Request, error: &BreakerError) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({ "error": error.to_string() }))
        .map_err(|serialize_error| BreakerError::Relay(serialize_error.to_string()))?;
    respond_json(request, 500, &body)
}

fn respond_text(request: Request, status: u16, content_type: &str, body: &str) -> Result<()> {
    let header = Header::from_bytes(b"Content-Type", content_type.as_bytes())
        .map_err(|error| BreakerError::Relay(format!("invalid response header: {error:?}")))?;
    request
        .respond(
            Response::from_string(body)
                .with_status_code(StatusCode(status))
                .with_header(header),
        )
        .map_err(BreakerError::Io)
}
