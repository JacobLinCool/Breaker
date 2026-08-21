use crate::{integration, relay};
use breaker_core::{
    Agent, Breaker, BreakerError, Denial, Locale, PairingAcceptance, PairingInvitation, Policy,
    PreferredTransport, RequestOptions, Result, format_pairing_code, generate_pairing_code, now,
    pairing_code_hash, random_secret,
};
use qrcode::{QrCode, render::svg};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tiny_http::{Header, Method, Request as HttpRequest, Response, Server, StatusCode};

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");
const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#20312c"/><text x="32" y="44" fill="#fffaf1" font-family="Georgia,serif" font-size="38" font-weight="700" text-anchor="middle">B</text></svg>"##;
const SESSION_PLACEHOLDER: &str = "__BREAKER_SESSION__";
const SESSION_HEADER: &str = "X-Breaker-Session";
const MAX_JSON_BODY: u64 = 32 * 1024;
const MAX_RECEIPTS: usize = 128;

struct App<'a> {
    breaker: &'a Breaker,
    breaker_home: PathBuf,
    session: String,
    index_html: String,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    receipts: Mutex<HashMap<String, DisplayReceipt>>,
    policy_previews: Mutex<HashMap<String, PolicyPreview>>,
}

#[derive(Clone)]
enum DisplayReceipt {
    Request {
        token: String,
        relay_source: bool,
    },
    PairingInvitation {
        token: String,
    },
    PairingAcceptance {
        invitation_token: String,
        acceptance_token: String,
    },
}

#[derive(Clone)]
struct PolicyPreview {
    policy: Policy,
    current_policy_id: String,
    initial: bool,
}

impl<'a> App<'a> {
    fn new(breaker: &'a Breaker, breaker_home: &Path, port: u16) -> Self {
        let session = random_secret("brs_");
        let allowed_hosts = [
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ]
        .into_iter()
        .collect::<Vec<_>>();
        Self {
            breaker,
            breaker_home: breaker_home.to_path_buf(),
            index_html: INDEX_HTML.replace(SESSION_PLACEHOLDER, &session),
            session,
            allowed_origins: allowed_hosts
                .iter()
                .map(|host| format!("http://{host}"))
                .collect(),
            allowed_hosts,
            receipts: Mutex::new(HashMap::new()),
            policy_previews: Mutex::new(HashMap::new()),
        }
    }

    fn remember(&self, receipt: DisplayReceipt) -> String {
        let id = random_secret("view_");
        let mut receipts = self
            .receipts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if receipts.len() >= MAX_RECEIPTS {
            receipts.clear();
        }
        receipts.insert(id.clone(), receipt);
        id
    }

    fn take_receipt(&self, id: &str) -> Result<DisplayReceipt> {
        self.receipts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(id)
            .ok_or_else(|| BreakerError::InvalidToken("display receipt is stale".to_owned()))
    }

    fn get_receipt(&self, id: &str) -> Result<DisplayReceipt> {
        self.receipts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(id)
            .cloned()
            .ok_or_else(|| BreakerError::InvalidToken("display receipt is stale".to_owned()))
    }
}

pub fn serve(breaker: &Breaker, breaker_home: &Path, no_open: bool) -> Result<()> {
    breaker.init(now())?;
    let server =
        Server::http("127.0.0.1:0").map_err(|error| BreakerError::Relay(error.to_string()))?;
    let address = server.server_addr();
    let port = address
        .to_ip()
        .map(|address| address.port())
        .ok_or_else(|| BreakerError::Relay("local app did not bind an IP socket".to_owned()))?;
    let app = App::new(breaker, breaker_home, port);
    let url = format!("http://127.0.0.1:{port}/");
    println!("Breaker App: {url}");
    println!("Press Ctrl-C to stop.");
    if !no_open && webbrowser::open(&url).is_err() {
        eprintln!("breaker: the browser could not be opened; visit {url}");
    }
    for request in server.incoming_requests() {
        if let Err(error) = handle(request, &app) {
            eprintln!("breaker app: {error}");
        }
    }
    Ok(())
}

fn handle(mut request: HttpRequest, app: &App<'_>) -> Result<()> {
    let path = request
        .url()
        .split('?')
        .next()
        .unwrap_or(request.url())
        .to_owned();
    if !host_allowed(&request, &app.allowed_hosts) {
        return respond_error(request, 403, "forbidden_host", &[], &[]);
    }
    if path.starts_with("/api/") {
        if !constant_time_eq(
            header_value(&request, SESSION_HEADER).unwrap_or_default(),
            &app.session,
        ) {
            return respond_error(request, 403, "invalid_session", &[], &["reloadApp"]);
        }
        if request.method() != &Method::Get {
            if !header_value(&request, "Content-Type")
                .is_some_and(|value| value.eq_ignore_ascii_case("application/json"))
            {
                return respond_error(request, 415, "json_required", &[], &["retryRequest"]);
            }
            if !header_value(&request, "Origin")
                .is_some_and(|origin| app.allowed_origins.iter().any(|allowed| allowed == origin))
            {
                return respond_error(request, 403, "invalid_origin", &[], &["reloadApp"]);
            }
        }
        let routed = route_api(&mut request, app, &path);
        return match routed {
            Ok((status, value)) => respond_json(request, status, &value),
            Err(error) => {
                eprintln!("breaker app api: {error}");
                let failure = api_failure(&error);
                respond_error(
                    request,
                    failure.status,
                    failure.code,
                    &failure.params,
                    failure.recovery_actions,
                )
            }
        };
    }
    match (request.method(), path.as_str()) {
        (&Method::Get, "/" | "/index.html") => {
            respond(request, 200, "text/html; charset=utf-8", &app.index_html)
        }
        (&Method::Get, "/app.js") => {
            respond(request, 200, "text/javascript; charset=utf-8", APP_JS)
        }
        (&Method::Get, "/style.css") => respond(request, 200, "text/css; charset=utf-8", STYLE_CSS),
        (&Method::Get, "/favicon.svg") => {
            respond(request, 200, "image/svg+xml; charset=utf-8", FAVICON_SVG)
        }
        _ => respond_error(request, 404, "not_found", &[], &["goHome"]),
    }
}

fn route_api(request: &mut HttpRequest, app: &App<'_>, path: &str) -> Result<(u16, Value)> {
    match (request.method(), path) {
        (&Method::Get, "/api/v1/state") => Ok((200, state_json(app.breaker)?)),
        (&Method::Post, "/api/v1/setup/preferences") => {
            let input: PreferencesInput = read_json(request, MAX_JSON_BODY)?;
            let mut preferences = app.breaker.preferences()?;
            preferences.display_name = input.display_name;
            preferences.locale = parse_locale(&input.locale)?;
            if let Some(relay_url) = input.relay_url {
                preferences.relay_url = normalize_optional(relay_url);
            }
            if let Some(transport) = input.preferred_transport {
                preferences.preferred_transport = parse_transport(&transport)?;
            }
            preferences.validate()?;
            app.breaker.set_preferences(&preferences)?;
            Ok((200, state_json(app.breaker)?))
        }
        (&Method::Post, "/api/v1/policy/preview") => {
            let input: PolicyInput = read_json(request, MAX_JSON_BODY)?;
            let state = app.breaker.policy_state(now())?;
            let preferences = app.breaker.preferences()?;
            let policy = policy_from_input(&state.active, input);
            policy.validate()?;
            let initial = !preferences.policy_configured;
            let relaxation = !initial && policy.is_relaxation_from(&state.active);
            let effective_at = if relaxation {
                now().saturating_add(state.active.policy_relaxation_delay_secs)
            } else {
                now()
            };
            let id = random_secret("policy_preview_");
            app.policy_previews
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .insert(
                    id.clone(),
                    PolicyPreview {
                        policy: policy.clone(),
                        current_policy_id: state.active.id()?,
                        initial,
                    },
                );
            Ok((
                200,
                json!({
                    "previewId": id,
                    "policy": policy,
                    "timeZone": policy.time_zone,
                    "effectiveAt": effective_at,
                    "isRelaxation": relaxation,
                    "discardsPending": !relaxation && state.pending.is_some(),
                }),
            ))
        }
        (&Method::Post, "/api/v1/policy/apply") => {
            let input: ConfirmPreviewInput = read_json(request, MAX_JSON_BODY)?;
            if !input.confirm {
                return Err(BreakerError::InvalidToken(
                    "policy confirmation is required".to_owned(),
                ));
            }
            let preview = app
                .policy_previews
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .remove(&input.preview_id)
                .ok_or_else(|| BreakerError::InvalidToken("policy preview is stale".to_owned()))?;
            if app.breaker.policy_state(now())?.active.id()? != preview.current_policy_id {
                return Err(BreakerError::IntegrationPreviewChanged);
            }
            if preview.initial {
                app.breaker.configure_initial_policy(preview.policy)?;
            } else {
                app.breaker.set_policy(preview.policy, now())?;
            }
            Ok((200, state_json(app.breaker)?))
        }
        (&Method::Post, "/api/v1/pairing/create") => {
            let _: EmptyInput = read_json(request, MAX_JSON_BODY)?;
            let relay_url = configured_relay(app.breaker)?;
            relay::check_health(&relay_url)?;
            let code = generate_pairing_code();
            let invitation = app.breaker.create_pairing_invitation(
                &relay_url,
                &pairing_code_hash(&code)?,
                now(),
            )?;
            relay::publish_pairing_invitation(&relay_url, &invitation, &code)?;
            let token = invitation.encode()?;
            let receipt = app.remember(DisplayReceipt::PairingInvitation {
                token: token.clone(),
            });
            let deep_link = format!(
                "{}/#pair/{token}",
                invitation.payload.relay_origin.trim_end_matches('/')
            );
            Ok((
                201,
                json!({
                    "receipt": receipt,
                    "pairingCode": format_pairing_code(&code)?,
                    "qrSvg": pairing_qr(&deep_link)?,
                    "expiresAt": invitation.payload.expires_at,
                }),
            ))
        }
        (&Method::Post, "/api/v1/pairing/status") => {
            let input: PairingStatusInput = read_json(request, MAX_JSON_BODY)?;
            let DisplayReceipt::PairingInvitation { token } = app.get_receipt(&input.receipt)?
            else {
                return Err(BreakerError::InvalidToken(
                    "receipt is not a pairing invitation".to_owned(),
                ));
            };
            let invitation = PairingInvitation::decode(&token)?;
            invitation.inspect(now())?;
            let identity = app.breaker.identity()?;
            if invitation.payload.requester != identity.public_key {
                return Err(BreakerError::WrongRequester);
            }
            let status = relay::poll_pairing_acceptance(
                &invitation.payload.relay_origin,
                &invitation.payload.pairing_id,
                &identity,
            )?;
            let Some(acceptance_token) = status.acceptance_token else {
                return Ok((
                    200,
                    json!({
                        "status": status.status,
                        "expiresAt": status.expires_at,
                    }),
                ));
            };
            let acceptance = PairingAcceptance::decode(&acceptance_token)?;
            acceptance.inspect_for(&invitation, now())?;
            let acceptance_receipt = app.remember(DisplayReceipt::PairingAcceptance {
                invitation_token: token,
                acceptance_token,
            });
            Ok((
                200,
                json!({
                    "status": "accepted",
                    "receipt": acceptance_receipt,
                    "displayName": acceptance.payload.partner_display_name,
                    "publicKey": acceptance.payload.partner,
                    "fingerprint": acceptance.partner_fingerprint(),
                    "expiresAt": acceptance.payload.expires_at,
                }),
            ))
        }
        (&Method::Post, "/api/v1/pairing/import") => {
            let input: PairingImportInput = read_json(request, MAX_JSON_BODY)?;
            if !input.confirm_fingerprint {
                return Err(BreakerError::InvalidToken(
                    "fingerprint confirmation is required".to_owned(),
                ));
            }
            let DisplayReceipt::PairingAcceptance {
                invitation_token,
                acceptance_token,
            } = app.take_receipt(&input.receipt)?
            else {
                return Err(BreakerError::InvalidToken(
                    "receipt is not a pairing acceptance".to_owned(),
                ));
            };
            let acceptance = app.breaker.import_pairing_acceptance(
                &invitation_token,
                &acceptance_token,
                now(),
            )?;
            Ok((
                201,
                json!({
                    "contact": {
                        "displayName": acceptance.payload.partner_display_name,
                        "publicKey": acceptance.payload.partner,
                        "authorized": false,
                    }
                }),
            ))
        }
        (&Method::Post, "/api/v1/contacts/authorize") => {
            let input: AuthorizeInput = read_json(request, MAX_JSON_BODY)?;
            if !input.confirm {
                return Err(BreakerError::InvalidToken(
                    "partner authorization confirmation is required".to_owned(),
                ));
            }
            let public_key = app
                .breaker
                .contacts()?
                .resolve(&input.contact)
                .ok_or_else(|| BreakerError::UnknownContact(input.contact.clone()))?
                .to_owned();
            let update = app.breaker.add_partner(public_key, now())?;
            Ok((
                200,
                json!({ "policy": update.state, "discardedPending": update.discarded.is_some() }),
            ))
        }
        (&Method::Post, "/api/v1/requests") => {
            let input: RequestInput = read_json(request, MAX_JSON_BODY)?;
            let partner = app.breaker.resolve_partner(&input.partner, now())?;
            let reason = if input.reason.trim().is_empty() {
                if input.private_explanation {
                    match app.breaker.preferences()?.locale {
                        Locale::En => "I will explain this privately.".to_owned(),
                        Locale::ZhTw => "我會私下說明。".to_owned(),
                    }
                } else {
                    return Err(BreakerError::InvalidReason);
                }
            } else {
                input.reason
            };
            let request = app.breaker.create_request(
                RequestOptions {
                    reason,
                    partner: Some(partner),
                },
                now(),
            )?;
            let token = request.encode()?;
            let transport = parse_transport(&input.transport)?;
            let mut response = json!({
                "requestId": request.payload.request_id,
                "expiresAt": request.payload.expires_at,
                "transport": input.transport,
            });
            match transport {
                PreferredTransport::Relay => {
                    let relay_url = configured_relay(app.breaker)?;
                    relay::publish_request(&relay_url, &token)?;
                }
                PreferredTransport::Manual => {
                    response["manualToken"] = Value::String(token);
                }
            }
            Ok((201, response))
        }
        (&Method::Post, "/api/v1/requests/cancel") => {
            let input: RequestIdInput = read_json(request, MAX_JSON_BODY)?;
            let request = app.breaker.cancel_request(&input.request_id, now())?;
            Ok((
                200,
                json!({ "requestId": request.payload.request_id, "status": "cancelled" }),
            ))
        }
        (&Method::Post, "/api/v1/requests/sync") => {
            let _: EmptyInput = read_json(request, MAX_JSON_BODY)?;
            let summary = relay::sync(app.breaker, &configured_relay(app.breaker)?)?;
            Ok((200, serde_json::to_value(summary).map_err(json_error)?))
        }
        (&Method::Get, "/api/v1/inbox") => {
            let relay_url = configured_relay(app.breaker)?;
            let contacts = app.breaker.contacts()?;
            let entries = relay::fetch_inbox(app.breaker, &relay_url, true, now())?;
            let views = entries
                .into_iter()
                .map(|entry| {
                    let receipt = app.remember(DisplayReceipt::Request {
                        token: entry.token,
                        relay_source: true,
                    });
                    let payload = entry.request.payload;
                    json!({
                        "receipt": receipt,
                        "requestId": payload.request_id,
                        "requesterName": contacts.nickname_for(&payload.requester),
                        "requesterKey": payload.requester,
                        "reason": payload.reason,
                        "round": payload.grant_index + 1,
                        "maximumTurns": payload.max_turns,
                        "expiresAt": payload.expires_at,
                        "expired": entry.expired,
                        "status": if entry.granted_turns.is_some() { "granted" } else { entry.relay_status.as_str() },
                        "grantedTurns": entry.granted_turns,
                    })
                })
                .collect::<Vec<_>>();
            Ok((200, json!({ "requests": views })))
        }
        (&Method::Post, "/api/v1/inbox/manual-inspect") => {
            let input: ManualRequestInput = read_json(request, MAX_JSON_BODY)?;
            let request = app.breaker.verify_request(&input.request_token)?;
            if request.payload.partner != app.breaker.identity()?.public_key {
                return Err(BreakerError::WrongPartner);
            }
            let receipt = app.remember(DisplayReceipt::Request {
                token: input.request_token,
                relay_source: false,
            });
            Ok((200, request_view(app.breaker, request, receipt, "manual")?))
        }
        (&Method::Post, "/api/v1/inbox/grant") => {
            let input: DecisionInput = read_json(request, MAX_JSON_BODY)?;
            let DisplayReceipt::Request {
                token,
                relay_source,
            } = app.take_receipt(&input.receipt)?
            else {
                return Err(BreakerError::InvalidToken(
                    "receipt is not a displayed request".to_owned(),
                ));
            };
            let grant = app.breaker.grant_request(&token, input.turns, now())?;
            let grant_token = grant.encode()?;
            if relay_source {
                relay::publish_grant(
                    &configured_relay(app.breaker)?,
                    &grant.payload.request_id,
                    &grant_token,
                )?;
                Ok((
                    200,
                    json!({ "status": "granted", "turns": grant.payload.turns }),
                ))
            } else {
                Ok((
                    200,
                    json!({ "status": "granted", "turns": grant.payload.turns, "manualToken": grant_token }),
                ))
            }
        }
        (&Method::Post, "/api/v1/inbox/deny") => {
            let input: DenyInput = read_json(request, MAX_JSON_BODY)?;
            if !input.confirm {
                return Err(BreakerError::InvalidToken(
                    "denial confirmation is required".to_owned(),
                ));
            }
            let DisplayReceipt::Request {
                token,
                relay_source,
            } = app.take_receipt(&input.receipt)?
            else {
                return Err(BreakerError::InvalidToken(
                    "receipt is not a displayed request".to_owned(),
                ));
            };
            let request = app.breaker.inspect_request(&token, now())?;
            let identity = app.breaker.identity()?;
            if request.payload.partner != identity.public_key {
                return Err(BreakerError::WrongPartner);
            }
            if relay_source {
                relay::publish_denial(
                    &configured_relay(app.breaker)?,
                    &request.payload.request_id,
                    &identity,
                )?;
                Ok((
                    200,
                    json!({ "status": "denied", "requestId": request.payload.request_id }),
                ))
            } else {
                let denial = Denial::create(&identity, &request.payload.request_id)?;
                Ok((
                    200,
                    json!({
                        "status": "denied",
                        "requestId": request.payload.request_id,
                        "manualToken": denial.encode()?,
                    }),
                ))
            }
        }
        (&Method::Post, "/api/v1/manual/redeem") => {
            let input: ManualGrantInput = read_json(request, MAX_JSON_BODY)?;
            let grant = app.breaker.redeem_grant(&input.grant_token, now())?;
            Ok((
                200,
                json!({ "status": "redeemed", "turns": grant.payload.turns, "requestId": grant.payload.request_id }),
            ))
        }
        (&Method::Post, "/api/v1/manual/apply-denial") => {
            let input: ManualDenialInput = read_json(request, MAX_JSON_BODY)?;
            let request = app.breaker.apply_denial(&input.denial_token)?;
            Ok((
                200,
                json!({ "status": "denied", "requestId": request.payload.request_id }),
            ))
        }
        (&Method::Post, "/api/v1/relay/settings") => {
            let input: RelaySettingsInput = read_json(request, MAX_JSON_BODY)?;
            let health = relay::check_health(&input.relay_url)?;
            let mut preferences = app.breaker.preferences()?;
            preferences.relay_url = Some(input.relay_url);
            preferences.preferred_transport = parse_transport(&input.preferred_transport)?;
            app.breaker.set_preferences(&preferences)?;
            Ok((200, serde_json::to_value(health).map_err(json_error)?))
        }
        (&Method::Post, "/api/v1/integrations/plan") => {
            let input: AgentInput = read_json(request, MAX_JSON_BODY)?;
            let plan = integration::plan(parse_agent(&input.agent)?, &app.breaker_home)?;
            Ok((200, serde_json::to_value(plan).map_err(json_error)?))
        }
        (&Method::Post, "/api/v1/integrations/apply") => {
            let input: IntegrationApplyInput = read_json(request, MAX_JSON_BODY)?;
            if !input.confirm {
                return Err(BreakerError::InvalidToken(
                    "integration confirmation is required".to_owned(),
                ));
            }
            let plan = integration::apply(
                app.breaker,
                parse_agent(&input.agent)?,
                &app.breaker_home,
                &input.preview_hash,
                now(),
            )?;
            Ok((200, serde_json::to_value(plan).map_err(json_error)?))
        }
        _ => Err(BreakerError::InvalidToken("API route not found".to_owned())),
    }
}

fn state_json(breaker: &Breaker) -> Result<Value> {
    let current_time = now();
    let identity = breaker.identity()?;
    let policy_state = breaker.policy_state(current_time)?;
    let preferences = breaker.preferences()?;
    let quota = breaker.quota_status(current_time)?;
    let contacts = breaker.contacts()?;
    let integrations = preferences.integrations.clone();
    let has_installed_hook = !integrations.is_empty();
    let has_hook_ping = integrations
        .iter()
        .any(|entry| entry.last_ping_at.is_some());
    let has_partner = !policy_state.active.partners.is_empty();
    let protected =
        preferences.policy_configured && has_partner && has_installed_hook && has_hook_ping;
    let latest_request = breaker
        .latest_request(current_time)?
        .map(|(request, status)| {
            json!({
                "requestId": request.payload.request_id,
                "partner": request.payload.partner,
                "reason": request.payload.reason,
                "expiresAt": request.payload.expires_at,
                "round": request.payload.grant_index + 1,
                "maximumTurns": request.payload.max_turns,
                "status": status,
            })
        });
    let next_action = if preferences.display_name.is_empty() {
        "setupProfile"
    } else if !preferences.policy_configured {
        "setupPolicy"
    } else if !has_partner {
        "pairPartner"
    } else if !has_installed_hook {
        "installIntegration"
    } else if !has_hook_ping {
        "confirmHook"
    } else if quota.available_turns == 0 {
        "requestHelp"
    } else {
        "continue"
    };
    let contact_views = contacts
        .contacts
        .iter()
        .map(|contact| {
            json!({
                "displayName": contact.nickname,
                "publicKey": contact.public_key,
                "authorized": policy_state.active.partners.contains(&contact.public_key),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "now": current_time,
        "identity": { "publicKey": identity.public_key },
        "preferences": preferences,
        "policy": policy_state,
        "policyId": policy_state.active.id()?,
        "quota": quota,
        "resetAt": policy_state.active.next_period_start(current_time)?,
        "contacts": contact_views,
        "latestRequest": latest_request,
        "readiness": {
            "policy": preferences.policy_configured,
            "partner": has_partner,
            "hookInstalled": has_installed_hook,
            "hookPing": has_hook_ping,
            "protected": protected,
        },
        "nextAction": next_action,
    }))
}

fn request_view(
    breaker: &Breaker,
    request: breaker_core::Request,
    receipt: String,
    transport: &str,
) -> Result<Value> {
    let contacts = breaker.contacts()?;
    let payload = request.payload;
    Ok(json!({
        "receipt": receipt,
        "requestId": payload.request_id,
        "requesterName": contacts.nickname_for(&payload.requester),
        "requesterKey": payload.requester,
        "reason": payload.reason,
        "round": payload.grant_index + 1,
        "maximumTurns": payload.max_turns,
        "expiresAt": payload.expires_at,
        "expired": now() >= payload.expires_at,
        "status": "pending",
        "transport": transport,
    }))
}

fn policy_from_input(active: &Policy, input: PolicyInput) -> Policy {
    Policy {
        version: 2,
        base_turns: input.base_turns,
        period: active.period.clone(),
        time_zone: input.time_zone,
        max_schedule: input.max_schedule,
        partners: active.partners.clone(),
        request_expiry_secs: input
            .request_expiry_secs
            .unwrap_or(active.request_expiry_secs),
        grant_expiry_secs: input.grant_expiry_secs.unwrap_or(active.grant_expiry_secs),
        policy_relaxation_delay_secs: input
            .policy_relaxation_delay_secs
            .unwrap_or(active.policy_relaxation_delay_secs),
        max_requests_per_period: input
            .max_requests_per_period
            .unwrap_or(active.max_requests_per_period),
    }
}

fn configured_relay(breaker: &Breaker) -> Result<String> {
    breaker
        .preferences()?
        .relay_url
        .ok_or_else(|| BreakerError::Relay("relay is not configured".to_owned()))
}

fn pairing_qr(value: &str) -> Result<String> {
    let code = QrCode::new(value.as_bytes())
        .map_err(|error| BreakerError::InvalidToken(error.to_string()))?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(256, 256)
        .dark_color(svg::Color("#22352f"))
        .light_color(svg::Color("#fffaf1"))
        .build())
}

fn read_json<T: for<'de> Deserialize<'de>>(request: &mut HttpRequest, limit: u64) -> Result<T> {
    let mut body = String::new();
    request
        .as_reader()
        .take(limit + 1)
        .read_to_string(&mut body)?;
    if body.len() as u64 > limit {
        return Err(BreakerError::InvalidToken(
            "request body is too large".to_owned(),
        ));
    }
    serde_json::from_str(&body).map_err(json_error)
}

fn json_error(error: serde_json::Error) -> BreakerError {
    BreakerError::InvalidToken(format!("invalid JSON input: {error}"))
}

fn parse_locale(value: &str) -> Result<Locale> {
    match value {
        "en" => Ok(Locale::En),
        "zh-TW" | "zh-tw" => Ok(Locale::ZhTw),
        _ => Err(BreakerError::InvalidPreferences("locale")),
    }
}

fn parse_transport(value: &str) -> Result<PreferredTransport> {
    match value {
        "manual" => Ok(PreferredTransport::Manual),
        "relay" => Ok(PreferredTransport::Relay),
        _ => Err(BreakerError::InvalidPreferences("preferred_transport")),
    }
}

fn parse_agent(value: &str) -> Result<Agent> {
    match value {
        "codex" => Ok(Agent::Codex),
        "claude" => Ok(Agent::Claude),
        _ => Err(BreakerError::InvalidPreferences("agent")),
    }
}

fn normalize_optional(value: String) -> Option<String> {
    (!value.trim().is_empty()).then_some(value)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PreferencesInput {
    display_name: String,
    locale: String,
    relay_url: Option<String>,
    preferred_transport: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyInput {
    base_turns: u32,
    time_zone: String,
    max_schedule: Vec<u32>,
    request_expiry_secs: Option<u64>,
    grant_expiry_secs: Option<u64>,
    policy_relaxation_delay_secs: Option<u64>,
    max_requests_per_period: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfirmPreviewInput {
    preview_id: String,
    confirm: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyInput {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PairingStatusInput {
    receipt: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PairingImportInput {
    receipt: String,
    confirm_fingerprint: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizeInput {
    contact: String,
    confirm: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestInput {
    partner: String,
    reason: String,
    private_explanation: bool,
    transport: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestIdInput {
    request_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManualRequestInput {
    request_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionInput {
    receipt: String,
    turns: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyInput {
    receipt: String,
    confirm: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManualGrantInput {
    grant_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManualDenialInput {
    denial_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RelaySettingsInput {
    relay_url: String,
    preferred_transport: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentInput {
    agent: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IntegrationApplyInput {
    agent: String,
    preview_hash: String,
    confirm: bool,
}

struct ApiFailure {
    status: u16,
    code: &'static str,
    params: Vec<(&'static str, Value)>,
    recovery_actions: &'static [&'static str],
}

fn api_failure(error: &BreakerError) -> ApiFailure {
    let simple = |status, code, recovery_actions| ApiFailure {
        status,
        code,
        params: Vec::new(),
        recovery_actions,
    };
    match error {
        BreakerError::QuotaExhausted => simple(409, "quota_exhausted", &["requestHelp"]),
        BreakerError::QuotaNotExhausted { remaining } => ApiFailure {
            status: 409,
            code: "quota_available",
            params: vec![("remaining", json!(remaining))],
            recovery_actions: &["returnHome"],
        },
        BreakerError::PendingRequestExists => {
            simple(409, "request_pending", &["viewRequest", "cancelRequest"])
        }
        BreakerError::RequestExpired | BreakerError::PairingExpired => {
            simple(410, "expired", &["startAgain"])
        }
        BreakerError::WrongPartner | BreakerError::WrongRequester => {
            simple(403, "identity_mismatch", &["checkPairing"])
        }
        BreakerError::InvalidRelayUrl => simple(400, "relay_url_invalid", &["editRelay"]),
        BreakerError::Relay(_) => simple(502, "relay_unavailable", &["retry", "useManual"]),
        BreakerError::IntegrationPreviewChanged => simple(409, "preview_changed", &["reviewAgain"]),
        BreakerError::Integration(_) | BreakerError::IntegrationNotInstalled => {
            simple(409, "integration_blocked", &["repairIntegration"])
        }
        BreakerError::InvalidDisplayName
        | BreakerError::InvalidPreferences(_)
        | BreakerError::InvalidPolicyField(_)
        | BreakerError::EmptyGrantSchedule
        | BreakerError::InvalidReason
        | BreakerError::ReasonTooLong { .. }
        | BreakerError::InvalidToken(_) => simple(400, "invalid_input", &["reviewFields"]),
        BreakerError::GrantExceedsRequest { maximum, .. } => ApiFailure {
            status: 400,
            code: "grant_out_of_range",
            params: vec![("maximum", json!(maximum))],
            recovery_actions: &["chooseGrant"],
        },
        BreakerError::PartnerAlreadyConfigured(_) => {
            simple(409, "partner_already_authorized", &["returnPartners"])
        }
        _ => simple(500, "local_error", &["retry", "openDiagnostics"]),
    }
}

fn header_value<'r>(request: &'r HttpRequest, name: &'static str) -> Option<&'r str> {
    request
        .headers()
        .iter()
        .find(|header| header.field.equiv(name))
        .map(|header| header.value.as_str())
}

fn host_allowed(request: &HttpRequest, allowed: &[String]) -> bool {
    header_value(request, "Host")
        .map(normalize_host)
        .is_some_and(|host| allowed.contains(&host))
}

fn normalize_host(host: &str) -> String {
    let host = host.trim().to_ascii_lowercase();
    match host.rsplit_once(':') {
        Some((name, port))
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            format!("{}:{port}", name.trim_end_matches('.'))
        }
        _ => host.trim_end_matches('.').to_owned(),
    }
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

fn respond_error(
    request: HttpRequest,
    status: u16,
    code: &str,
    params: &[(&str, Value)],
    recovery_actions: &[&str],
) -> Result<()> {
    let params = params
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect::<serde_json::Map<_, _>>();
    respond_json(
        request,
        status,
        &json!({
            "code": code,
            "params": params,
            "recoveryActions": recovery_actions,
        }),
    )
}

fn respond_json(request: HttpRequest, status: u16, value: &Value) -> Result<()> {
    let body =
        serde_json::to_string(value).map_err(|error| BreakerError::Relay(error.to_string()))?;
    respond(request, status, "application/json; charset=utf-8", &body)
}

fn respond(request: HttpRequest, status: u16, content_type: &str, body: &str) -> Result<()> {
    let headers = [
        ("Content-Type", content_type),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=()"),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
             img-src 'self' blob:; base-uri 'none'; form-action 'none'; \
             frame-ancestors 'none'",
        ),
    ];
    let mut response = Response::from_string(body).with_status_code(StatusCode(status));
    for (name, value) in headers {
        response = response.with_header(
            Header::from_bytes(name.as_bytes(), value.as_bytes()).map_err(|error| {
                BreakerError::Relay(format!("invalid response header: {error:?}"))
            })?,
        );
    }
    request.respond(response).map_err(BreakerError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_hosts_are_normalized_but_foreign_hosts_are_not_allowed() {
        assert_eq!(normalize_host("LOCALHOST.:9000"), "localhost:9000");
        assert_eq!(normalize_host("evil.example:9000"), "evil.example:9000");
    }

    #[test]
    fn api_errors_have_stable_codes_instead_of_storage_details() {
        let failure = api_failure(&BreakerError::Io(std::io::Error::other("disk detail")));
        assert_eq!(failure.code, "local_error");
        assert!(failure.params.is_empty());
    }

    #[test]
    fn pairing_qr_encodes_the_phone_deep_link() {
        let link = "https://breaker.example/#pair/BRPAIR1-example";
        let svg = pairing_qr(link).expect("qr");
        assert!(svg.starts_with("<?xml") || svg.starts_with("<svg"));
        assert!(svg.contains("#22352f"));
    }
}
