mod app;
mod integration;
mod relay;

use breaker_core::{
    Agent, Breaker, BreakerError, Policy, PolicyState, RequestOptions, Result, now,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "breaker",
    version,
    about = "A social circuit breaker for coding-agent loops"
)]
struct Cli {
    /// Override the local state directory (defaults to $HOME/.breaker).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Open the complete local Breaker experience in your browser.
    App {
        /// Print the loopback URL without opening the default browser.
        #[arg(long)]
        no_open: bool,
    },
    Init,
    Identity,
    Partner {
        #[command(subcommand)]
        command: PartnerCommand,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    Contact {
        #[command(subcommand)]
        command: ContactCommand,
    },
    Status,
    /// Consume one turn. Adapters call this immediately before forwarding a prompt.
    Consume,
    Request {
        /// Which partner to ask. Required once several partners are configured.
        #[arg(long, value_name = "NICKNAME_OR_KEY")]
        to: Option<String>,
        /// Why you need more turns. Your partner reads this before deciding, and
        /// it is covered by the request signature.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
        /// Publish the signed request to the relay after creating it.
        #[arg(long)]
        send: bool,
        #[command(flatten)]
        relay: RelayArgs,
    },
    /// List the requests waiting for your decision, newest expiry last.
    Inbox {
        /// Include requests that are already granted, denied, or expired.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        relay: RelayArgs,
    },
    Inspect {
        /// A BRREQ1- token, or an inbox position from the last `breaker inbox`.
        request: String,
    },
    Grant {
        /// A BRREQ1- token, or an inbox position from the last `breaker inbox`.
        request: String,
        #[arg(long)]
        turns: u32,
        #[command(flatten)]
        relay: RelayArgs,
    },
    Deny {
        /// A BRREQ1- token, or an inbox position from the last `breaker inbox`.
        request: String,
        /// Only mark your own request cancelled locally; never contact the relay.
        #[arg(long)]
        local_only: bool,
        #[command(flatten)]
        relay: RelayArgs,
    },
    Redeem {
        grant: String,
    },
    Sync {
        #[command(flatten)]
        relay: RelayArgs,
    },
    /// Commands invoked by an installed Codex or Claude hook.
    Hook {
        #[command(subcommand)]
        command: HookCommand,
    },
}

#[derive(Args, Clone, Debug)]
struct RelayArgs {
    /// Worker relay base URL. The default suits `wrangler dev`; point
    /// BREAKER_RELAY at your own deployment instead of passing it every time.
    #[arg(
        long,
        env = "BREAKER_RELAY",
        default_value = "http://127.0.0.1:8787",
        value_name = "URL"
    )]
    relay: String,
}

#[derive(Debug, Subcommand)]
enum PartnerCommand {
    /// Trust a public key to authorize your requests.
    Add {
        public_key: String,
        /// Remember them under a name, so you can say `--to alice` later.
        #[arg(long, value_name = "NICKNAME")]
        name: Option<String>,
    },
    /// Stop trusting a partner. Immediate while at least one partner remains.
    Remove { partner: String },
    #[command(alias = "show")]
    List,
}

#[derive(Debug, Subcommand)]
enum ContactCommand {
    /// Name a public key locally. Names never leave this machine.
    Add {
        public_key: String,
        #[arg(long, value_name = "NICKNAME")]
        name: String,
    },
    Remove {
        contact: String,
    },
    List,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    Show,
    Set(PolicyOptions),
}

#[derive(Debug, Args)]
struct PolicyOptions {
    #[arg(long)]
    base_turns: Option<u32>,
    #[arg(long, value_delimiter = ',')]
    max_schedule: Option<Vec<u32>>,
    #[arg(long)]
    time_zone: Option<String>,
    #[arg(long)]
    request_expiry_secs: Option<u64>,
    #[arg(long)]
    grant_expiry_secs: Option<u64>,
    #[arg(long)]
    policy_relaxation_delay_secs: Option<u64>,
    /// How many requests may be opened per period, whatever their outcome.
    #[arg(long)]
    max_requests_per_period: Option<u32>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Adapter {
    Claude,
    Codex,
}

impl From<Adapter> for Agent {
    fn from(value: Adapter) -> Self {
        match value {
            Adapter::Claude => Agent::Claude,
            Adapter::Codex => Agent::Codex,
        }
    }
}

#[derive(Debug, Subcommand)]
enum HookCommand {
    /// Record that the installed integration actually ran.
    Ping {
        #[arg(long)]
        agent: Adapter,
    },
    /// Atomically consume one turn before a prompt is forwarded.
    Consume {
        #[arg(long)]
        agent: Adapter,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(BreakerError::QuotaExhausted) => {
            eprintln!("breaker: quota is exhausted; open `breaker app` to ask a partner for help");
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("breaker: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let home = cli.home.unwrap_or(default_home()?);
    let breaker = Breaker::open(&home)?;
    let current_time = now();

    match cli.command {
        Command::App { no_open } => app::serve(&breaker, &home, no_open)?,
        Command::Init => {
            let identity = breaker.init(current_time)?;
            println!("Initialized Breaker at {}", home.display());
            println!("Public key: {}", identity.public_key);
        }
        Command::Identity => {
            println!("{}", breaker.identity()?.public_key);
        }
        Command::Partner { command } => match command {
            PartnerCommand::Add { public_key, name } => {
                if let Some(name) = &name {
                    breaker.add_contact(name, &public_key)?;
                }
                let update = breaker.add_partner(public_key, current_time)?;
                print_policy_update(&update)?;
            }
            PartnerCommand::Remove { partner } => {
                let update = breaker.remove_partner(&partner, current_time)?;
                print_policy_update(&update)?;
            }
            PartnerCommand::List => {
                let state = breaker.policy_state(current_time)?;
                let contacts = breaker.contacts()?;
                if state.active.partners.is_empty() {
                    println!("No partner configured");
                }
                for partner in &state.active.partners {
                    println!("{}", contacts.label(partner));
                }
                if let Some(pending) = state.pending {
                    println!(
                        "Pending policy effective at Unix timestamp {}",
                        pending.effective_at
                    );
                }
            }
        },
        Command::Contact { command } => match command {
            ContactCommand::Add { public_key, name } => {
                breaker.add_contact(&name, &public_key)?;
                println!("{name} is now {public_key}");
            }
            ContactCommand::Remove { contact } => {
                breaker.remove_contact(&contact)?;
                println!("Contact removed.");
            }
            ContactCommand::List => {
                let contacts = breaker.contacts()?;
                if contacts.contacts.is_empty() {
                    println!("No contacts recorded");
                }
                for contact in &contacts.contacts {
                    println!("{}\t{}", contact.nickname, contact.public_key);
                }
            }
        },
        Command::Policy { command } => match command {
            PolicyCommand::Show => print_policy_state(&breaker.policy_state(current_time)?)?,
            PolicyCommand::Set(options) => {
                let mut policy = breaker.policy_state(current_time)?.active;
                let changed = apply_policy_options(&mut policy, options);
                if !changed {
                    return Err(BreakerError::InvalidPolicyField(
                        "no policy options provided",
                    ));
                }
                let update = breaker.set_policy(policy, current_time)?;
                print_policy_update(&update)?;
            }
        },
        Command::Status => print_status(&breaker.quota_status(current_time)?),
        Command::Consume => {
            let status = breaker.consume_turn(current_time)?;
            println!("Turn consumed.");
            print_status(&status);
        }
        Command::Request {
            to,
            reason,
            send,
            relay,
        } => {
            let partner = match to {
                Some(needle) => Some(breaker.resolve_partner(&needle, current_time)?),
                None => None,
            };
            let options = RequestOptions {
                reason: reason.unwrap_or_default(),
                partner,
            };
            let request = breaker.create_request(options, current_time)?;
            let token = request.encode()?;
            println!("{token}");
            if send {
                relay::publish_request(&relay.relay, &token)?;
                println!(
                    "Request published to {}.",
                    relay.relay.trim_end_matches('/')
                );
            }
        }
        Command::Inbox { all, relay } => {
            let identity = breaker.identity()?;
            let entries = relay::fetch_inbox(&breaker, &relay.relay, all, current_time)?;
            let cache: Vec<_> = entries
                .iter()
                .map(|entry| {
                    (
                        entry.position,
                        entry.request.payload.request_id.clone(),
                        entry.token.clone(),
                    )
                })
                .collect();
            breaker.replace_inbox_cache(&identity.public_key, &cache, current_time)?;
            if entries.is_empty() {
                println!("Nothing is waiting for your decision.");
            }
            let contacts = breaker.contacts()?;
            for entry in &entries {
                let payload = &entry.request.payload;
                println!(
                    "#{}  {}  round {}  up to {} turns  {}",
                    entry.position,
                    contacts.label(&payload.requester),
                    payload.grant_index + 1,
                    payload.max_turns,
                    expiry_phrase(payload.expires_at, current_time),
                );
                println!("    {}", summarize_reason(&payload.reason));
            }
        }
        Command::Inspect { request } => {
            let resolved = resolve_request_argument(&breaker, &request, current_time)?;
            let request = breaker.inspect_request(&resolved.token, current_time)?;
            let contacts = breaker.contacts()?;
            println!("Request: {}", request.payload.request_id);
            println!("Requester: {}", contacts.label(&request.payload.requester));
            println!("Partner: {}", contacts.label(&request.payload.partner));
            println!("Policy: {}", request.payload.policy_id);
            println!("Grant round: {}", request.payload.grant_index + 1);
            println!("Maximum grant: {} turns", request.payload.max_turns);
            println!(
                "Expires in: {}",
                format_duration(request.payload.expires_at.saturating_sub(current_time))
            );
            println!("Reason: {}", summarize_reason(&request.payload.reason));
        }
        Command::Grant {
            request,
            turns,
            relay,
        } => {
            let resolved = resolve_request_argument(&breaker, &request, current_time)?;
            let grant = breaker.grant_request(&resolved.token, turns, current_time)?;
            let token = grant.encode()?;
            println!("{token}");
            // A request that came from the inbox came through the relay, so the
            // grant goes back the same way — otherwise `breaker sync` would have
            // nothing to collect and the whole numbered workflow would still end
            // in copy-and-paste.
            if resolved.from_inbox {
                relay::publish_grant(&relay.relay, &grant.payload.request_id, &token)?;
                println!("Grant published to {}.", relay.relay.trim_end_matches('/'));
            }
        }
        Command::Deny {
            request,
            relay,
            local_only,
        } => {
            let resolved = resolve_request_argument(&breaker, &request, current_time)?;
            let requested = breaker.verify_request(&resolved.token)?;
            let identity = breaker.identity()?;
            // Cancelling your own pending request and refusing somebody else's
            // are the same command; which one this is depends on which side of
            // the request you are on.
            if requested.payload.requester == identity.public_key {
                breaker.deny_request(&resolved.token, current_time)?;
                println!("Request cancelled. You can open a replacement now.");
            } else if local_only {
                println!("Nothing to do locally: that request is not yours.");
            } else {
                relay::publish_denial(&relay.relay, &requested.payload.request_id, &identity)?;
                println!("Request denied.");
            }
        }
        Command::Redeem { grant } => {
            let grant = breaker.redeem_grant(&grant, current_time)?;
            println!("Grant verified.");
            println!("+{} turns available.", grant.payload.turns);
        }
        Command::Sync { relay } => {
            let summary = relay::sync(&breaker, &relay.relay)?;
            for grant in summary.redeemed {
                println!("Redeemed {} turns for {}.", grant.turns, grant.request_id);
            }
            for request_id in summary.denied_request_ids {
                println!("Request {request_id} was denied.");
            }
            if summary.pending > 0 {
                println!("{} request(s) are still pending.", summary.pending);
            }
        }
        Command::Hook { command } => match command {
            HookCommand::Ping { agent } => {
                breaker.mark_hook_ping(agent.into(), current_time)?;
            }
            HookCommand::Consume { agent } => {
                let agent = Agent::from(agent);
                if breaker.preferences()?.integration(agent).is_none() {
                    return Err(BreakerError::IntegrationNotInstalled);
                }
                breaker.consume_turn(current_time)?;
            }
        },
    }

    Ok(())
}

fn default_home() -> Result<PathBuf> {
    let home = env::var_os("HOME").ok_or_else(|| {
        BreakerError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "HOME is not set; pass --home explicitly",
        ))
    })?;
    Ok(PathBuf::from(home).join(".breaker"))
}

fn apply_policy_options(policy: &mut Policy, options: PolicyOptions) -> bool {
    let mut changed = false;
    if let Some(value) = options.base_turns {
        policy.base_turns = value;
        changed = true;
    }
    if let Some(value) = options.max_schedule {
        policy.max_schedule = value;
        changed = true;
    }
    if let Some(value) = options.time_zone {
        policy.time_zone = value;
        changed = true;
    }
    if let Some(value) = options.request_expiry_secs {
        policy.request_expiry_secs = value;
        changed = true;
    }
    if let Some(value) = options.grant_expiry_secs {
        policy.grant_expiry_secs = value;
        changed = true;
    }
    if let Some(value) = options.policy_relaxation_delay_secs {
        policy.policy_relaxation_delay_secs = value;
        changed = true;
    }
    if let Some(value) = options.max_requests_per_period {
        policy.max_requests_per_period = value;
        changed = true;
    }
    changed
}

/// Turn `1` into the token that `breaker inbox` showed at position 1.
///
/// The position is resolved from that stored snapshot and never from a fresh
/// fetch: a request arriving between listing and granting would otherwise shift
/// the numbering, and the partner would authorize something they never read.
/// The cached token is then re-verified by the command that uses it, so a
/// tampered cache row can only fail to verify, never mis-authorize.
struct ResolvedRequest {
    token: String,
    /// True when the token came from a stored inbox listing, which also means it
    /// reached us through the relay.
    from_inbox: bool,
}

fn resolve_request_argument(
    breaker: &Breaker,
    argument: &str,
    now: u64,
) -> Result<ResolvedRequest> {
    let Ok(position) = argument.parse::<u32>() else {
        return Ok(ResolvedRequest {
            token: argument.to_owned(),
            from_inbox: false,
        });
    };
    let identity = breaker.identity()?;
    let (token, fetched_at) = breaker
        .inbox_cache_entry(&identity.public_key, position)?
        .ok_or(BreakerError::InboxPositionNotFound(position))?;
    let request = breaker.verify_request(&token)?;
    let contacts = breaker.contacts()?;
    eprintln!(
        "Resolved #{position} → {} · round {} · up to {} turns · {}",
        contacts.label(&request.payload.requester),
        request.payload.grant_index + 1,
        request.payload.max_turns,
        summarize_reason(&request.payload.reason),
    );
    if now.saturating_sub(fetched_at) > 300 {
        eprintln!("warning: that inbox listing is over 5 minutes old; run `breaker inbox` again.");
    }
    Ok(ResolvedRequest {
        token,
        from_inbox: true,
    })
}

/// Collapse a reason onto one line for terminal output.
///
/// The protocol already rejects control characters, but this is the place a
/// foreign token's text reaches a human, so the newlines it *does* allow are
/// flattened rather than given the chance to scroll the numbers above it away.
fn summarize_reason(reason: &str) -> String {
    if reason.trim().is_empty() {
        return "(no reason given)".to_owned();
    }
    let flattened: String = reason
        .chars()
        .map(|character| {
            if character.is_whitespace() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let collapsed = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 200 {
        let head: String = collapsed.chars().take(199).collect();
        format!("{head}…")
    } else {
        collapsed
    }
}

fn expiry_phrase(expires_at: u64, now: u64) -> String {
    if now >= expires_at {
        "expired".to_owned()
    } else {
        format!("expires in {}", format_duration(expires_at - now))
    }
}

fn format_duration(seconds: u64) -> String {
    match seconds {
        0 => "0s".to_owned(),
        seconds if seconds < 60 => format!("{seconds}s"),
        seconds if seconds < 3_600 => format!("{}m {}s", seconds / 60, seconds % 60),
        seconds => format!("{}h {}m", seconds / 3_600, (seconds % 3_600) / 60),
    }
}

fn print_policy_update(update: &breaker_core::PolicyUpdate) -> Result<()> {
    print_policy_state(&update.state)?;
    if let Some(discarded) = &update.discarded {
        // An immediate edit clears any pending relaxation. Saying so out loud is
        // the difference between a rule and a silently vanished partner.
        println!(
            "Discarded a pending policy change that was scheduled for Unix timestamp {}.",
            discarded.effective_at
        );
    }
    Ok(())
}

fn print_policy_state(state: &PolicyState) -> Result<()> {
    println!("{}", toml::to_string_pretty(state)?);
    if let Some(pending) = &state.pending {
        println!(
            "Pending policy effective at Unix timestamp {}",
            pending.effective_at
        );
    }
    Ok(())
}

fn print_status(status: &breaker_core::QuotaStatus) {
    println!("Period start: {}", status.period_start);
    println!("Base quota: {} turns", status.base_turns);
    println!("Redeemed grants: +{} turns", status.redeemed_turns);
    println!("Used: {} turns", status.consumed_turns);
    println!("Available: {} turns", status.available_turns);
    println!("Grant round: {}", status.grant_index + 1);
    println!("Grant rounds remaining: {}", status.grants_remaining);
}
