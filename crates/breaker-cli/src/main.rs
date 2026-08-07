mod web;

use breaker_core::{Breaker, BreakerError, Policy, PolicyState, Result, now};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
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
    Status,
    /// Consume one turn. Adapters call this immediately before forwarding a prompt.
    Consume,
    Request {
        /// Publish the signed request to a Worker relay after creating it.
        #[arg(long)]
        send: Option<String>,
    },
    Inspect {
        request: String,
    },
    Grant {
        request: String,
        #[arg(long)]
        turns: u32,
    },
    Deny {
        request: String,
    },
    Redeem {
        grant: String,
    },
    Sync {
        /// Worker relay base URL.
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        relay: String,
    },
    Web {
        /// Worker relay base URL.
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        relay: String,
        /// Local address for the partner web interface.
        #[arg(long, default_value = "127.0.0.1:8788")]
        listen: String,
    },
    Install {
        adapter: Adapter,
    },
}

#[derive(Debug, Subcommand)]
enum PartnerCommand {
    Add { public_key: String },
    Show,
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
    grant_step: Option<u32>,
    #[arg(long)]
    request_expiry_secs: Option<u64>,
    #[arg(long)]
    grant_expiry_secs: Option<u64>,
    #[arg(long)]
    policy_relaxation_delay_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Adapter {
    Claude,
    Codex,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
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
        Command::Init => {
            let identity = breaker.init(current_time)?;
            println!("Initialized Breaker at {}", home.display());
            println!("Public key: {}", identity.public_key);
        }
        Command::Identity => {
            println!("{}", breaker.identity()?.public_key);
        }
        Command::Partner { command } => match command {
            PartnerCommand::Add { public_key } => {
                let state = breaker.set_partner(public_key, current_time)?;
                print_policy_state(&state)?;
            }
            PartnerCommand::Show => {
                let state = breaker.policy_state(current_time)?;
                match state.active.partner_public_key {
                    Some(partner) => println!("{partner}"),
                    None => println!("No partner configured"),
                }
                if let Some(pending) = state.pending {
                    println!(
                        "Pending policy effective at Unix timestamp {}",
                        pending.effective_at
                    );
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
                let state = breaker.set_policy(policy, current_time)?;
                print_policy_state(&state)?;
            }
        },
        Command::Status => print_status(&breaker.quota_status(current_time)?),
        Command::Consume => {
            let status = breaker.consume_turn(current_time)?;
            println!("Turn consumed.");
            print_status(&status);
        }
        Command::Request { send } => {
            let request = breaker.create_request(current_time)?;
            let token = request.encode()?;
            println!("{token}");
            if let Some(relay) = send {
                web::publish_request(&relay, &token)?;
                println!("Request published to {}.", relay.trim_end_matches('/'));
            }
        }
        Command::Inspect { request } => {
            let request = breaker.inspect_request(&request, current_time)?;
            println!("Request: {}", request.payload.request_id);
            println!("Requester: {}", request.payload.requester);
            println!("Partner: {}", request.payload.partner);
            println!("Policy: {}", request.payload.policy_id);
            println!("Grant round: {}", request.payload.grant_index + 1);
            println!("Maximum grant: {} turns", request.payload.max_turns);
            println!("Expires at: {}", request.payload.expires_at);
        }
        Command::Grant { request, turns } => {
            let grant = breaker.grant_request(&request, turns, current_time)?;
            println!("{}", grant.encode()?);
        }
        Command::Deny { request } => {
            breaker.deny_request(&request, current_time)?;
            println!("Request denied.");
        }
        Command::Redeem { grant } => {
            let grant = breaker.redeem_grant(&grant, current_time)?;
            println!("Grant verified.");
            println!("+{} turns available.", grant.payload.turns);
        }
        Command::Sync { relay } => web::sync(&breaker, &relay)?,
        Command::Web { relay, listen } => web::serve(&breaker, &relay, &listen)?,
        Command::Install { adapter } => install_adapter(&home, adapter)?,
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
    if let Some(value) = options.grant_step {
        policy.grant_step = value;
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
    changed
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

fn install_adapter(home: &Path, adapter: Adapter) -> Result<()> {
    let name = match adapter {
        Adapter::Claude => "claude",
        Adapter::Codex => "codex",
    };
    let directory = home.join("adapters").join(name);
    fs::create_dir_all(&directory)?;
    let executable = env::current_exe()?;
    let script = directory.join("pre-prompt");
    let content = format!(
        "#!/bin/sh\n# Breaker V0 adapter for {name}. Invoke before forwarding each user turn.\nif output=$( {} --home {} consume 2>&1 ); then\n  exit 0\nfi\nprintf '%s\\n' \"$output\" >&2\nexit 2\n",
        shell_quote(&executable.to_string_lossy()),
        shell_quote(&home.to_string_lossy()),
    );
    fs::write(&script, content)?;
    set_executable(&script)?;
    let instructions = match adapter {
        Adapter::Claude => format!(
            "# Breaker adapter for Claude Code\n\nUse the generated `pre-prompt` command as a `UserPromptSubmit` command hook. Claude Code treats exit code 2 as a blocking hook result. The generated settings fragment is in `settings.fragment.json`; merge it into the appropriate Claude Code settings file.\n\nCommand:\n\n`{}`\n",
            script.display()
        ),
        Adapter::Codex => format!(
            "# Breaker adapter for Codex\n\nMerge `hooks.json` into the Codex hook configuration and enable hooks using the generated `config.fragment.toml`. Then trust the hook from the Codex `/hooks` menu. The command exits 2 when quota is exhausted.\n\nCommand:\n\n`{}`\n",
            script.display()
        ),
    };
    fs::write(directory.join("README.md"), instructions)?;
    if matches!(adapter, Adapter::Claude) {
        let settings = format!(
            "{{\n  \"hooks\": {{\n    \"UserPromptSubmit\": [\n      {{\n        \"hooks\": [\n          {{\n            \"type\": \"command\",\n            \"command\": {}\n          }}\n        ]\n      }}\n    ]\n  }}\n}}\n",
            json_string(&script.to_string_lossy())
        );
        fs::write(directory.join("settings.fragment.json"), settings)?;
    } else {
        let hooks = format!(
            "{{\n  \"hooks\": {{\n    \"UserPromptSubmit\": [\n      {{\n        \"hooks\": [\n          {{\n            \"type\": \"command\",\n            \"command\": {},\n            \"timeout\": 10\n          }}\n        ]\n      }}\n    ]\n  }}\n}}\n",
            json_string(&script.to_string_lossy())
        );
        fs::write(directory.join("hooks.json"), hooks)?;
        fs::write(
            directory.join("config.fragment.toml"),
            "[features]\nhooks = true\n",
        )?;
    }
    println!("Installed {name} adapter check at {}", script.display());
    println!(
        "See {} for integration instructions.",
        directory.join("README.md").display()
    );
    Ok(())
}

fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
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
                output.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}
