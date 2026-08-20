use breaker_core::{Agent, Breaker, BreakerError, IntegrationStatus, Result};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationPlan {
    pub agent: Agent,
    pub agent_version: String,
    pub config_path: String,
    pub before: Option<Value>,
    pub after: Value,
    pub preview_hash: String,
    pub requires_agent_confirmation: bool,
}

pub fn plan(agent: Agent, breaker_home: &Path) -> Result<IntegrationPlan> {
    let agent_version = detect_supported_version(agent)?;
    let config_path = config_path(agent)?;
    let before = read_document(&config_path)?;
    let executable = env::current_exe()?;
    let after = merge_hooks(
        before.clone(),
        &hook_command(&executable, breaker_home, agent, "ping"),
        &hook_command(&executable, breaker_home, agent, "consume"),
    )?;
    let content = serialize_document(&after)?;
    Ok(IntegrationPlan {
        agent,
        agent_version,
        config_path: config_path.to_string_lossy().into_owned(),
        before,
        after,
        preview_hash: hash(&content),
        requires_agent_confirmation: matches!(agent, Agent::Codex),
    })
}

pub fn apply(
    breaker: &Breaker,
    agent: Agent,
    breaker_home: &Path,
    expected_hash: &str,
    now: u64,
) -> Result<IntegrationPlan> {
    let current = plan(agent, breaker_home)?;
    if current.preview_hash != expected_hash {
        return Err(BreakerError::IntegrationPreviewChanged);
    }
    let path = PathBuf::from(&current.config_path);
    apply_document(&path, &current.after, now)?;
    let previous_ping = breaker
        .preferences()?
        .integration(agent)
        .and_then(|entry| entry.last_ping_at);
    breaker.record_integration_install(IntegrationStatus {
        agent,
        config_path: current.config_path.clone(),
        config_hash: current.preview_hash.clone(),
        installed_at: now,
        last_ping_at: previous_ping,
    })?;
    Ok(current)
}

fn apply_document(path: &Path, after: &Value, now: u64) -> Result<()> {
    if path.is_file() {
        let backup = path.with_extension(format!(
            "{}.breaker-backup-{now}",
            path.extension()
                .and_then(|extension| extension.to_str())
                .unwrap_or("json")
        ));
        fs::copy(path, backup)?;
    }
    let content = serialize_document(after)?;
    write_private_file(path, &content)?;
    let reparsed: Value = serde_json::from_slice(&fs::read(path)?)
        .map_err(|error| BreakerError::Integration(error.to_string()))?;
    if reparsed != *after {
        return Err(BreakerError::Integration(
            "written hook configuration did not reparse to the preview".to_owned(),
        ));
    }
    Ok(())
}

fn detect_supported_version(agent: Agent) -> Result<String> {
    let executable = match agent {
        Agent::Codex => "codex",
        Agent::Claude => "claude",
    };
    let output = Command::new(executable)
        .arg("--version")
        .output()
        .map_err(|error| {
            BreakerError::Integration(format!("could not run `{executable} --version`: {error}"))
        })?;
    if !output.status.success() {
        return Err(BreakerError::Integration(format!(
            "`{executable} --version` exited with {}",
            output.status
        )));
    }
    let version = String::from_utf8(output.stdout)
        .map_err(|error| BreakerError::Integration(error.to_string()))?
        .trim()
        .to_owned();
    validate_version_text(&version)?;
    Ok(version)
}

fn validate_version_text(version: &str) -> Result<()> {
    let numeric = version
        .split(|character: char| !(character.is_ascii_digit() || character == '.'))
        .find(|part| part.contains('.') && part.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .ok_or_else(|| BreakerError::Integration("agent version is not recognizable".to_owned()))?;
    let mut parts = numeric.split('.');
    let major = parts
        .next()
        .and_then(|part| part.parse::<u64>().ok())
        .ok_or_else(|| BreakerError::Integration("agent version is not recognizable".to_owned()))?;
    let minor = parts
        .next()
        .and_then(|part| part.parse::<u64>().ok())
        .ok_or_else(|| BreakerError::Integration("agent version is not recognizable".to_owned()))?;
    if major == 0 && minor == 0 {
        return Err(BreakerError::Integration(
            "agent version does not support managed hook installation".to_owned(),
        ));
    }
    Ok(())
}

fn config_path(agent: Agent) -> Result<PathBuf> {
    let directory = match agent {
        Agent::Codex => env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".codex"))),
        Agent::Claude => env::var_os("CLAUDE_CONFIG_DIR")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".claude"))),
    }
    .ok_or_else(|| {
        BreakerError::Integration("agent configuration directory is not available".to_owned())
    })?;
    Ok(directory.join(match agent {
        Agent::Codex => "hooks.json",
        Agent::Claude => "settings.json",
    }))
}

fn read_document(path: &Path) -> Result<Option<Value>> {
    let content = match fs::read(path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(BreakerError::Io(error)),
    };
    let value: Value = serde_json::from_slice(&content)
        .map_err(|error| BreakerError::Integration(format!("invalid agent JSON: {error}")))?;
    if !value.is_object() {
        return Err(BreakerError::Integration(
            "agent configuration must be a JSON object".to_owned(),
        ));
    }
    Ok(Some(value))
}

fn merge_hooks(before: Option<Value>, ping: &str, consume: &str) -> Result<Value> {
    let mut root = match before.unwrap_or_else(|| Value::Object(Map::new())) {
        Value::Object(root) => root,
        _ => {
            return Err(BreakerError::Integration(
                "agent configuration must be a JSON object".to_owned(),
            ));
        }
    };
    for disabled in ["disableHooks", "hooksDisabled"] {
        if root.get(disabled) == Some(&Value::Bool(true)) {
            return Err(BreakerError::Integration(
                "hooks are explicitly disabled in the agent configuration".to_owned(),
            ));
        }
    }
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| BreakerError::Integration("`hooks` must be a JSON object".to_owned()))?;
    merge_event(hooks, "SessionStart", ping)?;
    merge_event(hooks, "UserPromptSubmit", consume)?;
    Ok(Value::Object(root))
}

fn merge_event(hooks: &mut Map<String, Value>, event: &str, command: &str) -> Result<()> {
    let entries = hooks
        .entry(event)
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| {
            BreakerError::Integration(format!("`hooks.{event}` must be a JSON array"))
        })?;
    let already_present = entries.iter().any(|entry| {
        entry
            .get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|commands| {
                commands.iter().any(|candidate| {
                    candidate.get("command").and_then(Value::as_str) == Some(command)
                })
            })
    });
    if !already_present {
        entries.push(json!({
            "hooks": [{ "type": "command", "command": command, "timeout": 10 }]
        }));
    }
    Ok(())
}

fn hook_command(executable: &Path, home: &Path, agent: Agent, action: &str) -> String {
    let agent = match agent {
        Agent::Codex => "codex",
        Agent::Claude => "claude",
    };
    format!(
        "{} --home {} hook {action} --agent {agent}",
        shell_quote(&executable.to_string_lossy()),
        shell_quote(&home.to_string_lossy())
    )
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn serialize_document(value: &Value) -> Result<Vec<u8>> {
    let mut content = serde_json::to_vec_pretty(value)
        .map_err(|error| BreakerError::Integration(error.to_string()))?;
    content.push(b'\n');
    Ok(content)
}

fn hash(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn write_private_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("breaker-tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hook_merge_preserves_existing_entries_and_is_idempotent() {
        let original = json!({
            "theme": "quiet",
            "hooks": {
                "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "existing" }] }]
            }
        });
        let once = merge_hooks(Some(original), "ping", "consume").expect("first merge");
        let twice = merge_hooks(Some(once.clone()), "ping", "consume").expect("second merge");
        assert_eq!(once, twice);
        assert_eq!(once["theme"], "quiet");
        assert_eq!(
            once["hooks"]["UserPromptSubmit"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn malformed_or_disabled_hook_configuration_fails_closed() {
        assert!(merge_hooks(Some(json!({ "hooks": [] })), "ping", "consume").is_err());
        assert!(merge_hooks(Some(json!({ "disableHooks": true })), "ping", "consume").is_err());
    }

    #[test]
    fn atomic_apply_creates_a_backup_and_reparses_the_exact_preview() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("hooks.json");
        fs::write(&path, b"{\"existing\":true}\n").expect("existing config");
        let after = merge_hooks(
            read_document(&path).expect("read"),
            "breaker ping",
            "breaker consume",
        )
        .expect("merge");
        apply_document(&path, &after, 42).expect("apply");
        let reparsed: Value = serde_json::from_slice(&fs::read(&path).expect("new config"))
            .expect("new config parses");
        assert_eq!(reparsed, after);
        let backup = path.with_extension("json.breaker-backup-42");
        let original: Value =
            serde_json::from_slice(&fs::read(backup).expect("backup")).expect("backup parses");
        assert_eq!(original, json!({ "existing": true }));
        assert!(!path.with_extension("breaker-tmp").exists());
    }

    #[test]
    fn preview_hash_is_stable_and_unsupported_versions_fail_closed() {
        let value = json!({ "hooks": {} });
        let first = hash(&serialize_document(&value).expect("serialize"));
        let second = hash(&serialize_document(&value).expect("serialize"));
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        validate_version_text("codex-cli 1.2.3").expect("supported");
        assert!(validate_version_text("codex-cli 0.0.9").is_err());
        assert!(validate_version_text("unknown").is_err());
    }
}
