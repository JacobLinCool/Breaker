use crate::crypto::write_private_file;
use crate::error::{BreakerError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use url::{Host, Url};

const PREFERENCES_VERSION: u32 = 1;
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Locale {
    #[default]
    En,
    ZhTw,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PreferredTransport {
    #[default]
    Manual,
    Relay,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Agent {
    Codex,
    Claude,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IntegrationStatus {
    pub agent: Agent,
    pub config_path: String,
    pub config_hash: String,
    pub installed_at: u64,
    pub last_ping_at: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub version: u32,
    pub display_name: String,
    pub locale: Locale,
    pub relay_url: Option<String>,
    pub preferred_transport: PreferredTransport,
    pub policy_configured: bool,
    #[serde(default)]
    pub integrations: Vec<IntegrationStatus>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            version: PREFERENCES_VERSION,
            display_name: String::new(),
            locale: Locale::En,
            relay_url: None,
            preferred_transport: PreferredTransport::Manual,
            policy_configured: false,
            integrations: Vec::new(),
        }
    }
}

impl Preferences {
    pub fn validate(&self) -> Result<()> {
        if self.version != PREFERENCES_VERSION {
            return Err(BreakerError::InvalidPreferences("version"));
        }
        if !self.display_name.is_empty() {
            validate_display_name(&self.display_name)?;
        }
        if let Some(relay_url) = &self.relay_url {
            validate_relay_url(relay_url)?;
        }
        for integration in &self.integrations {
            if integration.config_path.is_empty()
                || integration.config_hash.len() != 64
                || !integration
                    .config_hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(BreakerError::InvalidPreferences("integrations"));
            }
        }
        Ok(())
    }

    pub(crate) fn load(path: &Path) -> Result<Self> {
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(BreakerError::Io(error)),
        };
        let preferences: Self = toml::from_str(&content)?;
        preferences.validate()?;
        Ok(preferences)
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        write_private_file(path, toml::to_string_pretty(self)?.as_bytes())
    }

    pub fn integration(&self, agent: Agent) -> Option<&IntegrationStatus> {
        self.integrations
            .iter()
            .find(|integration| integration.agent == agent)
    }

    pub fn upsert_integration(&mut self, integration: IntegrationStatus) {
        self.integrations
            .retain(|existing| existing.agent != integration.agent);
        self.integrations.push(integration);
        self.integrations.sort_by_key(|entry| match entry.agent {
            Agent::Codex => 0,
            Agent::Claude => 1,
        });
    }
}

pub fn validate_display_name(value: &str) -> Result<()> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > MAX_DISPLAY_NAME_BYTES
        || value.chars().any(is_disallowed_text_character)
    {
        return Err(BreakerError::InvalidDisplayName);
    }
    Ok(())
}

pub fn validate_relay_url(value: &str) -> Result<()> {
    let url = Url::parse(value).map_err(|_| BreakerError::InvalidRelayUrl)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(BreakerError::InvalidRelayUrl);
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(url.host()) => Ok(()),
        _ => Err(BreakerError::InvalidRelayUrl),
    }
}

fn is_loopback_host(host: Option<Host<&str>>) -> bool {
    match host {
        Some(Host::Domain(value)) => value.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(value)) => value.is_loopback(),
        Some(Host::Ipv6(value)) => value.is_loopback(),
        None => false,
    }
}

fn is_disallowed_text_character(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{202a}'
                ..='\u{202e}'
                    | '\u{2066}'
                    ..='\u{2069}'
                    | '\u{200e}'
                    | '\u{200f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls_are_https_or_explicit_loopback_http() {
        for accepted in [
            "https://relay.example/",
            "http://localhost:8787/",
            "http://127.0.0.1:8787/",
            "http://[::1]:8787/",
        ] {
            validate_relay_url(accepted).expect(accepted);
        }
        for rejected in [
            "http://relay.example/",
            "ftp://relay.example/",
            "https://user@relay.example/",
            "https://relay.example/path",
            "https://relay.example/?token=secret",
        ] {
            assert!(validate_relay_url(rejected).is_err(), "{rejected}");
        }
    }

    #[test]
    fn display_names_reject_ambiguous_or_invisible_content() {
        for rejected in ["", " Alice", "Alice ", "A\nB", "A\u{202e}B"] {
            assert!(validate_display_name(rejected).is_err(), "{rejected:?}");
        }
        validate_display_name("林小安").expect("ordinary name");
    }
}
