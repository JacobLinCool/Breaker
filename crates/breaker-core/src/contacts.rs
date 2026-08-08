//! Local, human-readable labels for public keys.
//!
//! Two properties are deliberate and load-bearing:
//!
//! - Nicknames never enter [`crate::Policy::id`]. Renaming somebody must not
//!   invalidate a request that is already in flight.
//! - Nicknames never leave this machine. The relay only ever sees public keys,
//!   so who you call "mum" stays between you and your disk.

use crate::crypto::{Identity, PublicKeyText, write_private_file};
use crate::error::{BreakerError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const CONTACTS_VERSION: u32 = 1;
const MAX_NICKNAME_CHARS: usize = 64;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Contact {
    pub nickname: String,
    pub public_key: PublicKeyText,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Contacts {
    pub version: u32,
    #[serde(default)]
    pub contacts: Vec<Contact>,
}

impl Default for Contacts {
    fn default() -> Self {
        Self {
            version: CONTACTS_VERSION,
            contacts: Vec::new(),
        }
    }
}

impl Contacts {
    /// A missing file is an empty address book, not an error: contacts are
    /// optional convenience, unlike an identity or a policy.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(BreakerError::Io(error)),
        };
        let contacts: Self = toml::from_str(&content)?;
        if contacts.version != CONTACTS_VERSION {
            return Err(BreakerError::InvalidToken(format!(
                "unsupported contacts version {}",
                contacts.version
            )));
        }
        Ok(contacts)
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        write_private_file(path, toml::to_string_pretty(self)?.as_bytes())
    }

    pub fn nickname_for(&self, public_key: &str) -> Option<&str> {
        self.contacts
            .iter()
            .find(|contact| contact.public_key == public_key)
            .map(|contact| contact.nickname.as_str())
    }

    pub fn public_key_for(&self, nickname: &str) -> Option<&str> {
        self.contacts
            .iter()
            .find(|contact| contact.nickname.eq_ignore_ascii_case(nickname))
            .map(|contact| contact.public_key.as_str())
    }

    /// Resolve either a nickname or a literal public key to a public key.
    pub fn resolve(&self, needle: &str) -> Option<&str> {
        if let Some(contact) = self
            .contacts
            .iter()
            .find(|contact| contact.public_key == needle)
        {
            return Some(contact.public_key.as_str());
        }
        self.public_key_for(needle)
    }

    /// `alice (brpk_4jzu…Vj-8I)`, or the bare key when nobody has named it.
    pub fn label(&self, public_key: &str) -> String {
        match self.nickname_for(public_key) {
            Some(nickname) => format!("{nickname} ({})", abbreviate(public_key)),
            None => public_key.to_owned(),
        }
    }

    pub fn upsert(&mut self, nickname: &str, public_key: &str) -> Result<()> {
        validate_nickname(nickname)?;
        Identity::validate_public_key(public_key)?;
        if let Some(existing) = self
            .contacts
            .iter()
            .find(|contact| contact.nickname.eq_ignore_ascii_case(nickname))
            && existing.public_key != public_key
        {
            return Err(BreakerError::NicknameInUse(nickname.to_owned()));
        }
        self.contacts
            .retain(|contact| contact.public_key != public_key);
        self.contacts.push(Contact {
            nickname: nickname.to_owned(),
            public_key: public_key.to_owned(),
        });
        self.contacts
            .sort_by(|left, right| left.nickname.cmp(&right.nickname));
        Ok(())
    }

    pub fn remove(&mut self, needle: &str) -> Result<()> {
        let public_key = self
            .resolve(needle)
            .ok_or_else(|| BreakerError::UnknownContact(needle.to_owned()))?
            .to_owned();
        self.contacts
            .retain(|contact| contact.public_key != public_key);
        Ok(())
    }
}

fn validate_nickname(nickname: &str) -> Result<()> {
    // A `brpk_` prefix would make `--to <needle>` ambiguous between a nickname
    // and a literal key, so the namespaces are kept disjoint.
    if nickname.is_empty()
        || nickname.chars().count() > MAX_NICKNAME_CHARS
        || nickname.trim() != nickname
        || nickname.starts_with("brpk_")
        || nickname.chars().any(char::is_control)
    {
        return Err(BreakerError::InvalidNickname(nickname.to_owned()));
    }
    Ok(())
}

pub(crate) fn abbreviate(public_key: &str) -> String {
    // Show enough of both ends that two keys are told apart at a glance without
    // making the console unreadable.
    let body = public_key.strip_prefix("brpk_").unwrap_or(public_key);
    if body.chars().count() <= 12 {
        return public_key.to_owned();
    }
    let head: String = body.chars().take(4).collect();
    let tail: String = body
        .chars()
        .skip(body.chars().count().saturating_sub(4))
        .collect();
    format!("brpk_{head}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn key() -> PublicKeyText {
        Identity::generate().public_key
    }

    #[test]
    fn contacts_round_trip_through_disk() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("contacts.toml");
        assert_eq!(
            Contacts::load(&path).expect("missing file"),
            Contacts::default()
        );

        let alice = key();
        let mut contacts = Contacts::default();
        contacts.upsert("alice", &alice).expect("upsert");
        contacts.save(&path).expect("save");

        let loaded = Contacts::load(&path).expect("load");
        assert_eq!(loaded.nickname_for(&alice), Some("alice"));
        assert_eq!(loaded.public_key_for("ALICE"), Some(alice.as_str()));
        assert_eq!(loaded.resolve(&alice), Some(alice.as_str()));
        assert!(loaded.label(&alice).starts_with("alice (brpk_"));
    }

    #[test]
    fn a_nickname_cannot_impersonate_a_public_key() {
        let mut contacts = Contacts::default();
        for nickname in ["", " alice", "alice ", "brpk_alice", &"n".repeat(65)] {
            assert!(
                matches!(
                    contacts.upsert(nickname, &key()),
                    Err(BreakerError::InvalidNickname(_))
                ),
                "expected {nickname:?} to be rejected"
            );
        }
    }

    #[test]
    fn one_nickname_cannot_point_at_two_people() {
        let mut contacts = Contacts::default();
        contacts.upsert("alice", &key()).expect("first");
        assert!(matches!(
            contacts.upsert("Alice", &key()),
            Err(BreakerError::NicknameInUse(_))
        ));
    }

    #[test]
    fn renaming_a_key_replaces_rather_than_duplicates() {
        let alice = key();
        let mut contacts = Contacts::default();
        contacts.upsert("alice", &alice).expect("first");
        contacts.upsert("alice-work", &alice).expect("rename");
        assert_eq!(contacts.contacts.len(), 1);
        assert_eq!(contacts.nickname_for(&alice), Some("alice-work"));

        contacts.remove("alice-work").expect("remove");
        assert!(contacts.contacts.is_empty());
        assert!(matches!(
            contacts.remove("alice-work"),
            Err(BreakerError::UnknownContact(_))
        ));
    }

    #[test]
    fn an_unnamed_key_labels_as_itself() {
        let contacts = Contacts::default();
        let stranger = key();
        assert_eq!(contacts.label(&stranger), stranger);
    }
}
