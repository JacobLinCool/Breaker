use crate::contacts::Contacts;
use crate::crypto::{Identity, write_private_file};
use crate::error::{BreakerError, Result};
use crate::policy::{Policy, PolicyState};
use crate::preferences::Preferences;
use crate::protocol::{Grant, Request};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

const IDENTITY_FILE: &str = "identity.toml";
const POLICY_FILE: &str = "policy.toml";
const CONTACTS_FILE: &str = "contacts.toml";
const PREFERENCES_FILE: &str = "preferences.toml";
const DATABASE_FILE: &str = "state.sqlite";

pub struct StateStore {
    home: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct QuotaStatus {
    pub period_start: u64,
    pub base_turns: u32,
    pub redeemed_turns: u32,
    pub consumed_turns: u32,
    pub available_turns: u32,
    pub grant_index: u32,
    pub grants_remaining: u32,
}

impl StateStore {
    pub fn open(home: impl AsRef<Path>) -> Result<Self> {
        let home = home.as_ref().to_path_buf();
        fs::create_dir_all(&home)?;
        let store = Self { home };
        let connection = store.connection()?;
        connection.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS usage (
                period_start INTEGER PRIMARY KEY NOT NULL,
                consumed INTEGER NOT NULL CHECK (consumed >= 0)
            );
            CREATE TABLE IF NOT EXISTS requests (
                request_id TEXT PRIMARY KEY NOT NULL,
                token TEXT NOT NULL,
                requester TEXT NOT NULL,
                partner TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                period_start INTEGER NOT NULL,
                grant_index INTEGER NOT NULL,
                max_turns INTEGER NOT NULL,
                grant_expiry_secs INTEGER NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS pending_request_per_period
                ON requests(period_start) WHERE status = 'pending';
            CREATE TABLE IF NOT EXISTS grants (
                grant_id TEXT PRIMARY KEY NOT NULL,
                request_id TEXT NOT NULL,
                token TEXT NOT NULL,
                requester TEXT NOT NULL,
                issuer TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                period_start INTEGER NOT NULL,
                grant_index INTEGER NOT NULL,
                turns INTEGER NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                redeemed_at INTEGER,
                FOREIGN KEY(request_id) REFERENCES requests(request_id)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS redeemed_grant_per_request
                ON grants(request_id) WHERE redeemed_at IS NOT NULL;
            CREATE TABLE IF NOT EXISTS inbox_cache (
                partner TEXT NOT NULL,
                position INTEGER NOT NULL,
                request_id TEXT NOT NULL,
                token TEXT NOT NULL,
                fetched_at INTEGER NOT NULL,
                PRIMARY KEY (partner, position)
            );
            ",
        )?;
        Ok(store)
    }

    pub fn identity_exists(&self) -> bool {
        self.home.join(IDENTITY_FILE).is_file()
    }

    pub fn policy_exists(&self) -> bool {
        self.home.join(POLICY_FILE).is_file()
    }

    pub fn load_identity(&self) -> Result<Identity> {
        Identity::load(&self.home.join(IDENTITY_FILE))
    }

    pub fn save_identity(&self, identity: &Identity) -> Result<()> {
        identity.save(&self.home.join(IDENTITY_FILE))
    }

    pub fn load_policy_state(&self) -> Result<PolicyState> {
        let content = fs::read_to_string(self.home.join(POLICY_FILE)).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                BreakerError::NotInitialized
            } else {
                BreakerError::Io(error)
            }
        })?;
        let state: PolicyState = toml::from_str(&content)?;
        state.active.validate()?;
        if let Some(pending) = &state.pending {
            pending.policy.validate()?;
        }
        Ok(state)
    }

    pub fn save_policy_state(&self, state: &PolicyState) -> Result<()> {
        state.active.validate()?;
        if let Some(pending) = &state.pending {
            pending.policy.validate()?;
        }
        let content = toml::to_string_pretty(state)?;
        write_private_file(&self.home.join(POLICY_FILE), content.as_bytes())
    }

    pub fn replace_initial_policy(&self, policy: Policy) -> Result<()> {
        policy.validate()?;
        let preferences = self.load_preferences()?;
        if preferences.policy_configured {
            return Err(BreakerError::InitialSetupComplete);
        }
        let current = self.load_policy_state()?;
        if !current.active.partners.is_empty() || current.pending.is_some() {
            return Err(BreakerError::InitialSetupComplete);
        }
        self.save_policy_state(&PolicyState {
            active: policy.normalized(),
            pending: None,
        })
    }

    pub fn load_contacts(&self) -> Result<Contacts> {
        Contacts::load(&self.home.join(CONTACTS_FILE))
    }

    pub fn save_contacts(&self, contacts: &Contacts) -> Result<()> {
        contacts.save(&self.home.join(CONTACTS_FILE))
    }

    pub fn load_preferences(&self) -> Result<Preferences> {
        Preferences::load(&self.home.join(PREFERENCES_FILE))
    }

    pub fn save_preferences(&self, preferences: &Preferences) -> Result<()> {
        preferences.save(&self.home.join(PREFERENCES_FILE))
    }

    pub fn activate_pending_policy(&self, now: u64) -> Result<()> {
        if !self.policy_exists() {
            return Ok(());
        }
        let mut state = self.load_policy_state()?;
        let Some(pending) = state.pending.take() else {
            return Ok(());
        };
        if now < pending.effective_at {
            state.pending = Some(pending);
            return Ok(());
        }
        state.active = pending.policy;
        self.save_policy_state(&state)?;
        Ok(())
    }

    pub fn quota_status(&self, policy: &Policy, now: u64) -> Result<QuotaStatus> {
        let period_start = policy.period_start(now)?;
        let connection = self.connection()?;
        let consumed = connection
            .query_row(
                "SELECT consumed FROM usage WHERE period_start = ?1",
                params![period_start],
                |row| row.get::<_, u64>(0),
            )
            .optional()?
            .unwrap_or(0);
        let redeemed = connection
            .query_row(
                "SELECT COALESCE(SUM(turns), 0) FROM grants WHERE period_start = ?1 AND redeemed_at IS NOT NULL",
                params![period_start],
                |row| row.get::<_, u64>(0),
            )
            ?;
        let available = u64::from(policy.base_turns)
            .saturating_add(redeemed)
            .saturating_sub(consumed);
        let grant_index = connection.query_row(
            "SELECT COUNT(*) FROM grants WHERE period_start = ?1 AND redeemed_at IS NOT NULL",
            params![period_start],
            |row| row.get::<_, u64>(0),
        )?;
        let grant_index = u32::try_from(grant_index)
            .map_err(|_| BreakerError::InvalidToken("too many grants".to_owned()))?;
        let grants_remaining = policy
            .max_schedule
            .len()
            .saturating_sub(grant_index as usize) as u32;
        Ok(QuotaStatus {
            period_start,
            base_turns: policy.base_turns,
            redeemed_turns: u32::try_from(redeemed)
                .map_err(|_| BreakerError::InvalidToken("too many redeemed turns".to_owned()))?,
            consumed_turns: u32::try_from(consumed)
                .map_err(|_| BreakerError::InvalidToken("too many consumed turns".to_owned()))?,
            available_turns: u32::try_from(available)
                .map_err(|_| BreakerError::InvalidToken("too many available turns".to_owned()))?,
            grant_index,
            grants_remaining,
        })
    }

    pub fn consume_turn(&self, policy: &Policy, now: u64) -> Result<QuotaStatus> {
        let period_start = policy.period_start(now)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let consumed = read_consumed(&transaction, period_start)?;
        let redeemed = read_redeemed(&transaction, period_start)?;
        let allowance = u64::from(policy.base_turns).saturating_add(redeemed);
        if consumed >= allowance {
            return Err(BreakerError::QuotaExhausted);
        }
        transaction.execute(
            "INSERT INTO usage(period_start, consumed) VALUES(?1, 1)
             ON CONFLICT(period_start) DO UPDATE SET consumed = consumed + 1",
            params![period_start],
        )?;
        transaction.commit()?;
        self.quota_status(policy, now)
    }

    /// Every request opened this period, whatever became of it.
    pub fn requests_in_period(&self, period_start: u64) -> Result<u32> {
        let connection = self.connection()?;
        let count = connection.query_row(
            "SELECT COUNT(*) FROM requests WHERE period_start = ?1",
            params![period_start],
            |row| row.get::<_, u64>(0),
        )?;
        u32::try_from(count).map_err(|_| BreakerError::InvalidToken("too many requests".to_owned()))
    }

    pub fn next_grant_index(&self, period_start: u64) -> Result<u32> {
        let connection = self.connection()?;
        let count = connection.query_row(
            "SELECT COUNT(*) FROM grants WHERE period_start = ?1 AND redeemed_at IS NOT NULL",
            params![period_start],
            |row| row.get::<_, u64>(0),
        )?;
        u32::try_from(count).map_err(|_| BreakerError::InvalidToken("too many grants".to_owned()))
    }

    pub fn pending_request_exists(&self, period_start: u64, now: u64) -> Result<bool> {
        let connection = self.connection()?;
        connection.execute(
            "UPDATE requests SET status = 'expired'
             WHERE period_start = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![period_start, now],
        )?;
        Ok(connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM requests WHERE period_start = ?1 AND status = 'pending')",
            params![period_start],
            |row| row.get::<_, bool>(0),
        )?)
    }

    pub fn record_request(&self, request: &Request, token: &str) -> Result<()> {
        let payload = &request.payload;
        self.connection()?.execute(
            "INSERT INTO requests(
                request_id, token, requester, partner, policy_id, period_start,
                grant_index, max_turns, grant_expiry_secs, issued_at, expires_at, status
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'pending')",
            params![
                payload.request_id,
                token,
                payload.requester,
                payload.partner,
                payload.policy_id,
                payload.period_start,
                payload.grant_index,
                payload.max_turns,
                payload.grant_expiry_secs,
                payload.issued_at,
                payload.expires_at,
            ],
        )?;
        Ok(())
    }

    pub fn request_by_id(&self, request_id: &str) -> Result<Request> {
        let connection = self.connection()?;
        let token = connection
            .query_row(
                "SELECT token FROM requests WHERE request_id = ?1",
                params![request_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or(BreakerError::RequestNotFound)?;
        let request = Request::decode(&token)?;
        request.verify()?;
        Ok(request)
    }

    pub fn latest_request(&self, period_start: u64, now: u64) -> Result<Option<(Request, String)>> {
        let connection = self.connection()?;
        connection.execute(
            "UPDATE requests SET status = 'expired'
             WHERE period_start = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![period_start, now],
        )?;
        let entry = connection
            .query_row(
                "SELECT token, status FROM requests
                 WHERE period_start = ?1 ORDER BY issued_at DESC LIMIT 1",
                params![period_start],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        entry
            .map(|(token, status)| {
                let request = Request::decode(&token)?;
                request.verify()?;
                Ok((request, status))
            })
            .transpose()
    }

    pub fn mark_request_denied_if_present(&self, request_id: &str) -> Result<()> {
        self.connection()?.execute(
            "UPDATE requests SET status = 'denied' WHERE request_id = ?1 AND status = 'pending'",
            params![request_id],
        )?;
        Ok(())
    }

    pub fn request_status(&self, request_id: &str) -> Result<String> {
        self.connection()?
            .query_row(
                "SELECT status FROM requests WHERE request_id = ?1",
                params![request_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .ok_or(BreakerError::RequestNotFound)
    }

    pub fn redeem_grant(&self, grant: &Grant, token: &str, now: u64) -> Result<()> {
        let payload = &grant.payload;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let request_redeemed = transaction.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM grants WHERE request_id = ?1 AND redeemed_at IS NOT NULL
             )",
            params![payload.request_id],
            |row| row.get::<_, bool>(0),
        )?;
        if request_redeemed {
            return Err(BreakerError::GrantAlreadyRedeemed);
        }
        let existing = transaction
            .query_row(
                "SELECT redeemed_at FROM grants WHERE grant_id = ?1",
                params![payload.grant_id],
                |row| row.get::<_, Option<u64>>(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(BreakerError::GrantAlreadyRedeemed);
        }
        // Rounds advance only on redemption. This read must share the immediate
        // transaction with the insert: otherwise two processes can both observe
        // round N before either records its grant, then redeem two different
        // requests at the same schedule position.
        let expected_index = transaction.query_row(
            "SELECT COUNT(*) FROM grants WHERE period_start = ?1 AND redeemed_at IS NOT NULL",
            params![payload.period_start],
            |row| row.get::<_, u64>(0),
        )?;
        let expected_index = u32::try_from(expected_index)
            .map_err(|_| BreakerError::InvalidToken("too many grants".to_owned()))?;
        if payload.grant_index != expected_index {
            return Err(BreakerError::GrantRoundMismatch {
                round: payload.grant_index + 1,
                expected: expected_index + 1,
            });
        }
        transaction.execute(
            "INSERT INTO grants(
                grant_id, request_id, token, requester, issuer, policy_id,
                period_start, grant_index, turns, issued_at, expires_at, redeemed_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                payload.grant_id,
                payload.request_id,
                token,
                payload.requester,
                payload.issuer,
                payload.policy_id,
                payload.period_start,
                payload.grant_index,
                payload.turns,
                payload.issued_at,
                payload.expires_at,
                now,
            ],
        )?;
        transaction.execute(
            "UPDATE requests SET status = 'redeemed' WHERE request_id = ?1",
            params![payload.request_id],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Replace the numbered snapshot that `breaker inbox` printed.
    ///
    /// Positions are resolved from this snapshot and never from a fresh fetch:
    /// a request arriving between listing and granting would otherwise shift the
    /// numbers and the partner would approve something they never read.
    pub fn replace_inbox_cache(
        &self,
        partner: &str,
        entries: &[(u32, String, String)],
        now: u64,
    ) -> Result<()> {
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM inbox_cache WHERE partner = ?1",
            params![partner],
        )?;
        for (position, request_id, token) in entries {
            transaction.execute(
                "INSERT INTO inbox_cache(partner, position, request_id, token, fetched_at)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![partner, position, request_id, token, now],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// The cached token for a listed position, with the time it was fetched.
    pub fn inbox_cache_entry(&self, partner: &str, position: u32) -> Result<Option<(String, u64)>> {
        Ok(self
            .connection()?
            .query_row(
                "SELECT token, fetched_at FROM inbox_cache WHERE partner = ?1 AND position = ?2",
                params![partner, position],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?)),
            )
            .optional()?)
    }

    fn connection(&self) -> Result<Connection> {
        Ok(Connection::open(self.home.join(DATABASE_FILE))?)
    }
}

fn read_consumed(transaction: &Transaction<'_>, period_start: u64) -> Result<u64> {
    Ok(transaction
        .query_row(
            "SELECT consumed FROM usage WHERE period_start = ?1",
            params![period_start],
            |row| row.get::<_, u64>(0),
        )
        .optional()?
        .unwrap_or(0))
}

fn read_redeemed(transaction: &Transaction<'_>, period_start: u64) -> Result<u64> {
    Ok(transaction
        .query_row(
            "SELECT COALESCE(SUM(turns), 0) FROM grants WHERE period_start = ?1 AND redeemed_at IS NOT NULL",
            params![period_start],
            |row| row.get::<_, u64>(0),
        )
        ?)
}
