mod crypto;
mod error;
mod policy;
mod protocol;
mod store;

pub use crypto::{Identity, PublicKeyText};
pub use error::{BreakerError, Result};
pub use policy::{PendingPolicy, Period, Policy, PolicyState};
pub use protocol::{Grant, GrantPayload, Request, RequestPayload, RequestSpec};
pub use store::{QuotaStatus, StateStore};

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Return the current Unix timestamp in seconds.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before Unix epoch")
        .as_secs()
}

/// High-level V0 operations used by the CLI and adapter scripts.
pub struct Breaker {
    store: StateStore,
}

impl Breaker {
    pub fn open(home: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            store: StateStore::open(home)?,
        })
    }

    pub fn init(&self, now: u64) -> Result<Identity> {
        let identity = if self.store.identity_exists() {
            self.store.load_identity()?
        } else {
            let identity = Identity::generate();
            self.store.save_identity(&identity)?;
            identity
        };

        if !self.store.policy_exists() {
            self.store.save_policy_state(&PolicyState::default())?;
        } else {
            self.store.activate_pending_policy(now)?;
        }

        Ok(identity)
    }

    pub fn identity(&self) -> Result<Identity> {
        self.store.load_identity()
    }

    pub fn policy_state(&self, now: u64) -> Result<PolicyState> {
        self.store.activate_pending_policy(now)?;
        self.store.load_policy_state()
    }

    pub fn set_policy(&self, policy: Policy, now: u64) -> Result<PolicyState> {
        policy.validate()?;
        self.store.activate_pending_policy(now)?;
        let current = self.store.load_policy_state()?;
        let state = current.schedule(policy, now)?;
        self.store.save_policy_state(&state)?;
        Ok(state)
    }

    pub fn set_partner(&self, partner: PublicKeyText, now: u64) -> Result<PolicyState> {
        Identity::validate_public_key(&partner)?;
        let state = self.policy_state(now)?;
        let mut policy = state.active.clone();
        policy.partner_public_key = Some(partner);
        self.set_policy(policy, now)
    }

    pub fn quota_status(&self, now: u64) -> Result<QuotaStatus> {
        let policy = self.policy_state(now)?.active;
        self.store.quota_status(&policy, now)
    }

    pub fn create_request(&self, now: u64) -> Result<Request> {
        let identity = self.store.load_identity()?;
        let policy = self.policy_state(now)?.active;
        let partner = policy
            .partner_public_key
            .clone()
            .ok_or(BreakerError::PartnerNotConfigured)?;
        let status = self.store.quota_status(&policy, now)?;
        if status.available_turns > 0 {
            return Err(BreakerError::QuotaNotExhausted {
                remaining: status.available_turns,
            });
        }

        let period_start = policy.period_start(now);
        let grant_index = self.store.next_grant_index(period_start)?;
        let max_turns = policy
            .max_schedule
            .get(grant_index as usize)
            .copied()
            .ok_or(BreakerError::GrantScheduleExhausted)?;
        if self.store.pending_request_exists(period_start, now)? {
            return Err(BreakerError::PendingRequestExists);
        }

        let request = Request::create(
            &identity,
            RequestSpec {
                partner,
                policy_id: policy.id()?,
                period_start,
                grant_index,
                max_turns,
                grant_expiry_secs: policy.grant_expiry_secs,
                issued_at: now,
                expires_at: now.saturating_add(policy.request_expiry_secs),
            },
        );
        self.store.record_request(&request, &request.encode()?)?;
        Ok(request)
    }

    pub fn inspect_request(&self, token: &str, now: u64) -> Result<Request> {
        let request = Request::decode(token)?;
        request.verify()?;
        if now >= request.payload.expires_at {
            return Err(BreakerError::RequestExpired);
        }
        Ok(request)
    }

    pub fn grant_request(&self, token: &str, turns: u32, now: u64) -> Result<Grant> {
        let issuer = self.store.load_identity()?;
        let request = self.inspect_request(token, now)?;
        if request.payload.partner != issuer.public_key {
            return Err(BreakerError::WrongPartner);
        }
        if turns == 0 || turns > request.payload.max_turns {
            return Err(BreakerError::GrantExceedsRequest {
                requested: turns,
                maximum: request.payload.max_turns,
            });
        }

        let grant = Grant::create(
            &issuer,
            &request,
            turns,
            now,
            now.saturating_add(request.payload.grant_expiry_secs),
        );
        Ok(grant)
    }

    pub fn redeem_grant(&self, token: &str, now: u64) -> Result<Grant> {
        let identity = self.store.load_identity()?;
        let policy = self.policy_state(now)?.active;
        let grant = Grant::decode(token)?;
        grant.verify()?;
        if now >= grant.payload.expires_at {
            return Err(BreakerError::GrantExpired);
        }
        if grant.payload.requester != identity.public_key {
            return Err(BreakerError::WrongRequester);
        }
        if policy.partner_public_key.as_deref() != Some(grant.payload.issuer.as_str()) {
            return Err(BreakerError::WrongPartner);
        }
        if grant.payload.policy_id != policy.id()? {
            return Err(BreakerError::PolicyMismatch);
        }
        if grant.payload.period_start != policy.period_start(now) {
            return Err(BreakerError::PeriodMismatch);
        }
        let max_turns = policy
            .max_schedule
            .get(grant.payload.grant_index as usize)
            .copied()
            .ok_or(BreakerError::GrantScheduleExhausted)?;
        if grant.payload.turns == 0 || grant.payload.turns > max_turns {
            return Err(BreakerError::GrantExceedsRequest {
                requested: grant.payload.turns,
                maximum: max_turns,
            });
        }
        let local_request = self.store.request_by_id(&grant.payload.request_id)?;
        if local_request.payload.requester != identity.public_key
            || local_request.payload.partner != grant.payload.issuer
            || local_request.payload.policy_id != grant.payload.policy_id
            || local_request.payload.grant_index != grant.payload.grant_index
        {
            return Err(BreakerError::RequestMismatch);
        }
        match self
            .store
            .request_status(&grant.payload.request_id)?
            .as_str()
        {
            "denied" => return Err(BreakerError::RequestNotEligible),
            "redeemed" => return Err(BreakerError::GrantAlreadyRedeemed),
            "pending" | "expired" => {}
            _ => return Err(BreakerError::RequestNotEligible),
        }

        self.store.redeem_grant(&grant, &grant.encode()?, now)?;
        Ok(grant)
    }

    pub fn deny_request(&self, token: &str, now: u64) -> Result<()> {
        let request = self.inspect_request(token, now)?;
        self.store
            .mark_request_denied_if_present(&request.payload.request_id)
    }

    pub fn consume_turn(&self, now: u64) -> Result<QuotaStatus> {
        let policy = self.policy_state(now)?.active;
        self.store.consume_turn(&policy, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn signed_request_round_trips_and_tampering_fails() {
        let requester = Identity::generate();
        let partner = Identity::generate();
        let request = Request::create(
            &requester,
            RequestSpec {
                partner: partner.public_key.clone(),
                policy_id: "brpol_test".to_owned(),
                period_start: 1_700_000_000,
                grant_index: 0,
                max_turns: 20,
                grant_expiry_secs: 600,
                issued_at: 1_700_000_001,
                expires_at: 1_700_000_601,
            },
        );
        let token = request.encode().expect("encode request");
        let decoded = Request::decode(&token).expect("decode request");
        decoded.verify().expect("verify request");

        let mut tampered = token.into_bytes();
        let position = tampered.len() - 2;
        tampered[position] = if tampered[position] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let decoded = Request::decode(std::str::from_utf8(&tampered).expect("token is UTF-8"))
            .expect("decode tampered request");
        assert!(decoded.verify().is_err());
    }

    #[test]
    fn offline_request_grant_redeem_flow_is_replay_safe() {
        let root = tempdir().expect("tempdir");
        let home_a = root.path().join("a");
        let home_b = root.path().join("b");
        let breaker_a = Breaker::open(&home_a).expect("open A");
        let breaker_b = Breaker::open(&home_b).expect("open B");
        let identity_a = breaker_a.init(1_700_000_000).expect("init A");
        let identity_b = breaker_b.init(1_700_000_000).expect("init B");

        breaker_a
            .set_partner(identity_b.public_key, 1_700_000_000)
            .expect("set partner");
        let mut policy = breaker_a
            .policy_state(1_700_000_000)
            .expect("policy")
            .active;
        policy.base_turns = 1;
        policy.max_schedule = vec![3];
        breaker_a
            .set_policy(policy, 1_700_000_000)
            .expect("set policy");
        breaker_a
            .consume_turn(1_700_000_001)
            .expect("consume base turn");

        let request = breaker_a
            .create_request(1_700_000_002)
            .expect("create request");
        let grant = breaker_b
            .grant_request(&request.encode().expect("encode request"), 2, 1_700_000_003)
            .expect("grant request");
        breaker_a
            .redeem_grant(&grant.encode().expect("encode grant"), 1_700_000_004)
            .expect("redeem grant");
        let quota = breaker_a
            .quota_status(1_700_000_005)
            .expect("quota after redeem");
        assert_eq!(quota.available_turns, 2);

        let replay = breaker_a.redeem_grant(&grant.encode().expect("encode grant"), 1_700_000_006);
        assert!(matches!(replay, Err(BreakerError::GrantAlreadyRedeemed)));

        let second_grant = breaker_b
            .grant_request(&request.encode().expect("encode request"), 2, 1_700_000_007)
            .expect("issue duplicate grant for replay test");
        let duplicate_request = breaker_a.redeem_grant(
            &second_grant.encode().expect("encode second grant"),
            1_700_000_008,
        );
        assert!(matches!(
            duplicate_request,
            Err(BreakerError::GrantAlreadyRedeemed)
        ));
        assert_eq!(identity_a.public_key, request.payload.requester);
    }

    #[test]
    fn relaxing_policy_is_delayed_but_initial_partner_is_immediate() {
        let root = tempdir().expect("tempdir");
        let breaker = Breaker::open(root.path()).expect("open");
        let identity = breaker.init(1_700_000_000).expect("init");
        let partner = Identity::generate();
        let state = breaker
            .set_partner(partner.public_key, 1_700_000_000)
            .expect("initial partner");
        assert!(state.pending.is_none());

        let mut relaxed = state.active;
        relaxed.base_turns = identity.public_key.len() as u32;
        relaxed.base_turns += 1;
        let state = breaker
            .set_policy(relaxed, 1_700_000_001)
            .expect("schedule relaxed policy");
        assert!(state.pending.is_some());
        assert_eq!(state.active.base_turns, 30);
    }

    #[test]
    fn a_different_partner_cannot_issue_a_grant() {
        let root = tempdir().expect("tempdir");
        let requester = Identity::generate();
        let configured_partner = Identity::generate();
        let breaker = Breaker::open(root.path()).expect("open");
        breaker.init(1_700_000_000).expect("initialize local state");
        let request = Request::create(
            &requester,
            RequestSpec {
                partner: configured_partner.public_key,
                policy_id: "brpol_test".to_owned(),
                period_start: 1_700_000_000,
                grant_index: 0,
                max_turns: 5,
                grant_expiry_secs: 600,
                issued_at: 1_700_000_000,
                expires_at: 1_700_000_600,
            },
        );
        let wrong_home = root.path().join("wrong");
        let wrong_breaker = Breaker::open(wrong_home).expect("open wrong partner");
        wrong_breaker
            .init(1_700_000_000)
            .expect("initialize wrong partner");
        let result = wrong_breaker.grant_request(
            &request.encode().expect("encode request"),
            1,
            1_700_000_001,
        );
        assert!(matches!(result, Err(BreakerError::WrongPartner)));
    }

    #[test]
    fn expired_and_policy_mismatched_grants_are_rejected() {
        let root = tempdir().expect("tempdir");
        let home_a = root.path().join("a");
        let home_b = root.path().join("b");
        let breaker_a = Breaker::open(&home_a).expect("open A");
        let breaker_b = Breaker::open(&home_b).expect("open B");
        let identity_b = breaker_b.init(1_700_000_000).expect("init B");
        breaker_a.init(1_700_000_000).expect("init A");
        breaker_a
            .set_partner(identity_b.public_key, 1_700_000_000)
            .expect("set partner");
        let mut policy = breaker_a
            .policy_state(1_700_000_000)
            .expect("policy")
            .active;
        policy.base_turns = 1;
        policy.max_schedule = vec![3];
        policy.grant_expiry_secs = 1;
        breaker_a
            .set_policy(policy, 1_700_000_000)
            .expect("set policy");
        breaker_a.consume_turn(1_700_000_001).expect("consume");
        let request = breaker_a.create_request(1_700_000_002).expect("request");
        let grant = breaker_b
            .grant_request(&request.encode().expect("encode request"), 1, 1_700_000_003)
            .expect("grant");
        let expired = breaker_a.redeem_grant(&grant.encode().expect("encode grant"), 1_700_000_004);
        assert!(matches!(expired, Err(BreakerError::GrantExpired)));

        let mut stricter = breaker_a
            .policy_state(1_700_000_003)
            .expect("active policy")
            .active;
        stricter.max_schedule = vec![2];
        breaker_a
            .set_policy(stricter, 1_700_000_003)
            .expect("tighten policy");
        let grant = breaker_b
            .grant_request(&request.encode().expect("encode request"), 1, 1_700_000_003)
            .expect("grant under old policy");
        let mismatch = breaker_a.redeem_grant(
            &grant.encode().expect("encode mismatched grant"),
            1_700_000_003,
        );
        assert!(matches!(mismatch, Err(BreakerError::PolicyMismatch)));
    }

    #[test]
    fn denied_local_request_cannot_be_redeemed_and_can_be_replaced() {
        let root = tempdir().expect("tempdir");
        let home_a = root.path().join("a");
        let home_b = root.path().join("b");
        let breaker_a = Breaker::open(&home_a).expect("open A");
        let breaker_b = Breaker::open(&home_b).expect("open B");
        let identity_b = breaker_b.init(1_700_000_000).expect("init B");
        breaker_a.init(1_700_000_000).expect("init A");
        breaker_a
            .set_partner(identity_b.public_key, 1_700_000_000)
            .expect("set partner");
        let mut policy = breaker_a
            .policy_state(1_700_000_000)
            .expect("policy")
            .active;
        policy.base_turns = 1;
        policy.max_schedule = vec![3];
        breaker_a
            .set_policy(policy, 1_700_000_000)
            .expect("set policy");
        breaker_a.consume_turn(1_700_000_001).expect("consume");
        let request = breaker_a.create_request(1_700_000_002).expect("request");
        let grant = breaker_b
            .grant_request(&request.encode().expect("encode request"), 1, 1_700_000_003)
            .expect("grant");
        breaker_a
            .deny_request(&request.encode().expect("encode request"), 1_700_000_003)
            .expect("deny local request");
        assert!(matches!(
            breaker_a.redeem_grant(&grant.encode().expect("encode grant"), 1_700_000_004),
            Err(BreakerError::RequestNotEligible)
        ));
        breaker_a
            .create_request(1_700_000_005)
            .expect("replacement request");
    }
}
