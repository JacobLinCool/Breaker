mod contacts;
mod crypto;
mod error;
mod pairing;
mod policy;
mod preferences;
mod protocol;
mod store;

pub use contacts::{Contact, Contacts};
pub use crypto::{Identity, PublicKeyText, random_secret};
pub use error::{BreakerError, Result};
pub use pairing::{
    DEFAULT_PAIRING_TTL_SECS, PairingAcceptance, PairingAcceptancePayload, PairingInvitation,
    PairingInvitationPayload, format_pairing_code, generate_pairing_code, normalize_pairing_code,
    pairing_code_hash,
};
pub use policy::{MAX_PARTNERS, PendingPolicy, Period, Policy, PolicyState, PolicyUpdate};
pub use preferences::{
    Agent, IntegrationStatus, Locale, MAX_DISPLAY_NAME_BYTES, Preferences, PreferredTransport,
    validate_display_name, validate_relay_url,
};
pub use protocol::{
    Denial, DenialPayload, Grant, GrantPayload, MAX_REASON_BYTES, Request, RequestPayload,
    RequestSpec, relay_deny_message, relay_pairing_message, relay_push_message,
};
pub use store::{QuotaStatus, StateStore};

/// Everything the caller may choose when opening a request. Grouped into a struct
/// so adding a field does not ripple through every call site.
#[derive(Clone, Debug, Default)]
pub struct RequestOptions {
    /// Free text the partner reads before deciding. Empty means none given.
    pub reason: String,
    /// Which configured partner to address. `None` is only unambiguous when
    /// exactly one partner is configured.
    pub partner: Option<PublicKeyText>,
}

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

    pub fn set_policy(&self, policy: Policy, now: u64) -> Result<PolicyUpdate> {
        policy.validate()?;
        self.store.activate_pending_policy(now)?;
        let current = self.store.load_policy_state()?;
        let update = current.schedule(policy, now)?;
        self.store.save_policy_state(&update.state)?;
        Ok(update)
    }

    pub fn configure_initial_policy(&self, policy: Policy) -> Result<PolicyState> {
        self.store.replace_initial_policy(policy)?;
        let mut preferences = self.store.load_preferences()?;
        preferences.policy_configured = true;
        self.store.save_preferences(&preferences)?;
        self.store.load_policy_state()
    }

    pub fn partners(&self, now: u64) -> Result<Vec<PublicKeyText>> {
        Ok(self.policy_state(now)?.active.partners)
    }

    /// The first partner takes effect immediately; every later addition is a
    /// relaxation and waits out the configured delay.
    pub fn add_partner(&self, partner: PublicKeyText, now: u64) -> Result<PolicyUpdate> {
        Identity::validate_public_key(&partner)?;
        let state = self.policy_state(now)?;
        // Consecutive partner additions describe one future partner set. Build
        // on the pending policy when there is one so adding Carol cannot silently
        // erase Bob while Bob is still waiting out the relaxation delay. Calling
        // `set_policy` below deliberately restarts the full delay from `now`, so
        // every newly added partner waits for the configured commitment period.
        let mut policy = state
            .pending
            .map(|pending| pending.policy)
            .unwrap_or(state.active);
        if policy.partners.contains(&partner) {
            return Err(BreakerError::PartnerAlreadyConfigured(partner));
        }
        policy.partners.push(partner);
        self.set_policy(policy, now)
    }

    pub fn remove_partner(&self, needle: &str, now: u64) -> Result<PolicyUpdate> {
        let mut policy = self.policy_state(now)?.active;
        let partner = self.resolve_partner(needle, now)?;
        policy.partners.retain(|existing| existing != &partner);
        self.set_policy(policy, now)
    }

    /// Map a nickname or a literal public key onto a configured partner.
    pub fn resolve_partner(&self, needle: &str, now: u64) -> Result<PublicKeyText> {
        let partners = self.partners(now)?;
        if partners.iter().any(|partner| partner == needle) {
            return Ok(needle.to_owned());
        }
        let contacts = self.store.load_contacts()?;
        match contacts.public_key_for(needle) {
            Some(key) if partners.iter().any(|partner| partner == key) => Ok(key.to_owned()),
            _ => Err(BreakerError::UnknownPartner(needle.to_owned())),
        }
    }

    pub fn quota_status(&self, now: u64) -> Result<QuotaStatus> {
        let policy = self.policy_state(now)?.active;
        self.store.quota_status(&policy, now)
    }

    pub fn contacts(&self) -> Result<Contacts> {
        self.store.load_contacts()
    }

    pub fn preferences(&self) -> Result<Preferences> {
        self.store.load_preferences()
    }

    pub fn set_preferences(&self, preferences: &Preferences) -> Result<()> {
        self.store.save_preferences(preferences)
    }

    pub fn create_pairing_invitation(
        &self,
        relay_url: &str,
        code_hash: &str,
        now: u64,
    ) -> Result<PairingInvitation> {
        let identity = self.store.load_identity()?;
        let preferences = self.store.load_preferences()?;
        PairingInvitation::create(
            &identity,
            &preferences.display_name,
            relay_url,
            code_hash,
            now,
        )
    }

    /// Importing a signed phone acceptance only creates a local contact.
    /// Trusting that contact to authorize requests remains an explicit
    /// `add_partner` action.
    pub fn import_pairing_acceptance(
        &self,
        invitation_token: &str,
        acceptance_token: &str,
        now: u64,
    ) -> Result<PairingAcceptance> {
        let invitation = PairingInvitation::decode(invitation_token)?;
        let acceptance = PairingAcceptance::decode(acceptance_token)?;
        acceptance.inspect_for(&invitation, now)?;
        if invitation.payload.requester != self.store.load_identity()?.public_key {
            return Err(BreakerError::WrongRequester);
        }
        self.add_contact(
            &acceptance.payload.partner_display_name,
            &acceptance.payload.partner,
        )?;
        Ok(acceptance)
    }

    pub fn record_integration_install(&self, integration: IntegrationStatus) -> Result<()> {
        let mut preferences = self.store.load_preferences()?;
        preferences.upsert_integration(integration);
        self.store.save_preferences(&preferences)
    }

    pub fn mark_hook_ping(&self, agent: Agent, now: u64) -> Result<()> {
        let mut preferences = self.store.load_preferences()?;
        let integration = preferences
            .integrations
            .iter_mut()
            .find(|integration| integration.agent == agent)
            .ok_or(BreakerError::IntegrationNotInstalled)?;
        integration.last_ping_at = Some(now);
        self.store.save_preferences(&preferences)
    }

    pub fn add_contact(&self, nickname: &str, public_key: &str) -> Result<Contacts> {
        let mut contacts = self.store.load_contacts()?;
        contacts.upsert(nickname, public_key)?;
        self.store.save_contacts(&contacts)?;
        Ok(contacts)
    }

    pub fn remove_contact(&self, needle: &str) -> Result<Contacts> {
        let mut contacts = self.store.load_contacts()?;
        contacts.remove(needle)?;
        self.store.save_contacts(&contacts)?;
        Ok(contacts)
    }

    pub fn create_request(&self, options: RequestOptions, now: u64) -> Result<Request> {
        let identity = self.store.load_identity()?;
        let policy = self.policy_state(now)?.active;
        let partner = match options.partner {
            Some(requested) => {
                if !policy.partners.contains(&requested) {
                    return Err(BreakerError::UnknownPartner(requested));
                }
                requested
            }
            // Only unambiguous with exactly one partner. Silently picking a
            // default would reinstate the single point of failure that having
            // several partners exists to remove.
            None => match policy.partners.as_slice() {
                [] => return Err(BreakerError::PartnerNotConfigured),
                [only] => only.clone(),
                several => {
                    return Err(BreakerError::PartnerSelectionRequired {
                        count: several.len(),
                    });
                }
            },
        };
        let status = self.store.quota_status(&policy, now)?;
        if status.available_turns > 0 {
            return Err(BreakerError::QuotaNotExhausted {
                remaining: status.available_turns,
            });
        }

        let period_start = policy.period_start(now)?;
        let grant_index = self.store.next_grant_index(period_start)?;
        let max_turns = policy
            .max_schedule
            .get(grant_index as usize)
            .copied()
            .ok_or(BreakerError::GrantScheduleExhausted)?;
        if self.store.pending_request_exists(period_start, now)? {
            return Err(BreakerError::PendingRequestExists);
        }
        // Re-asking after a denial or a silent partner is deliberately free of
        // grant rounds, so this budget is what stops it being free of everything.
        let opened = self.store.requests_in_period(period_start)?;
        if opened >= policy.max_requests_per_period {
            return Err(BreakerError::RequestBudgetExhausted {
                max: policy.max_requests_per_period,
            });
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
                reason: options.reason,
            },
        )?;
        self.store.record_request(&request, &request.encode()?)?;
        Ok(request)
    }

    pub fn latest_request(&self, now: u64) -> Result<Option<(Request, String)>> {
        let policy = self.policy_state(now)?.active;
        self.store.latest_request(policy.period_start(now)?, now)
    }

    pub fn cancel_request(&self, request_id: &str, now: u64) -> Result<Request> {
        let request = self.store.request_by_id(request_id)?;
        self.deny_request(&request.encode()?, now)?;
        Ok(request)
    }

    /// Decode a request token and check the requester's signature, without
    /// judging expiry. The partner console needs this: it must still *show*
    /// expired requests, and silently dropping them would itself be behaviour
    /// the relay could steer.
    pub fn verify_request(&self, token: &str) -> Result<Request> {
        let request = Request::decode(token)?;
        request.verify()?;
        Ok(request)
    }

    pub fn inspect_request(&self, token: &str, now: u64) -> Result<Request> {
        let request = self.verify_request(token)?;
        if now >= request.payload.expires_at {
            return Err(BreakerError::RequestExpired);
        }
        Ok(request)
    }

    pub fn replace_inbox_cache(
        &self,
        partner: &str,
        entries: &[(u32, String, String)],
        now: u64,
    ) -> Result<()> {
        self.store.replace_inbox_cache(partner, entries, now)
    }

    pub fn inbox_cache_entry(&self, partner: &str, position: u32) -> Result<Option<(String, u64)>> {
        self.store.inbox_cache_entry(partner, position)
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

        Grant::create(
            &issuer,
            &request,
            turns,
            now,
            now.saturating_add(request.payload.grant_expiry_secs),
        )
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
        if !policy
            .partners
            .iter()
            .any(|partner| partner == &grant.payload.issuer)
        {
            return Err(BreakerError::WrongPartner);
        }
        if grant.payload.policy_id != policy.id()? {
            return Err(BreakerError::PolicyMismatch);
        }
        let period_start = policy.period_start(now)?;
        if grant.payload.period_start != period_start {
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
        // The store checks the open round inside the same immediate transaction
        // that records the redemption. Keeping that check here would leave a
        // TOCTOU window in which two processes both observe the same open round.
        self.store.redeem_grant(&grant, &grant.encode()?, now)?;
        Ok(grant)
    }

    pub fn deny_request(&self, token: &str, now: u64) -> Result<()> {
        let request = self.inspect_request(token, now)?;
        self.store
            .mark_request_denied_if_present(&request.payload.request_id)
    }

    /// Verify the proof carried by a relay denial before mutating local state.
    /// The relay's `status` field is never sufficient evidence by itself.
    pub fn apply_relay_denial(
        &self,
        request_token: &str,
        partner: &str,
        signature: &[u8; 64],
    ) -> Result<Request> {
        let identity = self.store.load_identity()?;
        let request = self.verify_request(request_token)?;
        if request.payload.requester != identity.public_key {
            return Err(BreakerError::WrongRequester);
        }
        if request.payload.partner != partner {
            return Err(BreakerError::WrongPartner);
        }
        Identity::verify(
            partner,
            relay_deny_message(&request.payload.request_id).as_bytes(),
            signature,
        )?;
        let local = self.store.request_by_id(&request.payload.request_id)?;
        if local != request {
            return Err(BreakerError::RequestMismatch);
        }
        self.store
            .mark_request_denied_if_present(&request.payload.request_id)?;
        Ok(request)
    }

    /// Apply a partner-signed denial received through the formal direct
    /// exchange flow. The portable proof carries the same signature used by a
    /// relay denial; only the transport envelope differs.
    pub fn apply_denial(&self, token: &str) -> Result<Request> {
        let denial = Denial::decode(token)?;
        denial.verify()?;
        let request = self.store.request_by_id(&denial.payload.request_id)?;
        self.apply_relay_denial(
            &request.encode()?,
            &denial.payload.partner,
            denial.signature(),
        )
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

    const T0: u64 = 1_700_000_000;

    /// A requester paired with `partners`, quota already exhausted.
    fn paired(root: &Path, partners: &[&Identity], schedule: Vec<u32>) -> Breaker {
        let breaker = Breaker::open(root.join("requester")).expect("open requester");
        breaker.init(T0).expect("init requester");
        for partner in partners {
            breaker
                .add_partner(partner.public_key.clone(), T0)
                .expect("add partner");
        }
        let mut policy = breaker.policy_state(T0).expect("policy").active;
        policy.base_turns = 1;
        policy.max_schedule = schedule;
        policy.request_expiry_secs = 60;
        breaker.set_policy(policy, T0).expect("set policy");
        breaker.consume_turn(T0 + 1).expect("exhaust base quota");
        breaker
    }

    fn partner_at(root: &Path, name: &str) -> (Breaker, Identity) {
        let breaker = Breaker::open(root.join(name)).expect("open partner");
        let identity = breaker.init(T0).expect("init partner");
        (breaker, identity)
    }

    #[test]
    fn signed_request_round_trips_and_tampering_fails() {
        let requester = Identity::generate();
        let partner = Identity::generate();
        let request = Request::create(
            &requester,
            RequestSpec {
                partner: partner.public_key.clone(),
                policy_id: "brpol_test".to_owned(),
                period_start: T0,
                grant_index: 0,
                max_turns: 20,
                grant_expiry_secs: 600,
                issued_at: T0 + 1,
                expires_at: T0 + 601,
                reason: "why I need this".to_owned(),
            },
        )
        .expect("create request");
        let token = request.encode().expect("encode request");
        Request::decode(&token)
            .expect("decode request")
            .verify()
            .expect("verify request");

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
        let (partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![3]);

        let request = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("create request");
        let grant = partner
            .grant_request(&request.encode().expect("encode"), 2, T0 + 3)
            .expect("grant");
        requester
            .redeem_grant(&grant.encode().expect("encode"), T0 + 4)
            .expect("redeem");
        assert_eq!(
            requester
                .quota_status(T0 + 5)
                .expect("status")
                .available_turns,
            2
        );

        assert!(matches!(
            requester.redeem_grant(&grant.encode().expect("encode"), T0 + 6),
            Err(BreakerError::GrantAlreadyRedeemed)
        ));
    }

    #[test]
    fn a_reason_survives_the_round_trip_to_the_partner() {
        let root = tempdir().expect("tempdir");
        let (partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![3]);

        let request = requester
            .create_request(
                RequestOptions {
                    reason: "testing the CBOR arity assumption".to_owned(),
                    ..RequestOptions::default()
                },
                T0 + 2,
            )
            .expect("create request");
        let seen = partner
            .inspect_request(&request.encode().expect("encode"), T0 + 3)
            .expect("inspect");
        assert_eq!(seen.payload.reason, "testing the CBOR arity assumption");
    }

    #[test]
    fn two_grants_for_the_same_round_cannot_both_be_redeemed() {
        // Regression: rounds advance only on redemption, so letting a request
        // expire unredeemed and asking again used to yield two round-1 grants
        // that both paid out — 40 turns from a [20, 10] schedule.
        let root = tempdir().expect("tempdir");
        let (partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![20, 10]);

        let first = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("first request");
        let first_grant = partner
            .grant_request(&first.encode().expect("encode"), 20, T0 + 3)
            .expect("first grant");

        // The first request expires unredeemed, so a replacement is allowed.
        let second = requester
            .create_request(RequestOptions::default(), T0 + 70)
            .expect("second request");
        assert_eq!(second.payload.grant_index, 0, "still the first round");
        let second_grant = partner
            .grant_request(&second.encode().expect("encode"), 20, T0 + 71)
            .expect("second grant");

        requester
            .redeem_grant(&first_grant.encode().expect("encode"), T0 + 80)
            .expect("the first grant redeems");
        assert!(matches!(
            requester.redeem_grant(&second_grant.encode().expect("encode"), T0 + 81),
            Err(BreakerError::GrantRoundMismatch { .. })
        ));
        assert_eq!(
            requester
                .quota_status(T0 + 82)
                .expect("status")
                .redeemed_turns,
            20,
            "the schedule's first round pays out once"
        );
    }

    #[test]
    fn re_asking_after_silence_is_free_but_not_unlimited() {
        let root = tempdir().expect("tempdir");
        let (_partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![20, 10]);
        let mut policy = requester.policy_state(T0).expect("policy").active;
        policy.max_requests_per_period = 3;
        requester.set_policy(policy, T0).expect("tighten budget");

        // Each request expires unanswered; the round never advances, so the ask
        // stays at full strength — that is what makes switching partners cheap.
        for index in 0..3 {
            let request = requester
                .create_request(RequestOptions::default(), T0 + 2 + index * 70)
                .expect("request within budget");
            assert_eq!(request.payload.grant_index, 0);
            assert_eq!(request.payload.max_turns, 20);
        }
        assert!(matches!(
            requester.create_request(RequestOptions::default(), T0 + 300),
            Err(BreakerError::RequestBudgetExhausted { max: 3 })
        ));
    }

    #[test]
    fn any_configured_partner_can_unblock_you() {
        let root = tempdir().expect("tempdir");
        let (alice, alice_identity) = partner_at(root.path(), "alice");
        let (_bob, bob_identity) = partner_at(root.path(), "bob");
        let requester = Breaker::open(root.path().join("requester")).expect("open");
        requester.init(T0).expect("init");
        requester
            .add_partner(alice_identity.public_key.clone(), T0)
            .expect("first partner is immediate");
        // A second partner is a relaxation, so it only lands after the delay.
        let update = requester
            .add_partner(bob_identity.public_key.clone(), T0)
            .expect("schedule second partner");
        assert!(update.state.pending.is_some());
        let effective = update.state.pending.expect("pending").effective_at;

        let mut policy = requester.policy_state(effective).expect("policy").active;
        assert_eq!(
            policy.partners.len(),
            2,
            "both partners are live after the delay"
        );
        policy.base_turns = 1;
        policy.max_schedule = vec![5];
        requester.set_policy(policy, effective).expect("tighten");
        requester.consume_turn(effective + 1).expect("consume");

        // With several partners the ask must name one.
        assert!(matches!(
            requester.create_request(RequestOptions::default(), effective + 2),
            Err(BreakerError::PartnerSelectionRequired { count: 2 })
        ));
        let request = requester
            .create_request(
                RequestOptions {
                    partner: Some(alice_identity.public_key.clone()),
                    ..RequestOptions::default()
                },
                effective + 2,
            )
            .expect("addressed request");
        let grant = alice
            .grant_request(&request.encode().expect("encode"), 5, effective + 3)
            .expect("alice grants");
        requester
            .redeem_grant(&grant.encode().expect("encode"), effective + 4)
            .expect("a grant from any configured partner redeems");
    }

    #[test]
    fn consecutive_partner_additions_compose_and_restart_the_delay() {
        let root = tempdir().expect("tempdir");
        let requester = Breaker::open(root.path().join("requester")).expect("open requester");
        requester.init(T0).expect("init requester");
        let alice = Identity::generate().public_key;
        let bob = Identity::generate().public_key;
        let carol = Identity::generate().public_key;

        requester
            .add_partner(alice.clone(), T0)
            .expect("first partner is immediate");
        let bob_update = requester
            .add_partner(bob.clone(), T0 + 10)
            .expect("second partner is pending");
        let first_effective_at = bob_update
            .state
            .pending
            .expect("Bob is pending")
            .effective_at;

        let carol_update = requester
            .add_partner(carol.clone(), T0 + 20)
            .expect("third partner composes with the pending addition");
        let pending = carol_update.state.pending.expect("future partner set");
        let mut expected_partners = vec![alice.clone(), bob.clone(), carol.clone()];
        expected_partners.sort_unstable();
        assert_eq!(pending.policy.partners, expected_partners);
        assert_eq!(
            pending.effective_at,
            T0 + 20 + PolicyState::default().active.policy_relaxation_delay_secs
        );
        assert!(pending.effective_at > first_effective_at);
        assert_eq!(
            requester.partners(T0 + 20).expect("active partners"),
            vec![alice],
            "pending partners must not become active early"
        );
        assert!(matches!(
            requester.add_partner(bob.clone(), T0 + 30),
            Err(BreakerError::PartnerAlreadyConfigured(existing)) if existing == bob
        ));
        let mut active_after_delay = requester
            .partners(pending.effective_at)
            .expect("activate the composed partner set");
        active_after_delay.sort_unstable();
        assert_eq!(active_after_delay, expected_partners);
    }

    #[test]
    fn concurrent_same_round_redemptions_credit_quota_once() {
        use std::sync::{Arc, Barrier};

        let root = tempdir().expect("tempdir");
        let requester_home = root.path().join("requester");
        let (partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![20, 10]);

        let first = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("first request");
        let first_grant = partner
            .grant_request(&first.encode().expect("encode"), 20, T0 + 3)
            .expect("first grant")
            .encode()
            .expect("encode first grant");
        let second = requester
            .create_request(RequestOptions::default(), T0 + 70)
            .expect("replacement request");
        let second_grant = partner
            .grant_request(&second.encode().expect("encode"), 20, T0 + 71)
            .expect("second grant")
            .encode()
            .expect("encode second grant");

        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for token in [first_grant, second_grant] {
            let contender = Breaker::open(&requester_home).expect("open concurrent requester");
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                contender
                    .redeem_grant(&token, T0 + 80)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            }));
        }

        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("redemption thread"))
            .collect();
        assert_eq!(
            outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
            1,
            "exactly one same-round grant may redeem: {outcomes:?}"
        );
        assert_eq!(
            requester
                .quota_status(T0 + 81)
                .expect("quota after concurrent redemption")
                .redeemed_turns,
            20
        );
    }

    #[test]
    fn a_stranger_cannot_be_addressed_or_redeemed() {
        let root = tempdir().expect("tempdir");
        let (_partner, partner_identity) = partner_at(root.path(), "b");
        let stranger = Identity::generate();
        let requester = paired(root.path(), &[&partner_identity], vec![5]);
        assert!(matches!(
            requester.create_request(
                RequestOptions {
                    partner: Some(stranger.public_key.clone()),
                    ..RequestOptions::default()
                },
                T0 + 2
            ),
            Err(BreakerError::UnknownPartner(_))
        ));
    }

    #[test]
    fn a_different_partner_cannot_issue_a_grant() {
        let root = tempdir().expect("tempdir");
        let requester = Identity::generate();
        let configured_partner = Identity::generate();
        let request = Request::create(
            &requester,
            RequestSpec {
                partner: configured_partner.public_key,
                policy_id: "brpol_test".to_owned(),
                period_start: T0,
                grant_index: 0,
                max_turns: 5,
                grant_expiry_secs: 600,
                issued_at: T0,
                expires_at: T0 + 600,
                reason: String::new(),
            },
        )
        .expect("create request");
        let wrong = Breaker::open(root.path().join("wrong")).expect("open");
        wrong.init(T0).expect("init");
        assert!(matches!(
            wrong.grant_request(&request.encode().expect("encode"), 1, T0 + 1),
            Err(BreakerError::WrongPartner)
        ));
    }

    #[test]
    fn expired_and_policy_mismatched_grants_are_rejected() {
        let root = tempdir().expect("tempdir");
        let (partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![3]);
        let mut policy = requester.policy_state(T0).expect("policy").active;
        policy.grant_expiry_secs = 1;
        requester.set_policy(policy, T0).expect("tighten expiry");

        let request = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("request");
        let grant = partner
            .grant_request(&request.encode().expect("encode"), 1, T0 + 3)
            .expect("grant");
        assert!(matches!(
            requester.redeem_grant(&grant.encode().expect("encode"), T0 + 4),
            Err(BreakerError::GrantExpired)
        ));

        let mut stricter = requester.policy_state(T0 + 3).expect("policy").active;
        stricter.max_schedule = vec![2];
        requester
            .set_policy(stricter, T0 + 3)
            .expect("tighten schedule");
        let grant = partner
            .grant_request(&request.encode().expect("encode"), 1, T0 + 3)
            .expect("grant under the old policy");
        assert!(matches!(
            requester.redeem_grant(&grant.encode().expect("encode"), T0 + 3),
            Err(BreakerError::PolicyMismatch)
        ));
    }

    #[test]
    fn denied_local_request_cannot_be_redeemed_and_can_be_replaced() {
        let root = tempdir().expect("tempdir");
        let (partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![3]);

        let request = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("request");
        let grant = partner
            .grant_request(&request.encode().expect("encode"), 1, T0 + 3)
            .expect("grant");
        requester
            .deny_request(&request.encode().expect("encode"), T0 + 3)
            .expect("cancel locally");
        assert!(matches!(
            requester.redeem_grant(&grant.encode().expect("encode"), T0 + 4),
            Err(BreakerError::RequestNotEligible)
        ));
        requester
            .create_request(RequestOptions::default(), T0 + 5)
            .expect("a replacement may be opened at once");
    }

    #[test]
    fn pairing_acceptance_creates_a_contact_without_authorizing_it() {
        let root = tempdir().expect("tempdir");
        let requester = Breaker::open(root.path().join("pairing-requester")).expect("open");
        requester.init(T0).expect("init");
        let mut requester_preferences = requester.preferences().expect("preferences");
        requester_preferences.display_name = "Jacob".to_owned();
        requester_preferences.relay_url = Some("https://breaker.example/".to_owned());
        requester
            .set_preferences(&requester_preferences)
            .expect("name requester");

        let (partner, partner_identity) = partner_at(root.path(), "partner");
        let mut partner_preferences = partner.preferences().expect("preferences");
        partner_preferences.display_name = "Alice".to_owned();
        partner
            .set_preferences(&partner_preferences)
            .expect("name partner");
        let code_hash = pairing_code_hash("0123-4567-89AB").expect("code hash");
        let invitation = requester
            .create_pairing_invitation("https://breaker.example/", &code_hash, T0)
            .expect("invitation");
        let acceptance = PairingAcceptance::create(&partner_identity, &invitation, "Alice", T0 + 1)
            .expect("acceptance");
        let invitation_token = invitation.encode().expect("encode invitation");
        let acceptance_token = acceptance.encode().expect("encode acceptance");
        requester
            .import_pairing_acceptance(&invitation_token, &acceptance_token, T0 + 2)
            .expect("import");
        assert_eq!(
            requester
                .contacts()
                .expect("contacts")
                .public_key_for("Alice"),
            Some(partner_identity.public_key.as_str())
        );
        assert!(requester.partners(T0 + 1).expect("partners").is_empty());

        requester
            .add_partner(partner_identity.public_key.clone(), T0 + 2)
            .expect("explicit authorization");
        assert_eq!(
            requester.partners(T0 + 2).expect("partners"),
            vec![partner_identity.public_key]
        );
    }

    #[test]
    fn relay_denial_only_applies_with_the_partner_proof() {
        let root = tempdir().expect("tempdir");
        let (_partner, partner_identity) = partner_at(root.path(), "denial-partner");
        let requester = paired(root.path(), &[&partner_identity], vec![3]);
        let request = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("request");
        let token = request.encode().expect("encode");
        let mut invalid = partner_identity.sign(b"not the denial message");
        assert!(
            requester
                .apply_relay_denial(&token, &partner_identity.public_key, &invalid)
                .is_err()
        );
        invalid.fill(0);
        assert!(
            requester
                .apply_relay_denial(&token, &partner_identity.public_key, &invalid)
                .is_err()
        );
        let signature =
            partner_identity.sign(relay_deny_message(&request.payload.request_id).as_bytes());
        requester
            .apply_relay_denial(&token, &partner_identity.public_key, &signature)
            .expect("verified denial");
        requester
            .create_request(RequestOptions::default(), T0 + 3)
            .expect("replacement after denial");
    }

    #[test]
    fn a_direct_denial_is_verified_before_the_request_changes_state() {
        let root = tempdir().expect("tempdir");
        let (_partner, partner_identity) = partner_at(root.path(), "direct-denial-partner");
        let requester = paired(root.path(), &[&partner_identity], vec![3]);
        let request = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("request");
        let denial = Denial::create(&partner_identity, &request.payload.request_id)
            .expect("create denial")
            .encode()
            .expect("encode denial");

        requester.apply_denial(&denial).expect("apply denial");
        assert_eq!(
            requester
                .latest_request(T0 + 3)
                .expect("latest")
                .expect("request")
                .1,
            "denied"
        );
        requester
            .create_request(RequestOptions::default(), T0 + 3)
            .expect("replacement after denial");
    }

    #[test]
    fn a_legacy_policy_is_rejected_instead_of_silently_migrated() {
        let root = tempdir().expect("tempdir");
        let home = root.path().join("legacy");
        let breaker = Breaker::open(&home).expect("open");
        breaker.init(T0).expect("init");
        let legacy = "[active]\nversion = 1\nbase_turns = 30\nperiod = \"daily\"\n\
             grant_step = 5\nmax_schedule = [20, 10, 5]\npartners = []\n\
             request_expiry_secs = 600\ngrant_expiry_secs = 600\n\
             policy_relaxation_delay_secs = 86400\nmax_requests_per_period = 10\n";
        std::fs::write(home.join("policy.toml"), legacy).expect("write legacy policy");
        assert!(breaker.policy_state(T0).is_err());
    }

    #[test]
    fn an_inbox_position_keeps_pointing_at_what_was_listed() {
        // The whole point of caching the listing: a request arriving afterwards
        // must not shift what `grant 1` means, or the partner approves something
        // they never read.
        let root = tempdir().expect("tempdir");
        let breaker = Breaker::open(root.path()).expect("open");
        let identity = breaker.init(T0).expect("init");
        let listed = [
            (1, "req_first".to_owned(), "BRREQ1-first".to_owned()),
            (2, "req_second".to_owned(), "BRREQ1-second".to_owned()),
        ];
        breaker
            .replace_inbox_cache(&identity.public_key, &listed, T0)
            .expect("cache the listing");
        assert_eq!(
            breaker
                .inbox_cache_entry(&identity.public_key, 1)
                .expect("read cache")
                .map(|(token, _)| token),
            Some("BRREQ1-first".to_owned())
        );

        // Re-listing replaces wholesale rather than merging, so stale positions
        // cannot linger past a refresh.
        breaker
            .replace_inbox_cache(
                &identity.public_key,
                &[(1, "req_third".to_owned(), "BRREQ1-third".to_owned())],
                T0 + 10,
            )
            .expect("re-cache");
        assert_eq!(
            breaker
                .inbox_cache_entry(&identity.public_key, 1)
                .expect("read cache")
                .map(|(token, _)| token),
            Some("BRREQ1-third".to_owned())
        );
        assert!(
            breaker
                .inbox_cache_entry(&identity.public_key, 2)
                .expect("read cache")
                .is_none()
        );
    }

    #[test]
    fn renaming_a_contact_does_not_invalidate_a_live_request() {
        let root = tempdir().expect("tempdir");
        let (partner, partner_identity) = partner_at(root.path(), "b");
        let requester = paired(root.path(), &[&partner_identity], vec![3]);
        requester
            .add_contact("alice", &partner_identity.public_key)
            .expect("name the partner");

        let request = requester
            .create_request(RequestOptions::default(), T0 + 2)
            .expect("request");
        requester
            .add_contact("alice-work", &partner_identity.public_key)
            .expect("rename");
        let grant = partner
            .grant_request(&request.encode().expect("encode"), 1, T0 + 3)
            .expect("grant");
        requester
            .redeem_grant(&grant.encode().expect("encode"), T0 + 4)
            .expect("a rename must not change the policy id");
    }
}
