use crate::crypto::{PublicKeyText, encode_bytes};
use crate::error::{BreakerError, Result};
use ciborium::ser::into_writer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Bounds the policy-id hash input and keeps `partner list` legible. Anyone who
/// needs more than eight people is not really making a commitment.
pub const MAX_PARTNERS: usize = 8;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Period {
    #[default]
    Daily,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Policy {
    pub version: u32,
    pub base_turns: u32,
    pub period: Period,
    pub grant_step: u32,
    pub max_schedule: Vec<u32>,
    /// Anyone here may authorize a request addressed to them. Configure two or
    /// three up front: a single partner who is asleep or has lost their key is
    /// a lockout with no way out short of deleting your own state.
    #[serde(default)]
    pub partners: Vec<PublicKeyText>,
    pub request_expiry_secs: u64,
    pub grant_expiry_secs: u64,
    pub policy_relaxation_delay_secs: u64,
    /// How many requests may be opened per period, whatever their outcome.
    /// Rounds are only consumed by redemption, so without this a denied or
    /// unanswered request could be re-asked at full strength forever.
    #[serde(default = "default_max_requests_per_period")]
    pub max_requests_per_period: u32,
}

fn default_max_requests_per_period() -> u32 {
    10
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PolicyState {
    pub active: Policy,
    pub pending: Option<PendingPolicy>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PendingPolicy {
    pub policy: Policy,
    pub effective_at: u64,
}

/// The result of a policy edit. `discarded` is not decoration: an immediate
/// change clears any pending relaxation, so "I added Bob yesterday and he never
/// appeared" needs to be reported rather than silently happening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyUpdate {
    pub state: PolicyState,
    pub discarded: Option<PendingPolicy>,
}

#[derive(Serialize)]
struct PolicyWire<'a>(
    u32,
    u32,
    u8,
    u32,
    &'a [u32],
    &'a [&'a str],
    u64,
    u64,
    u64,
    u32,
);

impl Policy {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(BreakerError::InvalidPolicyField("version"));
        }
        if self.base_turns == 0 {
            return Err(BreakerError::InvalidPolicyField("base_turns"));
        }
        if self.grant_step == 0 {
            return Err(BreakerError::InvalidPolicyField("grant_step"));
        }
        if self.max_schedule.is_empty() || self.max_schedule.contains(&0) {
            return Err(BreakerError::EmptyGrantSchedule);
        }
        if self.request_expiry_secs == 0 {
            return Err(BreakerError::InvalidPolicyField("request_expiry_secs"));
        }
        if self.grant_expiry_secs == 0 {
            return Err(BreakerError::InvalidPolicyField("grant_expiry_secs"));
        }
        if self.policy_relaxation_delay_secs == 0 {
            return Err(BreakerError::InvalidPolicyField(
                "policy_relaxation_delay_secs",
            ));
        }
        if self.partners.len() > MAX_PARTNERS {
            return Err(BreakerError::TooManyPartners { max: MAX_PARTNERS });
        }
        for partner in &self.partners {
            crate::crypto::decode_public_key(partner)?;
        }
        // Must allow at least one request per grant round, and at least one per
        // partner — otherwise trying everybody once locks you out for the period.
        let floor = self.max_schedule.len().max(self.partners.len());
        if self.max_requests_per_period == 0 || (self.max_requests_per_period as usize) < floor {
            return Err(BreakerError::InvalidPolicyField("max_requests_per_period"));
        }
        Ok(())
    }

    /// Sorted and deduplicated, so the on-disk form matches the hashed form.
    pub fn normalized(mut self) -> Self {
        self.partners.sort_unstable();
        self.partners.dedup();
        self
    }

    pub fn id(&self) -> Result<String> {
        self.validate()?;
        // Canonicalize here too, not only on write: a hand-edited policy.toml
        // that lists the same partners in another order must hash the same.
        let mut partners: Vec<&str> = self.partners.iter().map(String::as_str).collect();
        partners.sort_unstable();
        partners.dedup();
        let wire = PolicyWire(
            self.version,
            self.base_turns,
            match self.period {
                Period::Daily => 0,
            },
            self.grant_step,
            &self.max_schedule,
            &partners,
            self.request_expiry_secs,
            self.grant_expiry_secs,
            self.policy_relaxation_delay_secs,
            self.max_requests_per_period,
        );
        let mut encoded = Vec::new();
        into_writer(&wire, &mut encoded)
            .map_err(|error| BreakerError::CborEncode(error.to_string()))?;
        let digest = Sha256::digest(encoded);
        Ok(format!("brpol_{}", encode_bytes(digest)))
    }

    pub fn period_start(&self, now: u64) -> u64 {
        match self.period {
            Period::Daily => now / 86_400 * 86_400,
        }
    }

    pub fn is_relaxation_from(&self, old: &Self) -> bool {
        self.base_turns > old.base_turns
            || self.grant_step > old.grant_step
            || self.request_expiry_secs > old.request_expiry_secs
            || self.grant_expiry_secs > old.grant_expiry_secs
            || self.policy_relaxation_delay_secs < old.policy_relaxation_delay_secs
            || self.max_requests_per_period > old.max_requests_per_period
            || self.max_schedule.len() > old.max_schedule.len()
            || self
                .max_schedule
                .iter()
                .zip(old.max_schedule.iter())
                .any(|(new, old)| new > old)
            || self.partners_relaxed(old)
            || self.period != old.period
    }

    /// Adding anyone new widens who can unlock you, so it waits. Removing takes
    /// effect at once — that is the break-glass for a partner who has lost their
    /// key — but only while somebody remains. Emptying the set has to stay
    /// delayed, or "clear, then add a stranger" would be an instant partner swap
    /// through the bootstrap path and the delay would mean nothing.
    fn partners_relaxed(&self, old: &Self) -> bool {
        if old.partners.is_empty() {
            return false;
        }
        if self.partners.is_empty() {
            return true;
        }
        self.partners
            .iter()
            .any(|partner| !old.partners.contains(partner))
    }
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            active: Policy {
                version: 1,
                base_turns: 30,
                period: Period::Daily,
                grant_step: 5,
                max_schedule: vec![20, 10, 5],
                partners: Vec::new(),
                request_expiry_secs: 600,
                grant_expiry_secs: 600,
                policy_relaxation_delay_secs: 86_400,
                max_requests_per_period: default_max_requests_per_period(),
            },
            pending: None,
        }
    }
}

impl PolicyState {
    pub fn schedule(mut self, policy: Policy, now: u64) -> Result<PolicyUpdate> {
        let policy = policy.normalized();
        policy.validate()?;
        if policy.is_relaxation_from(&self.active) {
            self.pending = Some(PendingPolicy {
                effective_at: now.saturating_add(self.active.policy_relaxation_delay_secs),
                policy,
            });
            Ok(PolicyUpdate {
                state: self,
                discarded: None,
            })
        } else {
            let discarded = self.pending.take();
            self.active = policy;
            Ok(PolicyUpdate {
                state: self,
                discarded,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

    fn policy_with(partners: Vec<PublicKeyText>) -> Policy {
        Policy {
            partners,
            ..PolicyState::default().active
        }
    }

    fn key() -> PublicKeyText {
        Identity::generate().public_key
    }

    #[test]
    fn the_policy_id_ignores_partner_order_and_duplicates() {
        let (alice, bob) = (key(), key());
        let one = policy_with(vec![alice.clone(), bob.clone()]);
        let other = policy_with(vec![bob.clone(), alice.clone(), bob]);
        assert_eq!(one.id().expect("id"), other.id().expect("id"));
        assert_ne!(
            one.id().expect("id"),
            policy_with(vec![alice]).id().expect("id")
        );
    }

    #[test]
    fn adding_a_partner_is_delayed_and_removing_one_is_immediate() {
        let (alice, bob) = (key(), key());
        let empty = policy_with(Vec::new());
        let one = policy_with(vec![alice.clone()]);
        let two = policy_with(vec![alice.clone(), bob]);

        assert!(
            !one.is_relaxation_from(&empty),
            "the first partner bootstraps"
        );
        assert!(two.is_relaxation_from(&one), "adding a second waits");
        assert!(
            !one.is_relaxation_from(&two),
            "removing one takes effect at once"
        );
        assert!(
            !one.is_relaxation_from(&one),
            "no change is not a relaxation"
        );
    }

    #[test]
    fn clearing_the_last_partner_is_delayed() {
        // Regression: if this were immediate, `partner remove alice` followed by
        // `partner add mallory` would swap partners instantly and the relaxation
        // delay would protect nothing.
        let alice = policy_with(vec![key()]);
        let empty = policy_with(Vec::new());
        assert!(empty.is_relaxation_from(&alice));
    }

    #[test]
    fn a_wider_request_budget_is_a_relaxation() {
        let base = PolicyState::default().active;
        let wider = Policy {
            max_requests_per_period: base.max_requests_per_period + 1,
            ..base.clone()
        };
        let tighter = Policy {
            max_requests_per_period: base.max_schedule.len() as u32,
            ..base.clone()
        };
        assert!(wider.is_relaxation_from(&base));
        assert!(!tighter.is_relaxation_from(&base));
    }

    #[test]
    fn the_request_budget_must_cover_every_round_and_partner() {
        let mut policy = policy_with(vec![key(), key(), key(), key()]);
        policy.max_requests_per_period = 3;
        assert!(matches!(
            policy.validate(),
            Err(BreakerError::InvalidPolicyField("max_requests_per_period"))
        ));
        policy.max_requests_per_period = 4;
        policy
            .validate()
            .expect("four requests cover four partners");
    }

    #[test]
    fn more_than_the_maximum_partners_is_rejected() {
        let policy = policy_with((0..=MAX_PARTNERS).map(|_| key()).collect());
        assert!(matches!(
            policy.validate(),
            Err(BreakerError::TooManyPartners { .. })
        ));
    }

    #[test]
    fn an_immediate_change_reports_the_pending_policy_it_drops() {
        let alice = key();
        let state = PolicyState {
            active: policy_with(vec![alice.clone()]),
            pending: None,
        };
        let relaxed = Policy {
            base_turns: 100,
            ..policy_with(vec![alice.clone()])
        };
        let update = state.schedule(relaxed, 1_000).expect("schedule relaxation");
        assert!(update.pending_is_set());

        let tightened = Policy {
            base_turns: 5,
            ..policy_with(vec![alice])
        };
        let update = update
            .state
            .schedule(tightened, 2_000)
            .expect("schedule tightening");
        assert!(
            update.discarded.is_some(),
            "the dropped pending policy is reported"
        );
        assert_eq!(update.state.active.base_turns, 5);
    }

    impl PolicyUpdate {
        fn pending_is_set(&self) -> bool {
            self.state.pending.is_some()
        }
    }
}
