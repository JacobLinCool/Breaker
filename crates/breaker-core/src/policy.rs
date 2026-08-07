use crate::crypto::{PublicKeyText, encode_bytes};
use crate::error::{BreakerError, Result};
use ciborium::ser::into_writer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
    pub partner_public_key: Option<PublicKeyText>,
    pub request_expiry_secs: u64,
    pub grant_expiry_secs: u64,
    pub policy_relaxation_delay_secs: u64,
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

#[derive(Serialize)]
struct PolicyWire<'a>(
    u32,
    u32,
    u8,
    u32,
    &'a [u32],
    &'a Option<PublicKeyText>,
    u64,
    u64,
    u64,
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
        if let Some(partner) = &self.partner_public_key {
            crate::crypto::decode_public_key(partner)?;
        }
        Ok(())
    }

    pub fn id(&self) -> Result<String> {
        self.validate()?;
        let wire = PolicyWire(
            self.version,
            self.base_turns,
            match self.period {
                Period::Daily => 0,
            },
            self.grant_step,
            &self.max_schedule,
            &self.partner_public_key,
            self.request_expiry_secs,
            self.grant_expiry_secs,
            self.policy_relaxation_delay_secs,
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
            || self.max_schedule.len() > old.max_schedule.len()
            || self
                .max_schedule
                .iter()
                .zip(old.max_schedule.iter())
                .any(|(new, old)| new > old)
            || (old.partner_public_key.is_some()
                && self.partner_public_key != old.partner_public_key)
            || self.period != old.period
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
                partner_public_key: None,
                request_expiry_secs: 600,
                grant_expiry_secs: 600,
                policy_relaxation_delay_secs: 86_400,
            },
            pending: None,
        }
    }
}

impl PolicyState {
    pub fn schedule(mut self, policy: Policy, now: u64) -> Result<Self> {
        policy.validate()?;
        if policy.is_relaxation_from(&self.active) {
            self.pending = Some(PendingPolicy {
                effective_at: now.saturating_add(self.active.policy_relaxation_delay_secs),
                policy,
            });
        } else {
            self.active = policy;
            self.pending = None;
        }
        Ok(self)
    }
}
