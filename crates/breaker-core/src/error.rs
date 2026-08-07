use thiserror::Error;

pub type Result<T> = std::result::Result<T, BreakerError>;

#[derive(Debug, Error)]
pub enum BreakerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("relay error: {0}")]
    Relay(String),
    #[error("could not parse TOML: {0}")]
    TomlDeserialize(#[from] toml::de::Error),
    #[error("could not serialize TOML: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("CBOR encoding error: {0}")]
    CborEncode(String),
    #[error("CBOR decoding error: {0}")]
    CborDecode(String),
    #[error("invalid token: {0}")]
    InvalidToken(String),
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("identity has not been initialized; run `breaker init`")]
    NotInitialized,
    #[error("partner public key is not configured")]
    PartnerNotConfigured,
    #[error("quota is not exhausted; {remaining} turn(s) remain")]
    QuotaNotExhausted { remaining: u32 },
    #[error("quota is exhausted; redeem a valid grant before consuming another turn")]
    QuotaExhausted,
    #[error("all grant schedule entries have been exhausted for this period")]
    GrantScheduleExhausted,
    #[error("a request is already pending for this quota period")]
    PendingRequestExists,
    #[error("request has expired")]
    RequestExpired,
    #[error("grant has expired")]
    GrantExpired,
    #[error("request is addressed to a different partner")]
    WrongPartner,
    #[error("grant is addressed to a different requester")]
    WrongRequester,
    #[error("grant policy does not match the active policy")]
    PolicyMismatch,
    #[error("grant period does not match the active quota period")]
    PeriodMismatch,
    #[error("grant does not match the locally stored request")]
    RequestMismatch,
    #[error("grant of {requested} turn(s) exceeds the allowed maximum of {maximum}")]
    GrantExceedsRequest { requested: u32, maximum: u32 },
    #[error("grant has already been redeemed")]
    GrantAlreadyRedeemed,
    #[error("grant cannot be redeemed because its request is not locally known")]
    RequestNotFound,
    #[error("the locally stored request is no longer eligible for redemption")]
    RequestNotEligible,
    #[error("policy must define at least one positive grant schedule entry")]
    EmptyGrantSchedule,
    #[error("policy field `{0}` is invalid")]
    InvalidPolicyField(&'static str),
}
