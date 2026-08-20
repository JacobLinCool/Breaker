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
    #[error("text field `{field}` is empty or exceeds {max} bytes")]
    InvalidTextField { field: &'static str, max: usize },
    #[error("reason exceeds the maximum of {max} bytes")]
    ReasonTooLong { max: usize },
    #[error("reason contains disallowed control or bidi characters")]
    InvalidReason,
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("identity has not been initialized; run `breaker init`")]
    NotInitialized,
    #[error("no partner is configured; run `breaker partner add <public-key>`")]
    PartnerNotConfigured,
    #[error("{count} partners are configured; choose one with `--to <nickname-or-key>`")]
    PartnerSelectionRequired { count: usize },
    #[error("`{0}` is already a configured partner")]
    PartnerAlreadyConfigured(String),
    #[error("a policy may configure at most {max} partners")]
    TooManyPartners { max: usize },
    #[error("grant is for round {round}, but round {expected} is the one now open")]
    GrantRoundMismatch { round: u32, expected: u32 },
    #[error("this period's limit of {max} request(s) has been reached")]
    RequestBudgetExhausted { max: u32 },
    #[error("`{0}` is not a configured partner")]
    UnknownPartner(String),
    #[error("`{0}` is not a known contact")]
    UnknownContact(String),
    #[error("no request at inbox position {0}; run `breaker inbox` first")]
    InboxPositionNotFound(u32),
    #[error(
        "`{0}` is not a usable nickname; use 1-64 printable characters, no surrounding whitespace, and no brpk_ prefix"
    )]
    InvalidNickname(String),
    #[error("the nickname `{0}` already refers to a different public key")]
    NicknameInUse(String),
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
    #[error("preferences field `{0}` is invalid")]
    InvalidPreferences(&'static str),
    #[error("display name is empty, too long, or contains unsafe characters")]
    InvalidDisplayName,
    #[error(
        "relay URL must be HTTPS or loopback HTTP and contain no credentials, path, query, or fragment"
    )]
    InvalidRelayUrl,
    #[error("pairing code has expired or is not active yet")]
    PairingExpired,
    #[error("the selected agent integration has not been installed")]
    IntegrationNotInstalled,
    #[error("agent integration error: {0}")]
    Integration(String),
    #[error("agent configuration changed after the preview; review a new plan before applying")]
    IntegrationPreviewChanged,
    #[error("initial setup has already established policy or partner state")]
    InitialSetupComplete,
}
