//! Envelope encryption for Centaur Console secrets backed by Google Cloud KMS
//! (Cloud HSM or software protection level) or a local KEK, with read-only
//! fallback for legacy Active Record ciphertexts during one-time upgrades.
//!
//! v2 ciphertexts use a flat, non-JSON wire format:
//! `v2.<dek_id>.<base64url_nopad(12B_nonce || ciphertext || 16B_tag)>`
//! with AES-256-GCM AAD bound to `v2:{dek_id}:{table}:{column}:{secret_uid}`.

pub mod cipher;
pub mod kek;

pub use cipher::{
    BackfillBatchResult, DekRecord, DekState, EncryptionMode, EncryptionStatus, PinnedDek,
    RewrapSummary, SecretCipher, TableMigrationCount,
};
pub use kek::{
    GcpKmsKekProvider, GcpWorkloadIdentityAuth, KekProvider, LocalKekProvider, MemoryKekProvider,
    WrappedDek,
};

use thiserror::Error;
use uuid::Uuid;

/// Prefix for v2 flat envelopes (`v2.<dek_id>.<b64url>`).
pub const V2_PREFIX: &str = "v2.";

/// Canonical `(table, column)` context bound as AES-256-GCM AAD on v2 envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum EncryptContext {
    SecretSourcesSecret,
    OauthAppsClientSecret,
    BrokerCredentialsAccessToken,
    BrokerCredentialsRefreshToken,
    BrokerCredentialsClientSecret,
    BrokerCredentialsUsername,
    BrokerCredentialsPassword,
    BrokerCredentialsApiKey,
    BrokerCredentialsPrivateKey,
    BrokerCredentialsTokenEndpointHeaders,
    BotsSlackBotToken,
    BotsSlackSigningSecret,
}

impl EncryptContext {
    /// Every encrypted column across the Console database.
    pub const ALL: &'static [Self] = &[
        Self::SecretSourcesSecret,
        Self::OauthAppsClientSecret,
        Self::BrokerCredentialsAccessToken,
        Self::BrokerCredentialsRefreshToken,
        Self::BrokerCredentialsClientSecret,
        Self::BrokerCredentialsUsername,
        Self::BrokerCredentialsPassword,
        Self::BrokerCredentialsApiKey,
        Self::BrokerCredentialsPrivateKey,
        Self::BrokerCredentialsTokenEndpointHeaders,
        Self::BotsSlackBotToken,
        Self::BotsSlackSigningSecret,
    ];

    /// The four tables containing encrypted columns, in backfill order.
    pub const TABLES: &'static [&'static str] =
        &["secret_sources", "oauth_apps", "broker_credentials", "bots"];

    pub const fn table(self) -> &'static str {
        match self {
            Self::SecretSourcesSecret => "secret_sources",
            Self::OauthAppsClientSecret => "oauth_apps",
            Self::BrokerCredentialsAccessToken
            | Self::BrokerCredentialsRefreshToken
            | Self::BrokerCredentialsClientSecret
            | Self::BrokerCredentialsUsername
            | Self::BrokerCredentialsPassword
            | Self::BrokerCredentialsApiKey
            | Self::BrokerCredentialsPrivateKey
            | Self::BrokerCredentialsTokenEndpointHeaders => "broker_credentials",
            Self::BotsSlackBotToken | Self::BotsSlackSigningSecret => "bots",
        }
    }

    pub const fn column(self) -> &'static str {
        match self {
            Self::SecretSourcesSecret => "secret",
            Self::OauthAppsClientSecret => "client_secret",
            Self::BrokerCredentialsAccessToken => "access_token",
            Self::BrokerCredentialsRefreshToken => "refresh_token",
            Self::BrokerCredentialsClientSecret => "client_secret",
            Self::BrokerCredentialsUsername => "username",
            Self::BrokerCredentialsPassword => "password",
            Self::BrokerCredentialsApiKey => "api_key",
            Self::BrokerCredentialsPrivateKey => "private_key",
            Self::BrokerCredentialsTokenEndpointHeaders => "token_endpoint_headers",
            Self::BotsSlackBotToken => "slack_bot_token",
            Self::BotsSlackSigningSecret => "slack_signing_secret",
        }
    }

    pub fn columns_for_table(table: &str) -> &'static [Self] {
        match table {
            "secret_sources" => &[Self::SecretSourcesSecret],
            "oauth_apps" => &[Self::OauthAppsClientSecret],
            "broker_credentials" => &[
                Self::BrokerCredentialsAccessToken,
                Self::BrokerCredentialsRefreshToken,
                Self::BrokerCredentialsClientSecret,
                Self::BrokerCredentialsUsername,
                Self::BrokerCredentialsPassword,
                Self::BrokerCredentialsApiKey,
                Self::BrokerCredentialsPrivateKey,
                Self::BrokerCredentialsTokenEndpointHeaders,
            ],
            "bots" => &[Self::BotsSlackBotToken, Self::BotsSlackSigningSecret],
            _ => &[],
        }
    }

    /// Associated authenticated data for v2 AES-256-GCM encryption, binding
    /// DEK ID, table, column, and immutable row `secret_uid`.
    pub fn v2_aad(self, dek_id: i64, secret_uid: Uuid) -> String {
        format!(
            "v2:{dek_id}:{}:{}:{secret_uid}",
            self.table(),
            self.column()
        )
    }
}

/// Classification of a stored ciphertext envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeKind {
    LegacyActiveRecord,
    V2 { dek_id: i64 },
}

/// Inspects a stored ciphertext without decrypting it.
pub fn inspect_envelope(raw: &str) -> Result<EnvelopeKind, CryptoError> {
    if let Some(rest) = raw.strip_prefix(V2_PREFIX) {
        let Some((dek_str, payload)) = rest.split_once('.') else {
            return Err(CryptoError::InvalidEnvelope(
                "malformed v2 envelope".to_owned(),
            ));
        };
        if payload.is_empty() {
            return Err(CryptoError::InvalidEnvelope(
                "empty v2 envelope payload".to_owned(),
            ));
        }
        let dek_id = dek_str
            .parse::<i64>()
            .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 dek_id".to_owned()))?;
        return Ok(EnvelopeKind::V2 { dek_id });
    }
    if raw.trim_start().starts_with('{') {
        return Ok(EnvelopeKind::LegacyActiveRecord);
    }
    Err(CryptoError::InvalidEnvelope(
        "unrecognized ciphertext format".to_owned(),
    ))
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error(
        "encryption is not configured: set CENTAUR_KMS_KEY_NAME, CENTAUR_LOCAL_KEK, or legacy AR encryption env vars"
    )]
    NotConfigured,
    #[error("KMS/KEK provider is not configured")]
    KmsNotConfigured,
    #[error("legacy Active Record encryption key is not configured to decrypt legacy ciphertext")]
    LegacyKeyUnavailable,
    #[error("no active DEK found in data_encryption_keys")]
    NoActiveDek,
    #[error("target DEK {0} is no longer active")]
    TargetDekNoLongerActive(i64),
    #[error("DEK {0} not found")]
    DekNotFound(i64),
    #[error("DEK {0} is retired and cannot be used")]
    DekRetired(i64),
    #[error("DEK {dek_id} still encrypts {remaining} row(s) and cannot be retired")]
    DekStillInUse { dek_id: i64, remaining: i64 },
    #[error("DEK {dek_id} cannot be retired until {retry_after_seconds}s after rotation")]
    DekGracePeriodActive {
        dek_id: i64,
        retry_after_seconds: i64,
    },
    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),
    #[error("crypto operation failed: {0}")]
    Crypto(String),
    #[error("legacy encryption error: {0}")]
    Legacy(#[from] active_record_encryption::Error),
    #[error("KMS error: {0}")]
    Kms(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}
