use std::{
    collections::HashMap,
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use active_record_encryption::ActiveRecordEncryption;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Generate, Payload, consts::U12},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use tokio::sync::{Mutex, RwLock};
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    CryptoError, EncryptContext, EnvelopeKind, GcpKmsKekProvider, KekProvider, LocalKekProvider,
    V2_PREFIX, inspect_envelope,
};

const DEFAULT_DEK_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const ACTIVE_DEK_CACHE_TTL: Duration = Duration::from_secs(30);
const DEFAULT_RETIRE_GRACE_PERIOD: Duration = Duration::from_secs(15 * 60);
const DEK_ROTATE_ADVISORY_LOCK_ID: i64 = 7_492_011_301;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMode {
    LocalEnv,
    Kms,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DekState {
    Active,
    DecryptOnly,
    Retired,
}

impl DekState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::DecryptOnly => "decrypt_only",
            Self::Retired => "retired",
        }
    }

    fn parse(raw: &str) -> Result<Self, CryptoError> {
        match raw {
            "active" => Ok(Self::Active),
            "decrypt_only" => Ok(Self::DecryptOnly),
            "retired" => Ok(Self::Retired),
            other => Err(CryptoError::InvalidEnvelope(format!(
                "unknown DEK state {other:?}"
            ))),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DekRecord {
    pub id: i64,
    pub key_uid: Uuid,
    pub kek_resource_name: String,
    pub kek_version_name: String,
    pub state: DekState,
    pub created_by_user_id: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
    pub row_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TableMigrationCount {
    pub table: String,
    pub legacy_rows: i64,
    pub non_active_v2_rows: i64,
    pub active_v2_rows: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptionStatus {
    pub mode: EncryptionMode,
    pub kms_key_name: Option<String>,
    pub kms_primary_version: Option<String>,
    pub kms_healthy: Option<bool>,
    pub kms_error: Option<String>,
    pub legacy_fallback_configured: bool,
    pub active_dek_id: Option<i64>,
    pub deks: Vec<DekRecord>,
    pub tables: Vec<TableMigrationCount>,
    pub total_legacy_rows: i64,
    pub total_non_active_v2_rows: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RewrapSummary {
    pub checked: usize,
    pub rewrapped: usize,
    pub primary_version: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackfillBatchResult {
    pub table: String,
    pub scanned: u64,
    pub reencrypted: u64,
    pub skipped_errors: u64,
    pub done: bool,
}

/// A resolved, pinned encryption key held in memory for a write transaction
/// (e.g., pinned by `token-broker` before consuming a single-use refresh token
/// so persistence cannot fail on a transient KMS outage).
pub struct PinnedDek {
    inner: PinnedDekInner,
}

enum PinnedDekInner {
    V2 {
        dek_id: i64,
        key: Zeroizing<[u8; 32]>,
    },
    Legacy(Arc<ActiveRecordEncryption>),
}

impl fmt::Debug for PinnedDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            PinnedDekInner::V2 { dek_id, .. } => f
                .debug_struct("PinnedDek::V2")
                .field("dek_id", dek_id)
                .field("key", &"[redacted]")
                .finish(),
            PinnedDekInner::Legacy(_) => f.write_str("PinnedDek::Legacy([redacted])"),
        }
    }
}

impl PinnedDek {
    /// Returns the `encryption_dek_id` to store on the row (`None` for legacy).
    pub fn dek_id(&self) -> Option<i64> {
        match &self.inner {
            PinnedDekInner::V2 { dek_id, .. } => Some(*dek_id),
            PinnedDekInner::Legacy(_) => None,
        }
    }

    /// Encrypts `plaintext` locally without any DB or KMS I/O.
    pub fn encrypt(
        &self,
        plaintext: &str,
        ctx: EncryptContext,
        secret_uid: Uuid,
    ) -> Result<String, CryptoError> {
        match &self.inner {
            PinnedDekInner::V2 { dek_id, key } => {
                encrypt_v2(key, *dek_id, plaintext, ctx, secret_uid)
            }
            PinnedDekInner::Legacy(legacy) => Ok(legacy.encrypt(plaintext)?),
        }
    }
}

struct CachedDek {
    key: Zeroizing<[u8; 32]>,
    expires_at: Instant,
}

#[derive(Default)]
struct DekCache {
    active_dek: Option<(Option<i64>, Instant)>,
    deks: HashMap<i64, CachedDek>,
}

/// Unified database column cipher supporting Cloud KMS/HSM and local KEK
/// envelope encryption (`v2.<dek_id>.<b64url>`), with read-only fallback for
/// legacy Active Record ciphertexts during upgrade.
pub struct SecretCipher {
    pool: Option<PgPool>,
    kek: Option<Arc<dyn KekProvider>>,
    legacy: Option<Arc<ActiveRecordEncryption>>,
    cache: RwLock<DekCache>,
    unwrap_locks: Mutex<HashMap<i64, Arc<Mutex<()>>>>,
    cache_ttl: Duration,
    retire_grace_period: Duration,
}

impl fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCipher")
            .field("mode", &self.mode())
            .field("kms_key_name", &self.kms_key_name())
            .field("has_legacy_fallback", &self.legacy.is_some())
            .finish_non_exhaustive()
    }
}

impl SecretCipher {
    /// Builds a cipher backed only by legacy Active Record env-var keys (no DB
    /// or KMS required; used in unit tests without Postgres).
    pub fn legacy_only(primary_key: &str, salt: &str) -> Self {
        Self {
            pool: None,
            kek: None,
            legacy: Some(Arc::new(ActiveRecordEncryption::new(primary_key, salt))),
            cache: RwLock::new(DekCache::default()),
            unwrap_locks: Mutex::new(HashMap::new()),
            cache_ttl: DEFAULT_DEK_CACHE_TTL,
            retire_grace_period: DEFAULT_RETIRE_GRACE_PERIOD,
        }
    }

    /// Builds a cipher with optional KEK provider and optional legacy Active
    /// Record fallback.
    pub fn new(
        pool: PgPool,
        kek: Option<Arc<dyn KekProvider>>,
        legacy: Option<ActiveRecordEncryption>,
    ) -> Result<Self, CryptoError> {
        if kek.is_none() && legacy.is_none() {
            return Err(CryptoError::NotConfigured);
        }
        Ok(Self {
            pool: Some(pool),
            kek,
            legacy: legacy.map(Arc::new),
            cache: RwLock::new(DekCache::default()),
            unwrap_locks: Mutex::new(HashMap::new()),
            cache_ttl: DEFAULT_DEK_CACHE_TTL,
            retire_grace_period: DEFAULT_RETIRE_GRACE_PERIOD,
        })
    }

    /// Builds a cipher from standard environment variables:
    /// - `CENTAUR_KMS_KEY_NAME` (optional): enables GCP Cloud KMS / HSM mode.
    /// - `CENTAUR_LOCAL_KEK` (optional): enables local KEK mode on the same
    ///   `data_encryption_keys` table when KMS is not configured.
    /// - `primary_key_env` & `salt_env`: legacy Active Record fallback (also
    ///   used to derive a `LocalKekProvider` when neither KMS nor
    ///   `CENTAUR_LOCAL_KEK` is set).
    pub fn from_env(
        pool: PgPool,
        primary_key_env: &str,
        salt_env: &str,
    ) -> Result<Self, CryptoError> {
        let kms_key = std::env::var("CENTAUR_KMS_KEY_NAME")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());

        let local_kek_secret = std::env::var("CENTAUR_LOCAL_KEK")
            .ok()
            .filter(|v| !v.is_empty());

        let primary_key = std::env::var(primary_key_env)
            .ok()
            .filter(|v| !v.is_empty());
        let salt = std::env::var(salt_env).ok().filter(|v| !v.is_empty());

        let legacy = match (&primary_key, &salt) {
            (Some(pk), Some(s)) => Some(ActiveRecordEncryption::new(pk, s)),
            _ => None,
        };

        let kek: Option<Arc<dyn KekProvider>> = if let Some(key_name) = kms_key {
            Some(Arc::new(GcpKmsKekProvider::new(key_name)?))
        } else if let Some(secret) = local_kek_secret {
            Some(Arc::new(LocalKekProvider::derive(
                &secret,
                salt.as_deref().unwrap_or("centaur-local"),
            )))
        } else if let (Some(pk), Some(s)) = (&primary_key, &salt) {
            Some(Arc::new(LocalKekProvider::derive(pk, s)))
        } else {
            None
        };

        Self::new(pool, kek, legacy)
    }

    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    pub fn with_retire_grace_period(mut self, grace: Duration) -> Self {
        self.retire_grace_period = grace;
        self
    }

    pub fn mode(&self) -> EncryptionMode {
        match &self.kek {
            Some(kek) if kek.is_remote_kms() => EncryptionMode::Kms,
            _ => EncryptionMode::LocalEnv,
        }
    }

    pub fn has_legacy_fallback(&self) -> bool {
        self.legacy.is_some()
    }

    pub fn kms_key_name(&self) -> Option<&str> {
        self.kek.as_ref().map(|k| k.key_resource_name())
    }

    /// Clears the in-memory DEK cache.
    pub async fn clear_cache(&self) {
        let mut guard = self.cache.write().await;
        guard.active_dek = None;
        guard.deks.clear();
    }

    /// Resolves and pins the active DEK key in memory so subsequent local
    /// `PinnedDek::encrypt` calls cannot fail on KMS/DB errors.
    pub async fn pin_active_dek(&self) -> Result<PinnedDek, CryptoError> {
        if self.kek.is_some()
            && let Some(dek_id) = self.active_dek_id().await?
        {
            let key = self.get_dek_key(dek_id).await?;
            return Ok(PinnedDek {
                inner: PinnedDekInner::V2 { dek_id, key },
            });
        }
        let legacy = self.legacy.as_ref().ok_or(CryptoError::NoActiveDek)?;
        Ok(PinnedDek {
            inner: PinnedDekInner::Legacy(Arc::clone(legacy)),
        })
    }

    /// Encrypts `plaintext` for `(ctx, secret_uid)`, returning
    /// `(encryption_dek_id, ciphertext)`.
    pub async fn encrypt_for_row(
        &self,
        plaintext: &str,
        ctx: EncryptContext,
        secret_uid: Uuid,
    ) -> Result<(Option<i64>, String), CryptoError> {
        let pinned = self.pin_active_dek().await?;
        let ct = pinned.encrypt(plaintext, ctx, secret_uid)?;
        Ok((pinned.dek_id(), ct))
    }

    /// Decrypts a stored ciphertext (`v2.<dek_id>.<b64url>` or legacy Active
    /// Record JSON) for `(ctx, secret_uid)`.
    pub async fn decrypt_for_row(
        &self,
        encoded: &str,
        ctx: EncryptContext,
        secret_uid: Uuid,
    ) -> Result<String, CryptoError> {
        match inspect_envelope(encoded)? {
            EnvelopeKind::LegacyActiveRecord => {
                let legacy = self
                    .legacy
                    .as_ref()
                    .ok_or(CryptoError::LegacyKeyUnavailable)?;
                Ok(legacy.decrypt(encoded)?)
            }
            EnvelopeKind::V2 { dek_id } => {
                let key = self.get_dek_key(dek_id).await?;
                decrypt_v2(&key, dek_id, encoded, ctx, secret_uid)
            }
        }
    }

    /// Returns the currently active DEK ID if one exists.
    pub async fn active_dek_id_uncached(&self) -> Result<Option<i64>, CryptoError> {
        let Some(pool) = &self.pool else {
            return Ok(None);
        };
        let active: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM public.data_encryption_keys WHERE state = 'active' LIMIT 1",
        )
        .fetch_optional(pool)
        .await?;
        Ok(active)
    }

    /// Mints a new 256-bit DEK, wraps it via the KEK provider, and atomically
    /// makes it the single `active` DEK (demoting any prior `active` DEK to
    /// `decrypt_only`).
    pub async fn rotate_dek(
        &self,
        created_by_user_id: Option<i64>,
    ) -> Result<DekRecord, CryptoError> {
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;
        let kek = self.kek.as_ref().ok_or(CryptoError::KmsNotConfigured)?;

        let mut plaintext_dek = Zeroizing::new([0u8; 32]);
        getrandom::fill(plaintext_dek.as_mut())
            .map_err(|error| CryptoError::Crypto(format!("CSPRNG failed: {error}")))?;

        let key_uid = Uuid::new_v4();
        let aad = dek_wrap_aad(key_uid);
        let wrapped = kek.wrap(plaintext_dek.as_slice(), aad.as_bytes()).await?;

        let mut tx = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(DEK_ROTATE_ADVISORY_LOCK_ID)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE public.data_encryption_keys \
             SET state = 'decrypt_only', rotated_at = now() \
             WHERE state = 'active'",
        )
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query(
            "INSERT INTO public.data_encryption_keys \
                 (key_uid, kek_resource_name, kek_version_name, wrapped_dek, state, created_by_user_id) \
             VALUES ($1, $2, $3, $4, 'active', $5) \
             RETURNING id, key_uid, kek_resource_name, kek_version_name, state, \
                       created_by_user_id, created_at, rotated_at, retired_at",
        )
        .bind(key_uid)
        .bind(kek.key_resource_name())
        .bind(&wrapped.kek_version_name)
        .bind(&wrapped.ciphertext)
        .bind(created_by_user_id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;

        let id: i64 = row.try_get("id")?;
        {
            let mut guard = self.cache.write().await;
            let now = Instant::now();
            guard.active_dek = Some((Some(id), now + ACTIVE_DEK_CACHE_TTL));
            guard.deks.insert(
                id,
                CachedDek {
                    key: plaintext_dek,
                    expires_at: now + self.cache_ttl,
                },
            );
        }

        row_to_dek_record(&row, 0)
    }

    /// Re-wraps all non-retired DEKs under the current primary KEK version.
    /// Each row is unwrapped with its stored `kek_resource_name`, enabling
    /// cross-key or cross-region KEK migrations.
    pub async fn rewrap_deks(&self) -> Result<RewrapSummary, CryptoError> {
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;
        let kek = self.kek.as_ref().ok_or(CryptoError::KmsNotConfigured)?;

        let primary_version = kek.primary_key_version().await?;
        let rows = sqlx::query(
            "SELECT id, key_uid, kek_resource_name, kek_version_name, wrapped_dek \
             FROM public.data_encryption_keys \
             WHERE state IN ('active', 'decrypt_only') \
             ORDER BY id",
        )
        .fetch_all(pool)
        .await?;

        let checked = rows.len();
        let mut rewrapped = 0usize;

        for row in rows {
            let id: i64 = row.try_get("id")?;
            let key_uid: Uuid = row.try_get("key_uid")?;
            let stored_resource: String = row.try_get("kek_resource_name")?;
            let current_version: String = row.try_get("kek_version_name")?;
            if let Some(ref primary) = primary_version
                && stored_resource == kek.key_resource_name()
                && current_version == *primary
            {
                continue;
            }
            let wrapped_dek: Vec<u8> = row.try_get("wrapped_dek")?;
            let aad = dek_wrap_aad(key_uid);
            let plaintext = kek
                .unwrap(&stored_resource, &wrapped_dek, aad.as_bytes())
                .await?;
            let new_wrapped = kek.wrap(plaintext.as_slice(), aad.as_bytes()).await?;

            sqlx::query(
                "UPDATE public.data_encryption_keys \
                 SET kek_resource_name = $2, kek_version_name = $3, wrapped_dek = $4 \
                 WHERE id = $1 AND state IN ('active', 'decrypt_only')",
            )
            .bind(id)
            .bind(kek.key_resource_name())
            .bind(&new_wrapped.kek_version_name)
            .bind(&new_wrapped.ciphertext)
            .execute(pool)
            .await?;

            rewrapped += 1;
        }

        Ok(RewrapSummary {
            checked,
            rewrapped,
            primary_version,
        })
    }

    /// Retires a `decrypt_only` DEK inside a single advisory-locked
    /// transaction after verifying the rotation grace period has elapsed and
    /// zero rows across all 4 tables reference `encryption_dek_id = dek_id`.
    pub async fn retire_dek(&self, dek_id: i64) -> Result<DekRecord, CryptoError> {
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;

        let mut tx = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(DEK_ROTATE_ADVISORY_LOCK_ID)
            .execute(&mut *tx)
            .await?;

        let existing = sqlx::query(
            "SELECT id, state, rotated_at \
             FROM public.data_encryption_keys \
             WHERE id = $1 \
             FOR UPDATE",
        )
        .bind(dek_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(CryptoError::DekNotFound(dek_id))?;

        let state = DekState::parse(&existing.try_get::<String, _>("state")?)?;
        if state == DekState::Active {
            return Err(CryptoError::DekStillInUse {
                dek_id,
                remaining: 1,
            });
        }

        if let Some(rotated_at) = existing.try_get::<Option<DateTime<Utc>>, _>("rotated_at")? {
            let elapsed = Utc::now().signed_duration_since(rotated_at);
            let grace = chrono::Duration::from_std(self.retire_grace_period)
                .unwrap_or_else(|_| chrono::Duration::minutes(15));
            if elapsed < grace {
                let retry_after_seconds = (grace - elapsed).num_seconds().max(1);
                return Err(CryptoError::DekGracePeriodActive {
                    dek_id,
                    retry_after_seconds,
                });
            }
        }

        let remaining = count_rows_for_dek_tx(&mut tx, dek_id).await?;
        if remaining > 0 {
            return Err(CryptoError::DekStillInUse { dek_id, remaining });
        }

        let row = sqlx::query(
            "UPDATE public.data_encryption_keys \
             SET state = 'retired', retired_at = coalesce(retired_at, now()) \
             WHERE id = $1 \
             RETURNING id, key_uid, kek_resource_name, kek_version_name, state, \
                       created_by_user_id, created_at, rotated_at, retired_at",
        )
        .bind(dek_id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;

        {
            let mut guard = self.cache.write().await;
            guard.deks.remove(&dek_id);
        }

        row_to_dek_record(&row, 0)
    }

    /// Returns encryption status, KEK health, DEK list, and indexed per-table
    /// migration progress.
    pub async fn status(&self) -> Result<EncryptionStatus, CryptoError> {
        let mode = self.mode();
        let kms_key_name = self.kms_key_name().map(ToOwned::to_owned);
        let (kms_healthy, kms_primary_version, kms_error) = match &self.kek {
            Some(kek) => match kek.health_check().await {
                Ok(()) => {
                    let version = kek.primary_key_version().await.ok().flatten();
                    (Some(true), version, None)
                }
                Err(error) => (Some(false), None, Some(error.to_string())),
            },
            None => (None, None, None),
        };

        let Some(pool) = &self.pool else {
            return Ok(EncryptionStatus {
                mode,
                kms_key_name,
                kms_primary_version,
                kms_healthy,
                kms_error,
                legacy_fallback_configured: self.legacy.is_some(),
                active_dek_id: None,
                deks: Vec::new(),
                tables: Vec::new(),
                total_legacy_rows: 0,
                total_non_active_v2_rows: 0,
            });
        };

        let dek_rows = sqlx::query(
            "SELECT id, key_uid, kek_resource_name, kek_version_name, state, \
                    created_by_user_id, created_at, rotated_at, retired_at \
             FROM public.data_encryption_keys \
             ORDER BY id DESC",
        )
        .fetch_all(pool)
        .await?;

        let mut dek_counts: HashMap<i64, i64> = HashMap::new();
        for &table in EncryptContext::TABLES {
            let sql = format!(
                "SELECT encryption_dek_id, count(*) \
                 FROM public.{table} \
                 WHERE encryption_dek_id IS NOT NULL \
                 GROUP BY encryption_dek_id"
            );
            let grouped = sqlx::query(sqlx::AssertSqlSafe(sql))
                .fetch_all(pool)
                .await?;
            for row in grouped {
                let dek_id: i64 = row.try_get("encryption_dek_id")?;
                let count: i64 = row.try_get("count")?;
                *dek_counts.entry(dek_id).or_default() += count;
            }
        }

        let mut active_dek_id = None;
        let mut deks = Vec::with_capacity(dek_rows.len());
        for row in &dek_rows {
            let id: i64 = row.try_get("id")?;
            let state = DekState::parse(&row.try_get::<String, _>("state")?)?;
            if state == DekState::Active {
                active_dek_id = Some(id);
            }
            let count = dek_counts.get(&id).copied().unwrap_or(0);
            deks.push(row_to_dek_record(row, count)?);
        }

        let mut tables = Vec::with_capacity(EncryptContext::TABLES.len());
        let mut total_legacy_rows = 0i64;
        let mut total_non_active_v2_rows = 0i64;

        for &table in EncryptContext::TABLES {
            let counts = count_table_migration(pool, table, active_dek_id).await?;
            total_legacy_rows += counts.legacy_rows;
            total_non_active_v2_rows += counts.non_active_v2_rows;
            tables.push(counts);
        }

        Ok(EncryptionStatus {
            mode,
            kms_key_name,
            kms_primary_version,
            kms_healthy,
            kms_error,
            legacy_fallback_configured: self.legacy.is_some(),
            active_dek_id,
            deks,
            tables,
            total_legacy_rows,
            total_non_active_v2_rows,
        })
    }

    /// Re-encrypts one batch of rows in `table` whose `encryption_dek_id` is
    /// `NULL` (legacy AR with non-empty secret columns) or `< target_dek_id`.
    ///
    /// - Pre-warms all referenced source DEKs *before* opening the transaction.
    /// - Verifies `target_dek_id` is still `active` inside the transaction.
    /// - Uses blocking `FOR UPDATE` on small batches so concurrent writers are
    ///   never permanently skipped.
    /// - Isolates per-row decrypt errors so one corrupt row never wedges the job.
    pub async fn backfill_batch(
        &self,
        target_dek_id: i64,
        table: &str,
        batch_size: i64,
    ) -> Result<BackfillBatchResult, CryptoError> {
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;
        let cols = EncryptContext::columns_for_table(table);
        if cols.is_empty() {
            return Err(CryptoError::InvalidEnvelope(format!(
                "unknown encrypted table {table:?}"
            )));
        }

        let has_secret_pred = non_empty_columns_predicate(cols);
        let eligible_pred = format!(
            "((encryption_dek_id IS NULL AND ({has_secret_pred})) \
              OR (encryption_dek_id IS NOT NULL AND encryption_dek_id < $1))"
        );

        // Pre-warm target DEK and any distinct source DEKs before opening the
        // row-locking transaction so KMS RPCs never happen while holding locks.
        let target_key = self.get_dek_key(target_dek_id).await?;
        let source_deks_sql = format!(
            "SELECT DISTINCT encryption_dek_id FROM public.{table} \
             WHERE encryption_dek_id IS NOT NULL AND encryption_dek_id < $1 \
             LIMIT 32"
        );
        let source_dek_ids: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(source_deks_sql))
            .bind(target_dek_id)
            .fetch_all(pool)
            .await?;
        for src_id in source_dek_ids {
            let _ = self.get_dek_key(src_id).await;
        }

        let col_list = cols
            .iter()
            .map(|c| c.column())
            .collect::<Vec<_>>()
            .join(", ");
        let select_sql = format!(
            "SELECT id, secret_uid, encryption_dek_id, {col_list} \
             FROM public.{table} \
             WHERE {eligible_pred} \
             ORDER BY id ASC \
             LIMIT $2 \
             FOR UPDATE"
        );

        let mut tx = pool.begin().await?;

        // Re-verify target_dek_id is still active so a concurrent rotation can
        // never cause a running/retried backfill to downgrade rows.
        let target_state: Option<String> = sqlx::query_scalar(
            "SELECT state FROM public.data_encryption_keys WHERE id = $1 FOR SHARE",
        )
        .bind(target_dek_id)
        .fetch_optional(&mut *tx)
        .await?;
        if target_state.as_deref() != Some("active") {
            return Err(CryptoError::TargetDekNoLongerActive(target_dek_id));
        }

        let rows = sqlx::query(sqlx::AssertSqlSafe(select_sql))
            .bind(target_dek_id)
            .bind(batch_size.max(1))
            .fetch_all(&mut *tx)
            .await?;

        let scanned = rows.len() as u64;
        let mut reencrypted = 0u64;
        let mut skipped_errors = 0u64;

        for row in rows {
            let id: i64 = row.try_get("id")?;
            let secret_uid: Uuid = row.try_get("secret_uid")?;

            let mut updates: Vec<(&'static str, String)> = Vec::new();
            let mut row_failed = false;

            for &ctx in cols {
                let raw: Option<String> = row.try_get(ctx.column())?;
                let Some(raw) = raw.filter(|s| !s.is_empty()) else {
                    continue;
                };
                match self.decrypt_for_row(&raw, ctx, secret_uid).await {
                    Ok(plaintext) => {
                        let ct =
                            encrypt_v2(&target_key, target_dek_id, &plaintext, ctx, secret_uid)?;
                        updates.push((ctx.column(), ct));
                    }
                    Err(error) => {
                        warn!(
                            table,
                            row_id = id,
                            column = ctx.column(),
                            %error,
                            "skipping undecryptable row during encryption backfill"
                        );
                        row_failed = true;
                        break;
                    }
                }
            }

            if row_failed {
                skipped_errors += 1;
                continue;
            }

            let mut set_parts: Vec<String> = updates
                .iter()
                .enumerate()
                .map(|(idx, (col, _))| format!("{col} = ${}", idx + 3))
                .collect();
            set_parts.push("encryption_dek_id = $2".to_owned());

            let update_sql = format!(
                "UPDATE public.{table} SET {} WHERE id = $1",
                set_parts.join(", ")
            );
            let mut query = sqlx::query(sqlx::AssertSqlSafe(update_sql))
                .bind(id)
                .bind(target_dek_id);
            for (_, val) in &updates {
                query = query.bind(val);
            }
            query.execute(&mut *tx).await?;
            reencrypted += 1;
        }

        tx.commit().await?;

        let done = (scanned as i64) < batch_size.max(1) || (reencrypted == 0 && skipped_errors > 0);
        Ok(BackfillBatchResult {
            table: table.to_owned(),
            scanned,
            reencrypted,
            skipped_errors,
            done,
        })
    }

    async fn active_dek_id(&self) -> Result<Option<i64>, CryptoError> {
        let now = Instant::now();
        {
            let guard = self.cache.read().await;
            if let Some((cached, expires_at)) = guard.active_dek
                && expires_at > now
            {
                return Ok(cached);
            }
        }
        let Some(pool) = &self.pool else {
            return Ok(None);
        };
        let active: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM public.data_encryption_keys WHERE state = 'active' LIMIT 1",
        )
        .fetch_optional(pool)
        .await?;
        let mut guard = self.cache.write().await;
        guard.active_dek = Some((active, Instant::now() + ACTIVE_DEK_CACHE_TTL));
        Ok(active)
    }

    async fn get_dek_key(&self, dek_id: i64) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let now = Instant::now();
        let stale_fallback = {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.deks.get(&dek_id) {
                if cached.expires_at > now {
                    return Ok(cached.key.clone());
                }
                Some(cached.key.clone())
            } else {
                None
            }
        };

        // Single-flight lock per DEK so cache TTL expiry never stampedes KMS.
        let dek_lock = {
            let mut locks = self.unwrap_locks.lock().await;
            Arc::clone(
                locks
                    .entry(dek_id)
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _flight_guard = dek_lock.lock().await;

        // Re-check cache after acquiring single-flight lock.
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.deks.get(&dek_id)
                && cached.expires_at > Instant::now()
            {
                return Ok(cached.key.clone());
            }
        }

        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;
        let kek = self.kek.as_ref().ok_or(CryptoError::KmsNotConfigured)?;

        let row = sqlx::query(
            "SELECT key_uid, kek_resource_name, wrapped_dek, state \
             FROM public.data_encryption_keys \
             WHERE id = $1",
        )
        .bind(dek_id)
        .fetch_optional(pool)
        .await?
        .ok_or(CryptoError::DekNotFound(dek_id))?;

        let state = DekState::parse(&row.try_get::<String, _>("state")?)?;
        if state == DekState::Retired {
            let mut guard = self.cache.write().await;
            guard.deks.remove(&dek_id);
            return Err(CryptoError::DekRetired(dek_id));
        }

        let key_uid: Uuid = row.try_get("key_uid")?;
        let kek_resource_name: String = row.try_get("kek_resource_name")?;
        let wrapped_dek: Vec<u8> = row.try_get("wrapped_dek")?;
        let aad = dek_wrap_aad(key_uid);

        match kek
            .unwrap(&kek_resource_name, &wrapped_dek, aad.as_bytes())
            .await
        {
            Ok(plaintext) => {
                let mut guard = self.cache.write().await;
                guard.deks.insert(
                    dek_id,
                    CachedDek {
                        key: plaintext.clone(),
                        expires_at: Instant::now() + self.cache_ttl,
                    },
                );
                Ok(plaintext)
            }
            Err(error) => {
                if let Some(stale) = stale_fallback {
                    warn!(
                        dek_id,
                        %error,
                        "KMS unwrap failed on cache refresh; serving stale cached DEK"
                    );
                    return Ok(stale);
                }
                Err(error)
            }
        }
    }
}

fn dek_wrap_aad(key_uid: Uuid) -> String {
    format!("centaur-dek:v1:{key_uid}")
}

fn encrypt_v2(
    key: &[u8; 32],
    dek_id: i64,
    plaintext: &str,
    ctx: EncryptContext,
    secret_uid: Uuid,
) -> Result<String, CryptoError> {
    let nonce = Nonce::<U12>::try_generate()
        .map_err(|_| CryptoError::Crypto("random IV generation failed".to_owned()))?;
    let aad = ctx.v2_aad(dek_id, secret_uid);
    let ciphertext = Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::Crypto("invalid DEK".to_owned()))?
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Crypto("v2 encryption failed".to_owned()))?;

    let mut wire = Vec::with_capacity(12 + ciphertext.len());
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ciphertext);
    Ok(format!(
        "{V2_PREFIX}{dek_id}.{}",
        URL_SAFE_NO_PAD.encode(&wire)
    ))
}

fn decrypt_v2(
    key: &[u8; 32],
    expected_dek_id: i64,
    encoded: &str,
    ctx: EncryptContext,
    secret_uid: Uuid,
) -> Result<String, CryptoError> {
    let rest = encoded
        .strip_prefix(V2_PREFIX)
        .ok_or_else(|| CryptoError::InvalidEnvelope("missing v2 prefix".to_owned()))?;
    let (dek_str, payload_b64) = rest
        .split_once('.')
        .ok_or_else(|| CryptoError::InvalidEnvelope("malformed v2 envelope".to_owned()))?;
    let dek_id = dek_str
        .parse::<i64>()
        .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 dek_id".to_owned()))?;
    if dek_id != expected_dek_id {
        return Err(CryptoError::InvalidEnvelope(
            "v2 dek_id mismatch".to_owned(),
        ));
    }

    let raw = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 base64url payload".to_owned()))?;
    if raw.len() < 12 + 16 {
        return Err(CryptoError::InvalidEnvelope(
            "v2 payload shorter than nonce + tag".to_owned(),
        ));
    }
    let nonce = <&Nonce<U12>>::try_from(&raw[..12])
        .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 nonce".to_owned()))?;
    let ct_and_tag = &raw[12..];
    let aad = ctx.v2_aad(dek_id, secret_uid);

    let plaintext = Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::Crypto("invalid DEK".to_owned()))?
        .decrypt(
            nonce,
            Payload {
                msg: ct_and_tag,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Crypto("v2 authentication failed".to_owned()))?;
    String::from_utf8(plaintext)
        .map_err(|_| CryptoError::Crypto("v2 plaintext was not UTF-8".to_owned()))
}

fn non_empty_columns_predicate(cols: &[EncryptContext]) -> String {
    cols.iter()
        .map(|c| {
            let col = c.column();
            format!("({col} IS NOT NULL AND {col} <> '')")
        })
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn row_to_dek_record(
    row: &sqlx::postgres::PgRow,
    row_count: i64,
) -> Result<DekRecord, CryptoError> {
    Ok(DekRecord {
        id: row.try_get("id")?,
        key_uid: row.try_get("key_uid")?,
        kek_resource_name: row.try_get("kek_resource_name")?,
        kek_version_name: row.try_get("kek_version_name")?,
        state: DekState::parse(&row.try_get::<String, _>("state")?)?,
        created_by_user_id: row.try_get("created_by_user_id")?,
        created_at: row.try_get("created_at")?,
        rotated_at: row.try_get("rotated_at")?,
        retired_at: row.try_get("retired_at")?,
        row_count,
    })
}

async fn count_rows_for_dek_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    dek_id: i64,
) -> Result<i64, CryptoError> {
    let mut total = 0i64;
    for &table in EncryptContext::TABLES {
        let sql = format!("SELECT count(*) FROM public.{table} WHERE encryption_dek_id = $1");
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(dek_id)
            .fetch_one(&mut **tx)
            .await?;
        total += count;
    }
    Ok(total)
}

async fn count_table_migration(
    pool: &PgPool,
    table: &str,
    active_dek_id: Option<i64>,
) -> Result<TableMigrationCount, CryptoError> {
    let cols = EncryptContext::columns_for_table(table);
    let has_secret = non_empty_columns_predicate(cols);

    let legacy_sql = format!(
        "SELECT count(*) FROM public.{table} \
         WHERE encryption_dek_id IS NULL AND ({has_secret})"
    );
    let legacy_rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(legacy_sql))
        .fetch_one(pool)
        .await?;

    let (active_v2_rows, non_active_v2_rows) = match active_dek_id {
        Some(active_id) => {
            let active_sql =
                format!("SELECT count(*) FROM public.{table} WHERE encryption_dek_id = $1");
            let non_active_sql = format!(
                "SELECT count(*) FROM public.{table} \
                 WHERE encryption_dek_id IS NOT NULL AND encryption_dek_id <> $1"
            );
            let active: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(active_sql))
                .bind(active_id)
                .fetch_one(pool)
                .await?;
            let non_active: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(non_active_sql))
                .bind(active_id)
                .fetch_one(pool)
                .await?;
            (active, non_active)
        }
        None => {
            let any_v2_sql =
                format!("SELECT count(*) FROM public.{table} WHERE encryption_dek_id IS NOT NULL");
            let any_v2: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(any_v2_sql))
                .fetch_one(pool)
                .await?;
            (0, any_v2)
        }
    };

    Ok(TableMigrationCount {
        table: table.to_owned(),
        legacy_rows,
        non_active_v2_rows,
        active_v2_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryKekProvider;

    #[test]
    fn v2_flat_round_trip_and_row_column_aad_binding() {
        let key = [42u8; 32];
        let row_a = Uuid::new_v4();
        let row_b = Uuid::new_v4();
        let encoded = encrypt_v2(
            &key,
            7,
            "super-secret",
            EncryptContext::BotsSlackBotToken,
            row_a,
        )
        .expect("encrypt");

        assert!(encoded.starts_with("v2.7."));
        assert_eq!(
            inspect_envelope(&encoded).unwrap(),
            EnvelopeKind::V2 { dek_id: 7 }
        );
        assert_eq!(
            decrypt_v2(&key, 7, &encoded, EncryptContext::BotsSlackBotToken, row_a).unwrap(),
            "super-secret"
        );
        // Cross-column substitution must fail AAD verification.
        assert!(
            decrypt_v2(
                &key,
                7,
                &encoded,
                EncryptContext::BotsSlackSigningSecret,
                row_a
            )
            .is_err()
        );
        // Cross-row substitution in the same column must fail AAD verification.
        assert!(decrypt_v2(&key, 7, &encoded, EncryptContext::BotsSlackBotToken, row_b).is_err());
    }

    #[tokio::test]
    async fn legacy_only_round_trip() {
        let cipher = SecretCipher::legacy_only(
            "dev_ar_encryption_primary_key_0000000000000000",
            "dev_ar_encryption_key_derivation_salt_000000000",
        );
        assert_eq!(cipher.mode(), EncryptionMode::LocalEnv);
        let uid = Uuid::new_v4();
        let (dek_id, ct) = cipher
            .encrypt_for_row("my-token", EncryptContext::SecretSourcesSecret, uid)
            .await
            .unwrap();
        assert_eq!(dek_id, None);
        assert_eq!(
            inspect_envelope(&ct).unwrap(),
            EnvelopeKind::LegacyActiveRecord
        );
        assert_eq!(
            cipher
                .decrypt_for_row(&ct, EncryptContext::SecretSourcesSecret, uid)
                .await
                .unwrap(),
            "my-token"
        );
    }

    #[tokio::test]
    async fn memory_kek_wrap_unwrap_and_version_rotation() {
        let key_name = "projects/p/locations/us/keyRings/r/cryptoKeys/k";
        let kek = MemoryKekProvider::new(key_name);
        let dek = [7u8; 32];
        let wrapped_v1 = kek.wrap(&dek, b"aad-1").await.unwrap();
        assert!(
            wrapped_v1
                .kek_version_name
                .ends_with("/cryptoKeyVersions/1")
        );
        assert_eq!(
            *kek.unwrap(key_name, &wrapped_v1.ciphertext, b"aad-1")
                .await
                .unwrap(),
            dek
        );
        assert!(
            kek.unwrap(key_name, &wrapped_v1.ciphertext, b"wrong-aad")
                .await
                .is_err()
        );

        let v2_name = kek.rotate_version().await;
        assert!(v2_name.ends_with("/cryptoKeyVersions/2"));
        assert_eq!(
            kek.primary_key_version().await.unwrap().as_deref(),
            Some(v2_name.as_str())
        );
        assert_eq!(
            *kek.unwrap(key_name, &wrapped_v1.ciphertext, b"aad-1")
                .await
                .unwrap(),
            dek
        );
        let wrapped_v2 = kek.wrap(&dek, b"aad-1").await.unwrap();
        assert_eq!(wrapped_v2.kek_version_name, v2_name);
        assert_eq!(
            *kek.unwrap(key_name, &wrapped_v2.ciphertext, b"aad-1")
                .await
                .unwrap(),
            dek
        );
    }

    #[test]
    fn debug_redacts_key_material() {
        let cipher = SecretCipher::legacy_only("secret-primary-key", "secret-salt");
        let rendered = format!("{cipher:?}");
        assert!(!rendered.contains("secret-primary-key"));

        let pinned = PinnedDek {
            inner: PinnedDekInner::V2 {
                dek_id: 5,
                key: Zeroizing::new([0xAB; 32]),
            },
        };
        let rendered = format!("{pinned:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("171")); // 0xAB
    }
}
