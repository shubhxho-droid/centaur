use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use active_record_encryption::ActiveRecordEncryption;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Generate, Payload, consts::U12},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    CryptoError, EncryptContext, EnvelopeKind, GcpKmsKekProvider, KekProvider, inspect_envelope,
};

const DEFAULT_DEK_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const ACTIVE_DEK_CACHE_TTL: Duration = Duration::from_secs(30);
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
    pub next_cursor_id: i64,
    pub done: bool,
}

#[derive(Deserialize)]
struct V2Envelope {
    v: u32,
    dek: i64,
    iv: String,
    at: String,
    p: String,
}

#[derive(Debug)]
struct CachedDek {
    key: Zeroizing<[u8; 32]>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct DekCache {
    active_dek: Option<(Option<i64>, Instant)>,
    deks: HashMap<i64, CachedDek>,
}

/// Unified database column cipher supporting both Cloud KMS envelope encryption
/// (v2) and legacy Active Record env-var encryption.
#[derive(Debug)]
pub struct SecretCipher {
    pool: Option<PgPool>,
    kek: Option<Arc<dyn KekProvider>>,
    legacy: Option<ActiveRecordEncryption>,
    cache: RwLock<DekCache>,
    cache_ttl: Duration,
}

impl SecretCipher {
    /// Builds a cipher backed only by legacy Active Record env-var keys (no DB
    /// or KMS required).
    pub fn legacy_only(primary_key: &str, salt: &str) -> Self {
        Self {
            pool: None,
            kek: None,
            legacy: Some(ActiveRecordEncryption::new(primary_key, salt)),
            cache: RwLock::new(DekCache::default()),
            cache_ttl: DEFAULT_DEK_CACHE_TTL,
        }
    }

    /// Builds a cipher with optional KMS KEK provider and optional legacy
    /// Active Record fallback.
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
            legacy,
            cache: RwLock::new(DekCache::default()),
            cache_ttl: DEFAULT_DEK_CACHE_TTL,
        })
    }

    /// Builds a cipher from standard environment variables:
    /// - `CENTAUR_KMS_KEY_NAME` (optional): enables GCP Cloud KMS / HSM mode.
    /// - `primary_key_env` & `salt_env`: required when KMS is not configured;
    ///   optional read-only fallback when KMS is configured.
    pub fn from_env(
        pool: PgPool,
        primary_key_env: &str,
        salt_env: &str,
    ) -> Result<Self, CryptoError> {
        let kms_key = std::env::var("CENTAUR_KMS_KEY_NAME")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());

        let primary_key = std::env::var(primary_key_env)
            .ok()
            .filter(|v| !v.is_empty());
        let salt = std::env::var(salt_env).ok().filter(|v| !v.is_empty());

        let legacy = match (primary_key, salt) {
            (Some(pk), Some(s)) => Some(ActiveRecordEncryption::new(&pk, &s)),
            _ => None,
        };

        let kek: Option<Arc<dyn KekProvider>> = match kms_key {
            Some(key_name) => Some(Arc::new(GcpKmsKekProvider::new(key_name)?)),
            None => None,
        };

        Self::new(pool, kek, legacy)
    }

    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    pub fn mode(&self) -> EncryptionMode {
        if self.kek.is_some() {
            EncryptionMode::Kms
        } else {
            EncryptionMode::LocalEnv
        }
    }

    pub fn has_legacy_fallback(&self) -> bool {
        self.legacy.is_some()
    }

    pub fn kms_key_name(&self) -> Option<&str> {
        self.kek.as_ref().map(|k| k.key_resource_name())
    }

    /// Clears the in-memory DEK cache (useful after rotation or in tests).
    pub async fn clear_cache(&self) {
        let mut guard = self.cache.write().await;
        guard.active_dek = None;
        guard.deks.clear();
    }

    /// Encrypts `plaintext` for the given `(table, column)` context.
    ///
    /// Uses the active KMS-backed DEK when KMS mode is configured and an active
    /// DEK exists; otherwise falls back to legacy Active Record encryption.
    pub async fn encrypt(
        &self,
        plaintext: &str,
        ctx: EncryptContext,
    ) -> Result<String, CryptoError> {
        if self.kek.is_some()
            && let Some(dek_id) = self.active_dek_id().await?
        {
            return self.encrypt_with_dek(plaintext, dek_id, ctx).await;
        }
        let legacy = self.legacy.as_ref().ok_or(CryptoError::NoActiveDek)?;
        Ok(legacy.encrypt(plaintext)?)
    }

    /// Encrypts `plaintext` with an explicit DEK ID (used by backfill).
    pub async fn encrypt_with_dek(
        &self,
        plaintext: &str,
        dek_id: i64,
        ctx: EncryptContext,
    ) -> Result<String, CryptoError> {
        let key = self.get_dek_key(dek_id).await?;
        encrypt_v2(&key, dek_id, plaintext, ctx)
    }

    /// Decrypts a stored ciphertext envelope (v2 or legacy Active Record).
    pub async fn decrypt(&self, encoded: &str, ctx: EncryptContext) -> Result<String, CryptoError> {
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
                decrypt_v2(&key, encoded, ctx)
            }
        }
    }

    /// Mints a new 256-bit DEK, wraps it via KMS, and atomically makes it the
    /// single `active` DEK (demoting any prior `active` DEK to `decrypt_only`).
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

    /// Re-wraps all non-retired DEKs under the current primary KMS key version.
    pub async fn rewrap_deks(&self) -> Result<RewrapSummary, CryptoError> {
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;
        let kek = self.kek.as_ref().ok_or(CryptoError::KmsNotConfigured)?;

        let primary_version = kek.primary_key_version().await?;
        let rows = sqlx::query(
            "SELECT id, key_uid, kek_version_name, wrapped_dek \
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
            let current_version: String = row.try_get("kek_version_name")?;
            if let Some(ref primary) = primary_version
                && current_version == *primary
            {
                continue;
            }
            let wrapped_dek: Vec<u8> = row.try_get("wrapped_dek")?;
            let aad = dek_wrap_aad(key_uid);
            let plaintext = kek.unwrap(&wrapped_dek, aad.as_bytes()).await?;
            let new_wrapped = kek.wrap(plaintext.as_slice(), aad.as_bytes()).await?;

            sqlx::query(
                "UPDATE public.data_encryption_keys \
                 SET kek_resource_name = $2, kek_version_name = $3, wrapped_dek = $4 \
                 WHERE id = $1",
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

    /// Retires a `decrypt_only` DEK after verifying zero rows across all
    /// encrypted tables still reference it.
    pub async fn retire_dek(&self, dek_id: i64) -> Result<DekRecord, CryptoError> {
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;

        let existing =
            sqlx::query("SELECT id, state FROM public.data_encryption_keys WHERE id = $1")
                .bind(dek_id)
                .fetch_optional(pool)
                .await?
                .ok_or(CryptoError::DekNotFound(dek_id))?;

        let state = DekState::parse(&existing.try_get::<String, _>("state")?)?;
        if state == DekState::Active {
            return Err(CryptoError::DekStillInUse {
                dek_id,
                remaining: 1,
            });
        }

        let remaining = count_rows_for_dek(pool, dek_id).await?;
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
        .fetch_one(pool)
        .await?;

        {
            let mut guard = self.cache.write().await;
            guard.deks.remove(&dek_id);
        }

        row_to_dek_record(&row, 0)
    }

    /// Returns full encryption status, KMS health, DEK list, and per-table
    /// migration progress.
    pub async fn status(&self) -> Result<EncryptionStatus, CryptoError> {
        let mode = self.mode();
        let kms_key_name = self.kms_key_name().map(ToOwned::to_owned);
        let (kms_healthy, kms_primary_version, kms_error) = match &self.kek {
            Some(kek) => match kek.primary_key_version().await {
                Ok(version) => (Some(true), version, None),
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

        let mut active_dek_id = None;
        let mut deks = Vec::with_capacity(dek_rows.len());
        for row in &dek_rows {
            let id: i64 = row.try_get("id")?;
            let state = DekState::parse(&row.try_get::<String, _>("state")?)?;
            if state == DekState::Active {
                active_dek_id = Some(id);
            }
            let count = if state == DekState::Retired {
                0
            } else {
                count_rows_for_dek(pool, id).await?
            };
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

    /// Re-encrypts one batch of rows in `table` whose encrypted columns are not
    /// yet using `target_dek_id`. Safe under concurrent writers (`FOR UPDATE SKIP LOCKED`).
    pub async fn backfill_batch(
        &self,
        target_dek_id: i64,
        table: &str,
        cursor_id: i64,
        batch_size: i64,
    ) -> Result<BackfillBatchResult, CryptoError> {
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;
        let cols = EncryptContext::columns_for_table(table);
        if cols.is_empty() {
            return Err(CryptoError::InvalidEnvelope(format!(
                "unknown encrypted table {table:?}"
            )));
        }

        // Pre-warm target DEK before opening the row-locking transaction.
        let target_key = self.get_dek_key(target_dek_id).await?;
        let target_prefix = format!("{{\"v\":2,\"dek\":{target_dek_id},");

        let col_list = cols
            .iter()
            .map(|c| c.column())
            .collect::<Vec<_>>()
            .join(", ");
        let needs_reencrypt_predicate = cols
            .iter()
            .map(|c| {
                let col = c.column();
                format!("({col} IS NOT NULL AND {col} <> '' AND {col} NOT LIKE $2)")
            })
            .collect::<Vec<_>>()
            .join(" OR ");

        let select_sql = format!(
            "SELECT id, {col_list} FROM public.{table} \
             WHERE id > $1 AND ({needs_reencrypt_predicate}) \
             ORDER BY id ASC LIMIT $3 \
             FOR UPDATE SKIP LOCKED"
        );

        let mut tx = pool.begin().await?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(select_sql))
            .bind(cursor_id)
            .bind(format!("{target_prefix}%"))
            .bind(batch_size.max(1))
            .fetch_all(&mut *tx)
            .await?;

        let scanned = rows.len() as u64;
        let mut reencrypted = 0u64;
        let mut next_cursor_id = cursor_id;

        for row in rows {
            let id: i64 = row.try_get("id")?;
            next_cursor_id = id;

            let mut updates: Vec<(&'static str, String)> = Vec::new();
            for &ctx in cols {
                let raw: Option<String> = row.try_get(ctx.column())?;
                let Some(raw) = raw.filter(|s| !s.is_empty()) else {
                    continue;
                };
                if matches!(inspect_envelope(&raw)?, EnvelopeKind::V2 { dek_id } if dek_id == target_dek_id)
                {
                    continue;
                }
                let plaintext = self.decrypt(&raw, ctx).await?;
                let new_ciphertext = encrypt_v2(&target_key, target_dek_id, &plaintext, ctx)?;
                updates.push((ctx.column(), new_ciphertext));
            }

            if !updates.is_empty() {
                let set_clause = updates
                    .iter()
                    .enumerate()
                    .map(|(idx, (col, _))| format!("{col} = ${}", idx + 2))
                    .collect::<Vec<_>>()
                    .join(", ");
                let update_sql = format!("UPDATE public.{table} SET {set_clause} WHERE id = $1");
                let mut query = sqlx::query(sqlx::AssertSqlSafe(update_sql)).bind(id);
                for (_, val) in &updates {
                    query = query.bind(val);
                }
                query.execute(&mut *tx).await?;
                reencrypted += 1;
            }
        }

        tx.commit().await?;

        Ok(BackfillBatchResult {
            table: table.to_owned(),
            scanned,
            reencrypted,
            next_cursor_id,
            done: (scanned as i64) < batch_size.max(1),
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
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.deks.get(&dek_id)
                && cached.expires_at > now
            {
                return Ok(cached.key.clone());
            }
        }
        let pool = self.pool.as_ref().ok_or(CryptoError::KmsNotConfigured)?;
        let kek = self.kek.as_ref().ok_or(CryptoError::KmsNotConfigured)?;

        let row = sqlx::query(
            "SELECT key_uid, wrapped_dek, state FROM public.data_encryption_keys WHERE id = $1",
        )
        .bind(dek_id)
        .fetch_optional(pool)
        .await?
        .ok_or(CryptoError::DekNotFound(dek_id))?;

        let state = DekState::parse(&row.try_get::<String, _>("state")?)?;
        if state == DekState::Retired {
            return Err(CryptoError::DekRetired(dek_id));
        }
        let key_uid: Uuid = row.try_get("key_uid")?;
        let wrapped_dek: Vec<u8> = row.try_get("wrapped_dek")?;
        let aad = dek_wrap_aad(key_uid);
        let plaintext = kek.unwrap(&wrapped_dek, aad.as_bytes()).await?;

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
}

fn dek_wrap_aad(key_uid: Uuid) -> String {
    format!("centaur-dek:v1:{key_uid}")
}

fn encrypt_v2(
    key: &[u8; 32],
    dek_id: i64,
    plaintext: &str,
    ctx: EncryptContext,
) -> Result<String, CryptoError> {
    let nonce = Nonce::<U12>::try_generate()
        .map_err(|_| CryptoError::Crypto("random IV generation failed".to_owned()))?;
    let aad = ctx.v2_aad(dek_id);
    let mut ciphertext = Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::Crypto("invalid DEK".to_owned()))?
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Crypto("v2 encryption failed".to_owned()))?;
    let tag = ciphertext.split_off(ciphertext.len() - 16);
    Ok(json!({
        "v": 2,
        "dek": dek_id,
        "iv": STANDARD.encode(nonce),
        "at": STANDARD.encode(tag),
        "p": STANDARD.encode(ciphertext),
    })
    .to_string())
}

fn decrypt_v2(key: &[u8; 32], encoded: &str, ctx: EncryptContext) -> Result<String, CryptoError> {
    let env: V2Envelope = serde_json::from_str(encoded)
        .map_err(|_| CryptoError::InvalidEnvelope("malformed v2 envelope".to_owned()))?;
    if env.v != 2 {
        return Err(CryptoError::UnsupportedVersion(env.v));
    }
    let ciphertext = STANDARD
        .decode(&env.p)
        .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 payload base64".to_owned()))?;
    let iv = STANDARD
        .decode(&env.iv)
        .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 IV base64".to_owned()))?;
    let tag = STANDARD
        .decode(&env.at)
        .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 tag base64".to_owned()))?;
    if iv.len() != 12 || tag.len() != 16 {
        return Err(CryptoError::InvalidEnvelope(
            "invalid v2 IV or tag length".to_owned(),
        ));
    }
    let nonce = <&Nonce<U12>>::try_from(iv.as_slice())
        .map_err(|_| CryptoError::InvalidEnvelope("invalid v2 nonce".to_owned()))?;
    let mut ct_and_tag = ciphertext;
    ct_and_tag.extend_from_slice(&tag);
    let aad = ctx.v2_aad(env.dek);
    let plaintext = Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::Crypto("invalid DEK".to_owned()))?
        .decrypt(
            nonce,
            Payload {
                msg: &ct_and_tag,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Crypto("v2 authentication failed".to_owned()))?;
    String::from_utf8(plaintext)
        .map_err(|_| CryptoError::Crypto("v2 plaintext was not UTF-8".to_owned()))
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

async fn count_rows_for_dek(pool: &PgPool, dek_id: i64) -> Result<i64, CryptoError> {
    let pattern = format!("{{\"v\":2,\"dek\":{dek_id},%");
    let mut total = 0i64;
    for &table in EncryptContext::TABLES {
        let cols = EncryptContext::columns_for_table(table);
        let pred = cols
            .iter()
            .map(|c| format!("{} LIKE $1", c.column()))
            .collect::<Vec<_>>()
            .join(" OR ");
        let sql = format!("SELECT count(*) FROM public.{table} WHERE {pred}");
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&pattern)
            .fetch_one(pool)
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
    let legacy_pred = cols
        .iter()
        .map(|c| {
            let col = c.column();
            format!("({col} IS NOT NULL AND {col} <> '' AND {col} NOT LIKE '{{\"v\":%')")
        })
        .collect::<Vec<_>>()
        .join(" OR ");
    let legacy_sql = format!("SELECT count(*) FROM public.{table} WHERE {legacy_pred}");
    let legacy_rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(legacy_sql))
        .fetch_one(pool)
        .await?;

    let (active_v2_rows, non_active_v2_rows) = match active_dek_id {
        Some(active_id) => {
            let active_pattern = format!("{{\"v\":2,\"dek\":{active_id},%");
            let active_pred = cols
                .iter()
                .map(|c| format!("{} LIKE $1", c.column()))
                .collect::<Vec<_>>()
                .join(" OR ");
            let non_active_pred = cols
                .iter()
                .map(|c| {
                    let col = c.column();
                    format!("({col} LIKE '{{\"v\":2,%' AND {col} NOT LIKE $1)")
                })
                .collect::<Vec<_>>()
                .join(" OR ");
            let active_sql = format!("SELECT count(*) FROM public.{table} WHERE {active_pred}");
            let non_active_sql =
                format!("SELECT count(*) FROM public.{table} WHERE {non_active_pred}");
            let active: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(active_sql))
                .bind(&active_pattern)
                .fetch_one(pool)
                .await?;
            let non_active: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(non_active_sql))
                .bind(&active_pattern)
                .fetch_one(pool)
                .await?;
            (active, non_active)
        }
        None => {
            let any_v2_pred = cols
                .iter()
                .map(|c| format!("{} LIKE '{{\"v\":2,%'", c.column()))
                .collect::<Vec<_>>()
                .join(" OR ");
            let any_v2_sql = format!("SELECT count(*) FROM public.{table} WHERE {any_v2_pred}");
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
    fn v2_round_trip_and_aad_binding() {
        let key = [42u8; 32];
        let encoded = encrypt_v2(&key, 7, "super-secret", EncryptContext::BotsSlackBotToken)
            .expect("encrypt");
        assert_eq!(
            inspect_envelope(&encoded).unwrap(),
            EnvelopeKind::V2 { dek_id: 7 }
        );
        assert_eq!(
            decrypt_v2(&key, &encoded, EncryptContext::BotsSlackBotToken).unwrap(),
            "super-secret"
        );
        // Cross-column ciphertext substitution must fail AAD verification.
        assert!(decrypt_v2(&key, &encoded, EncryptContext::BotsSlackSigningSecret).is_err());
        assert!(decrypt_v2(&key, &encoded, EncryptContext::SecretSourcesSecret).is_err());
    }

    #[tokio::test]
    async fn legacy_only_round_trip() {
        let cipher = SecretCipher::legacy_only(
            "dev_ar_encryption_primary_key_0000000000000000",
            "dev_ar_encryption_key_derivation_salt_000000000",
        );
        assert_eq!(cipher.mode(), EncryptionMode::LocalEnv);
        let ct = cipher
            .encrypt("my-token", EncryptContext::SecretSourcesSecret)
            .await
            .unwrap();
        assert_eq!(
            inspect_envelope(&ct).unwrap(),
            EnvelopeKind::LegacyActiveRecord
        );
        assert_eq!(
            cipher
                .decrypt(&ct, EncryptContext::SecretSourcesSecret)
                .await
                .unwrap(),
            "my-token"
        );
    }

    #[tokio::test]
    async fn memory_kek_wrap_unwrap_and_version_rotation() {
        let kek = MemoryKekProvider::new("projects/p/locations/us/keyRings/r/cryptoKeys/k");
        let dek = [7u8; 32];
        let wrapped_v1 = kek.wrap(&dek, b"aad-1").await.unwrap();
        assert!(
            wrapped_v1
                .kek_version_name
                .ends_with("/cryptoKeyVersions/1")
        );
        assert_eq!(
            *kek.unwrap(&wrapped_v1.ciphertext, b"aad-1").await.unwrap(),
            dek
        );
        assert!(
            kek.unwrap(&wrapped_v1.ciphertext, b"wrong-aad")
                .await
                .is_err()
        );

        let v2_name = kek.rotate_version().await;
        assert!(v2_name.ends_with("/cryptoKeyVersions/2"));
        assert_eq!(
            kek.primary_key_version().await.unwrap().as_deref(),
            Some(v2_name.as_str())
        );
        // Old ciphertext still unwraps after KEK rotation.
        assert_eq!(
            *kek.unwrap(&wrapped_v1.ciphertext, b"aad-1").await.unwrap(),
            dek
        );
        let wrapped_v2 = kek.wrap(&dek, b"aad-1").await.unwrap();
        assert_eq!(wrapped_v2.kek_version_name, v2_name);
        assert_eq!(
            *kek.unwrap(&wrapped_v2.ciphertext, b"aad-1").await.unwrap(),
            dek
        );
    }
}
