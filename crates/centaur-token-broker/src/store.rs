//! Reads and writes Console's `broker_credentials`.

use std::time::Duration;

use centaur_crypto::{EncryptContext, PinnedDek, SecretCipher};
use chrono::NaiveDateTime;
use serde_json::Value;
use sqlx::{PgConnection, PgPool, Row, postgres::PgRow, types::Json};
use uuid::Uuid;

use crate::{
    client::MAX_REQUEST_TIMEOUT, grants::Credential, identifiers::oid, schedule::Schedule,
};

pub(crate) type Error = Box<dyn std::error::Error + Send + Sync>;

/// Refreshable credentials with `$1` as the current time: live credentials that
/// are due and have what their grant needs to refresh.
const REFRESHABLE: &str = "broker_credentials.dead = FALSE \
     AND ((broker_credentials.\"grant\" = 'refresh_token' \
           AND (broker_credentials.last_refresh IS NULL OR broker_credentials.refresh_token IS NOT NULL)) \
          OR broker_credentials.\"grant\" IN ('client_credentials', 'password', 'preqin', 'github_app', 'gcp_workload_identity')) \
     AND (broker_credentials.next_attempt_at IS NULL OR broker_credentials.next_attempt_at <= $1)";

pub(crate) async fn due_credential_ids(
    pool: &PgPool,
    now: NaiveDateTime,
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT id FROM broker_credentials WHERE {REFRESHABLE} \
         ORDER BY next_attempt_at NULLS FIRST, id"
    )))
    .bind(now)
    .fetch_all(pool)
    .await
}

pub(crate) struct CredentialCounts {
    pub provider: Option<String>,
    pub token_endpoint: String,
    pub dead: i64,
    pub backing_off: i64,
}

/// Dead credentials, and live ones whose last refresh failed, by OAuth app
/// provider and token endpoint.
pub(crate) async fn credential_counts(pool: &PgPool) -> Result<Vec<CredentialCounts>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT oauth_apps.provider, broker_credentials.token_endpoint, \
                count(*) FILTER (WHERE broker_credentials.dead) AS dead, \
                count(*) FILTER (WHERE NOT broker_credentials.dead \
                                 AND broker_credentials.failure_count > 0) AS backing_off \
         FROM broker_credentials \
         LEFT JOIN oauth_apps ON oauth_apps.id = broker_credentials.oauth_app_id \
         GROUP BY 1, 2",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(CredentialCounts {
                provider: row.try_get("provider")?,
                token_endpoint: row.try_get("token_endpoint")?,
                dead: row.try_get("dead")?,
                backing_off: row.try_get("backing_off")?,
            })
        })
        .collect()
}

pub(crate) struct DueCredential {
    pub credential: Credential,
    pub schedule: Schedule,
    pub failure_count: i32,
    pub secret_uid: Uuid,
    pub encryption_dek_id: Option<i64>,
    pub has_oauth_app: bool,
    pub raw_token_endpoint_headers: Option<String>,
}

/// Locks a credential that is still due, skipping it when another refresh or
/// a Console edit holds its row. The lock is the single-writer guarantee: a
/// refresh token is never used by two refreshes at once.
pub(crate) async fn lock_due_credential(
    connection: &mut PgConnection,
    encryption: &SecretCipher,
    id: i64,
    now: NaiveDateTime,
) -> Result<Option<DueCredential>, Error> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT broker_credentials.\"grant\", broker_credentials.token_endpoint, \
                broker_credentials.secret_uid, broker_credentials.encryption_dek_id, \
                broker_credentials.client_id, broker_credentials.client_secret, \
                broker_credentials.refresh_token, broker_credentials.username, \
                broker_credentials.password, broker_credentials.api_key, \
                broker_credentials.private_key, \
                broker_credentials.token_endpoint_headers, broker_credentials.scopes, \
                broker_credentials.refresh_timeout_seconds, broker_credentials.failure_count, \
                broker_credentials.early_refresh_slack_seconds, \
                broker_credentials.early_refresh_fraction, \
                broker_credentials.max_refresh_interval_seconds, \
                oauth_apps.id IS NOT NULL AS has_oauth_app, oauth_apps.provider, \
                oauth_apps.client_id AS oauth_app_client_id, \
                oauth_apps.client_secret AS oauth_app_client_secret, \
                oauth_apps.secret_uid AS oauth_app_secret_uid, \
                oauth_apps.provider_config ->> 'resource' AS resource \
         FROM broker_credentials \
         LEFT JOIN oauth_apps ON oauth_apps.id = broker_credentials.oauth_app_id \
         WHERE broker_credentials.id = $2 AND {REFRESHABLE} \
         FOR NO KEY UPDATE OF broker_credentials SKIP LOCKED"
    )))
    .bind(now)
    .bind(id)
    .fetch_optional(connection)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let secret_uid: Uuid = row.try_get("secret_uid")?;
    let encryption_dek_id: Option<i64> = row.try_get("encryption_dek_id")?;
    let has_oauth_app: bool = row.try_get("has_oauth_app")?;
    // Flow-minted credentials use their app's client, so rotating the app's
    // secret applies to every credential it minted.
    let (client_id, client_secret) = if has_oauth_app {
        let app_uid: Uuid = row.try_get("oauth_app_secret_uid")?;
        (
            row.try_get("oauth_app_client_id")?,
            decrypt_col(
                &row,
                encryption,
                "oauth_app_client_secret",
                EncryptContext::OauthAppsClientSecret,
                app_uid,
            )
            .await?,
        )
    } else {
        (
            row.try_get("client_id")?,
            decrypt_col(
                &row,
                encryption,
                "client_secret",
                EncryptContext::BrokerCredentialsClientSecret,
                secret_uid,
            )
            .await?,
        )
    };
    let raw_token_endpoint_headers = decrypt_col(
        &row,
        encryption,
        "token_endpoint_headers",
        EncryptContext::BrokerCredentialsTokenEndpointHeaders,
        secret_uid,
    )
    .await?;
    let refresh_timeout_seconds: i32 = row.try_get("refresh_timeout_seconds")?;
    Ok(Some(DueCredential {
        credential: Credential {
            oid: oid("bcr", id),
            grant: row.try_get("grant")?,
            token_endpoint: row.try_get("token_endpoint")?,
            provider: row.try_get("provider")?,
            client_id,
            client_secret,
            refresh_token: decrypt_col(
                &row,
                encryption,
                "refresh_token",
                EncryptContext::BrokerCredentialsRefreshToken,
                secret_uid,
            )
            .await?,
            username: decrypt_col(
                &row,
                encryption,
                "username",
                EncryptContext::BrokerCredentialsUsername,
                secret_uid,
            )
            .await?,
            password: decrypt_col(
                &row,
                encryption,
                "password",
                EncryptContext::BrokerCredentialsPassword,
                secret_uid,
            )
            .await?,
            api_key: decrypt_col(
                &row,
                encryption,
                "api_key",
                EncryptContext::BrokerCredentialsApiKey,
                secret_uid,
            )
            .await?,
            private_key: decrypt_col(
                &row,
                encryption,
                "private_key",
                EncryptContext::BrokerCredentialsPrivateKey,
                secret_uid,
            )
            .await?,
            token_endpoint_headers: headers(raw_token_endpoint_headers.clone())?,
            scopes: row.try_get::<Json<Vec<String>>, _>("scopes")?.0,
            resource: row.try_get("resource")?,
            timeout: Duration::from_secs(refresh_timeout_seconds.max(1) as u64)
                .min(MAX_REQUEST_TIMEOUT),
        },
        schedule: schedule(&row)?,
        failure_count: row.try_get("failure_count")?,
        secret_uid,
        encryption_dek_id,
        has_oauth_app,
        raw_token_endpoint_headers,
    }))
}

async fn decrypt_col(
    row: &PgRow,
    encryption: &SecretCipher,
    column: &str,
    ctx: EncryptContext,
    secret_uid: Uuid,
) -> Result<Option<String>, Error> {
    let Some(value) = row
        .try_get::<Option<String>, _>(column)?
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    encryption
        .decrypt_for_row(&value, ctx, secret_uid)
        .await
        .map(Some)
        .map_err(|error| format!("decrypting {column}: {error}").into())
}

fn schedule(row: &PgRow) -> Result<Schedule, sqlx::Error> {
    Ok(Schedule {
        early_refresh_slack_seconds: row.try_get("early_refresh_slack_seconds")?,
        early_refresh_fraction: row.try_get("early_refresh_fraction")?,
        max_refresh_interval_seconds: row.try_get("max_refresh_interval_seconds")?,
    })
}

/// `token_endpoint_headers` is a JSON object of header names to values.
fn headers(json: Option<String>) -> Result<Vec<(String, String)>, Error> {
    let invalid = || "token_endpoint_headers is not an object of strings".into();
    match json.map(|json| serde_json::from_str(&json)).transpose() {
        Ok(None | Some(Value::Null)) => Ok(Vec::new()),
        Ok(Some(Value::Object(headers))) => headers
            .into_iter()
            .map(|(name, value)| match value {
                Value::String(value) => Ok((name, value)),
                _ => Err(invalid()),
            })
            .collect(),
        _ => Err(invalid()),
    }
}

pub(crate) enum RefreshTokenChange {
    Keep,
    Replace(String),
    Clear,
}

pub(crate) struct Refreshed<'a> {
    pub access_token: &'a str,
    pub refresh_token: RefreshTokenChange,
    pub expires_at: NaiveDateTime,
    pub next_attempt_at: NaiveDateTime,
}

pub(crate) async fn record_refresh(
    connection: &mut PgConnection,
    pinned: &PinnedDek,
    id: i64,
    due: &DueCredential,
    now: NaiveDateTime,
    refreshed: Refreshed<'_>,
) -> Result<(), Error> {
    let uid = due.secret_uid;
    let reencrypt_row = due.encryption_dek_id != pinned.dek_id();

    let access_token = pinned.encrypt(
        refreshed.access_token,
        EncryptContext::BrokerCredentialsAccessToken,
        uid,
    )?;
    let (change_refresh_token, refresh_token) = match &refreshed.refresh_token {
        RefreshTokenChange::Keep if reencrypt_row => (
            true,
            due.credential
                .refresh_token
                .as_deref()
                .map(|t| pinned.encrypt(t, EncryptContext::BrokerCredentialsRefreshToken, uid))
                .transpose()?,
        ),
        RefreshTokenChange::Keep => (false, None),
        RefreshTokenChange::Replace(token) => (
            true,
            Some(pinned.encrypt(token, EncryptContext::BrokerCredentialsRefreshToken, uid)?),
        ),
        RefreshTokenChange::Clear => (true, None),
    };

    if reencrypt_row {
        let client_secret = if due.has_oauth_app {
            None
        } else {
            due.credential
                .client_secret
                .as_deref()
                .map(|v| pinned.encrypt(v, EncryptContext::BrokerCredentialsClientSecret, uid))
                .transpose()?
        };
        let username = due
            .credential
            .username
            .as_deref()
            .map(|v| pinned.encrypt(v, EncryptContext::BrokerCredentialsUsername, uid))
            .transpose()?;
        let password = due
            .credential
            .password
            .as_deref()
            .map(|v| pinned.encrypt(v, EncryptContext::BrokerCredentialsPassword, uid))
            .transpose()?;
        let api_key = due
            .credential
            .api_key
            .as_deref()
            .map(|v| pinned.encrypt(v, EncryptContext::BrokerCredentialsApiKey, uid))
            .transpose()?;
        let private_key = due
            .credential
            .private_key
            .as_deref()
            .map(|v| pinned.encrypt(v, EncryptContext::BrokerCredentialsPrivateKey, uid))
            .transpose()?;
        let token_endpoint_headers = due
            .raw_token_endpoint_headers
            .as_deref()
            .map(|v| {
                pinned.encrypt(
                    v,
                    EncryptContext::BrokerCredentialsTokenEndpointHeaders,
                    uid,
                )
            })
            .transpose()?;

        sqlx::query(
            "UPDATE broker_credentials \
             SET access_token = $2, expires_at = $3, last_refresh = $4, updated_at = $4, \
                 next_attempt_at = $5, failure_count = 0, dead = FALSE, dead_reason = NULL, \
                 refresh_token = CASE WHEN $6 THEN $7 ELSE refresh_token END, \
                 encryption_dek_id = $8, \
                 client_secret = CASE WHEN $9 THEN client_secret ELSE $10 END, \
                 username = $11, password = $12, api_key = $13, private_key = $14, \
                 token_endpoint_headers = $15 \
             WHERE id = $1",
        )
        .bind(id)
        .bind(access_token)
        .bind(refreshed.expires_at)
        .bind(now)
        .bind(refreshed.next_attempt_at)
        .bind(change_refresh_token)
        .bind(refresh_token)
        .bind(pinned.dek_id())
        .bind(due.has_oauth_app)
        .bind(client_secret)
        .bind(username)
        .bind(password)
        .bind(api_key)
        .bind(private_key)
        .bind(token_endpoint_headers)
        .execute(&mut *connection)
        .await?;
    } else {
        sqlx::query(
            "UPDATE broker_credentials \
             SET access_token = $2, expires_at = $3, last_refresh = $4, updated_at = $4, \
                 next_attempt_at = $5, failure_count = 0, dead = FALSE, dead_reason = NULL, \
                 refresh_token = CASE WHEN $6 THEN $7 ELSE refresh_token END \
             WHERE id = $1",
        )
        .bind(id)
        .bind(access_token)
        .bind(refreshed.expires_at)
        .bind(now)
        .bind(refreshed.next_attempt_at)
        .bind(change_refresh_token)
        .bind(refresh_token)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

pub(crate) async fn record_retry(
    connection: &mut PgConnection,
    id: i64,
    now: NaiveDateTime,
    failure_count: i32,
    next_attempt_at: NaiveDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE broker_credentials \
         SET failure_count = $2, next_attempt_at = $3, updated_at = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(failure_count)
    .bind(next_attempt_at)
    .bind(now)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn record_dead(
    connection: &mut PgConnection,
    id: i64,
    now: NaiveDateTime,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE broker_credentials \
         SET dead = TRUE, dead_reason = $2, access_token = NULL, expires_at = NULL, \
             updated_at = $3 \
         WHERE id = $1",
    )
    .bind(id)
    .bind(reason)
    .bind(now)
    .execute(&mut *connection)
    .await?;
    Ok(())
}
