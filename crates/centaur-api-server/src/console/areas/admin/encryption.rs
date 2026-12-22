//! Console Admin: Database Encryption (Cloud KMS / Cloud HSM & local KEK
//! envelope encryption, DEK rotation, KEK re-wrap, and Absurd-backed online
//! backfill).

use std::{sync::Arc, time::Duration};

use absurd::{Client, ClientOptions, CreateQueueOptions, SpawnOptions, Worker, WorkerOptions};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use centaur_console_db::ConsoleUser;
use centaur_crypto::{CryptoError, EncryptContext, EncryptionMode, EncryptionStatus, SecretCipher};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use tracing::{info, warn};

use crate::{
    AppState,
    console::{
        guard::GuardedRoutes,
        http::{ConsoleError, json_data},
    },
};

pub(crate) const ENCRYPTION_QUEUE: &str = "console_encryption";
const BACKFILL_TASK: &str = "encryption.backfill";
const KEK_REWRAP_TASK: &str = "encryption.kek_rewrap";
const BACKFILL_BATCH_SIZE: i64 = 100;
const BACKFILL_BATCH_DELAY: Duration = Duration::from_millis(100);
const DAILY_REWRAP_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackfillParams {
    target_dek_id: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackfillSummary {
    target_dek_id: i64,
    total_scanned: u64,
    total_reencrypted: u64,
    total_skipped_errors: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackfillTaskView {
    task_id: String,
    state: String,
    target_dek_id: Option<i64>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
struct EncryptionOverview {
    #[serde(flatten)]
    status: EncryptionStatus,
    backfill_task: Option<BackfillTaskView>,
}

/// Routes under `/api/v1/console` (admin-only).
pub(super) fn console(routes: GuardedRoutes) -> GuardedRoutes {
    routes
        .console_admin("/encryption", get(show))
        .console_admin("/encryption/deks/rotate", post(rotate_dek))
        .console_admin("/encryption/deks/rewrap", post(rewrap_deks))
        .console_admin("/encryption/deks/{id}/retire", post(retire_dek))
        .console_admin("/encryption/backfill", post(start_backfill))
        .console_admin(
            "/encryption/backfill/{task_id}/cancel",
            post(cancel_backfill),
        )
}

/// Running Absurd client + worker handle for the `console_encryption` queue.
#[derive(Clone)]
pub struct ConsoleEncryptionRuntime {
    pub(crate) client: Arc<Client>,
    _worker: Arc<Worker>,
}

/// Starts the Absurd worker on `absurd_pool` for `console_encryption` tasks
/// (`encryption.backfill` and `encryption.kek_rewrap`).
pub(crate) async fn start_encryption_worker(
    absurd_pool: PgPool,
    cipher: Arc<SecretCipher>,
) -> Result<ConsoleEncryptionRuntime, absurd::Error> {
    let absurd = Arc::new(Client::from_pool_with_options(
        absurd_pool,
        ClientOptions {
            queue_name: ENCRYPTION_QUEUE.to_owned(),
            ..Default::default()
        },
    )?);
    absurd
        .create_queue(Some(ENCRYPTION_QUEUE), CreateQueueOptions::default())
        .await?;

    let backfill_cipher = Arc::clone(&cipher);
    absurd.register_task(BACKFILL_TASK, move |params: BackfillParams, ctx| {
        let cipher = Arc::clone(&backfill_cipher);
        async move { run_backfill_task(cipher, params, ctx).await }
    })?;

    let rewrap_cipher = Arc::clone(&cipher);
    absurd.register_task(KEK_REWRAP_TASK, move |_params: serde_json::Value, _ctx| {
        let cipher = Arc::clone(&rewrap_cipher);
        async move {
            let summary = cipher
                .rewrap_deks()
                .await
                .map_err(|error| absurd::Error::TaskFailed(Box::new(error)))?;
            info!(
                checked = summary.checked,
                rewrapped = summary.rewrapped,
                "completed scheduled KEK re-wrap check"
            );
            Ok(serde_json::to_value(summary)?)
        }
    })?;

    let worker = Arc::new(absurd.start_worker(WorkerOptions {
        worker_id: Some("centaur-api-rs-console-encryption-worker".to_owned()),
        concurrency: 1,
        fatal_on_lease_timeout: false,
        on_error: Some(Arc::new(|error| {
            warn!(%error, queue = ENCRYPTION_QUEUE, "console encryption absurd worker error");
        })),
        ..WorkerOptions::default()
    }));

    if cipher.mode() == EncryptionMode::Kms {
        let scheduler_client = Arc::clone(&absurd);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(DAILY_REWRAP_INTERVAL);
            // Skip immediate first tick at boot so startup stays quiet.
            interval.tick().await;
            loop {
                interval.tick().await;
                let date_key = format!("kek-rewrap-{}", Utc::now().format("%Y-%m-%d"));
                if let Err(error) = scheduler_client
                    .spawn(
                        KEK_REWRAP_TASK,
                        serde_json::json!({}),
                        SpawnOptions {
                            queue: Some(ENCRYPTION_QUEUE.to_owned()),
                            max_attempts: Some(3),
                            idempotency_key: Some(date_key),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    warn!(%error, "failed to enqueue daily KEK re-wrap task");
                }
            }
        });
    }

    info!(
        queue = ENCRYPTION_QUEUE,
        "started console encryption absurd worker"
    );
    Ok(ConsoleEncryptionRuntime {
        client: absurd,
        _worker: worker,
    })
}

async fn run_backfill_task(
    cipher: Arc<SecretCipher>,
    params: BackfillParams,
    ctx: absurd::TaskContext,
) -> absurd::Result<BackfillSummary> {
    let mut total_scanned = 0u64;
    let mut total_reencrypted = 0u64;
    let mut total_skipped_errors = 0u64;

    for &table in EncryptContext::TABLES {
        let mut batch_index = 0u64;
        loop {
            let step_name = format!("{table}:{batch_index}");
            let step_cipher = Arc::clone(&cipher);
            let target_dek_id = params.target_dek_id;
            let result = ctx
                .step(&step_name, move || {
                    let cipher = Arc::clone(&step_cipher);
                    async move {
                        cipher
                            .backfill_batch(target_dek_id, table, BACKFILL_BATCH_SIZE)
                            .await
                            .map_err(|error| absurd::Error::TaskFailed(Box::new(error)))
                    }
                })
                .await?;

            total_scanned += result.scanned;
            total_reencrypted += result.reencrypted;
            total_skipped_errors += result.skipped_errors;
            batch_index += 1;

            if result.done {
                break;
            }
            tokio::time::sleep(BACKFILL_BATCH_DELAY).await;
        }
    }

    info!(
        target_dek_id = params.target_dek_id,
        total_scanned,
        total_reencrypted,
        total_skipped_errors,
        "completed encryption backfill task"
    );

    Ok(BackfillSummary {
        target_dek_id: params.target_dek_id,
        total_scanned,
        total_reencrypted,
        total_skipped_errors,
    })
}

fn cipher() -> Result<Arc<SecretCipher>, ConsoleError> {
    centaur_console_db::areas::encryption::global_cipher()
        .map_err(|error| ConsoleError::new(StatusCode::SERVICE_UNAVAILABLE, error.to_string()))
}

fn map_crypto_error(error: CryptoError) -> ConsoleError {
    match error {
        CryptoError::KmsNotConfigured | CryptoError::NotConfigured => {
            ConsoleError::new(StatusCode::BAD_REQUEST, error.to_string())
        }
        CryptoError::DekNotFound(_) => ConsoleError::not_found(error.to_string()),
        CryptoError::DekStillInUse { .. }
        | CryptoError::DekGracePeriodActive { .. }
        | CryptoError::NoActiveDek
        | CryptoError::TargetDekNoLongerActive(_) => {
            ConsoleError::new(StatusCode::CONFLICT, error.to_string())
        }
        other => ConsoleError::internal(other),
    }
}

async fn latest_backfill_task(pool: &PgPool) -> Result<Option<BackfillTaskView>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT t.task_id::text AS task_id, \
                t.state, \
                (t.params->>'target_dek_id')::bigint AS target_dek_id, \
                t.enqueue_at AS created_at, \
                greatest(t.enqueue_at, coalesce(r.available_at, t.enqueue_at)) AS updated_at \
         FROM absurd.t_console_encryption t \
         LEFT JOIN absurd.r_console_encryption r ON r.run_id = t.last_attempt_run \
         WHERE t.task_name = $1 \
         ORDER BY t.enqueue_at DESC \
         LIMIT 1",
    )
    .bind(BACKFILL_TASK)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    Ok(Some(BackfillTaskView {
        task_id: row.try_get("task_id")?,
        state: row.try_get("state")?,
        target_dek_id: row.try_get("target_dek_id")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    }))
}

async fn show(State(state): State<AppState>, _user: ConsoleUser) -> Result<Response, ConsoleError> {
    let cipher = cipher()?;
    let status = cipher.status().await.map_err(map_crypto_error)?;
    let backfill_task = match state.db_pool() {
        Some(pool) => latest_backfill_task(&pool).await.ok().flatten(),
        None => None,
    };
    Ok(json_data(EncryptionOverview {
        status,
        backfill_task,
    }))
}

async fn rotate_dek(
    State(state): State<AppState>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    // Reject rotation while a backfill is open to avoid mid-flight churn.
    if let Some(pool) = state.db_pool()
        && let Ok(Some(existing)) = latest_backfill_task(&pool).await
        && matches!(existing.state.as_str(), "pending" | "running" | "sleeping")
    {
        return Err(ConsoleError::new(
            StatusCode::CONFLICT,
            format!(
                "cannot rotate DEK while backfill task {} is {}",
                existing.task_id, existing.state
            ),
        ));
    }

    let cipher = cipher()?;
    let dek = cipher
        .rotate_dek(Some(user.id))
        .await
        .map_err(map_crypto_error)?;
    info!(
        dek_id = dek.id,
        user_id = user.id,
        user_email = %user.email,
        kek_version = %dek.kek_version_name,
        "admin rotated console DEK"
    );
    Ok((StatusCode::CREATED, json_data(dek)).into_response())
}

async fn rewrap_deks(
    State(_state): State<AppState>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let cipher = cipher()?;
    let summary = cipher.rewrap_deks().await.map_err(map_crypto_error)?;
    info!(
        user_id = user.id,
        user_email = %user.email,
        checked = summary.checked,
        rewrapped = summary.rewrapped,
        "admin re-wrapped console DEKs"
    );
    Ok(json_data(summary))
}

async fn retire_dek(
    State(_state): State<AppState>,
    user: ConsoleUser,
    Path(id): Path<i64>,
) -> Result<Response, ConsoleError> {
    let cipher = cipher()?;
    let dek = cipher.retire_dek(id).await.map_err(map_crypto_error)?;
    info!(
        dek_id = dek.id,
        user_id = user.id,
        user_email = %user.email,
        "admin retired console DEK"
    );
    Ok(json_data(dek))
}

async fn start_backfill(
    State(state): State<AppState>,
    user: ConsoleUser,
) -> Result<Response, ConsoleError> {
    let cipher = cipher()?;
    let target_dek_id = cipher
        .active_dek_id_uncached()
        .await
        .map_err(map_crypto_error)?
        .ok_or_else(|| {
            ConsoleError::new(
                StatusCode::CONFLICT,
                "no active DEK exists; mint an initial DEK first",
            )
        })?;

    let absurd = state.encryption_absurd().ok_or_else(|| {
        ConsoleError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "encryption backfill worker is not ready",
        )
    })?;

    let pool = state.db_pool().ok_or_else(|| {
        ConsoleError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "database pool is not ready",
        )
    })?;

    if let Some(existing) = latest_backfill_task(&pool)
        .await
        .map_err(ConsoleError::internal)?
        && matches!(existing.state.as_str(), "pending" | "running" | "sleeping")
    {
        return Err(ConsoleError::new(
            StatusCode::CONFLICT,
            format!(
                "backfill task {} is already {}",
                existing.task_id, existing.state
            ),
        ));
    }

    // Coarse 1-minute idempotency window prevents accidental double-click races.
    let minute_bucket = Utc::now().timestamp() / 60;
    let idempotency_key = format!("backfill-dek-{target_dek_id}-{minute_bucket}");
    let spawned = absurd
        .client
        .spawn(
            BACKFILL_TASK,
            BackfillParams { target_dek_id },
            SpawnOptions {
                queue: Some(ENCRYPTION_QUEUE.to_owned()),
                max_attempts: Some(3),
                idempotency_key: Some(idempotency_key),
                ..Default::default()
            },
        )
        .await
        .map_err(ConsoleError::internal)?;

    info!(
        task_id = %spawned.task_id,
        target_dek_id,
        user_id = user.id,
        user_email = %user.email,
        "admin started encryption backfill task"
    );

    Ok((
        StatusCode::ACCEPTED,
        json_data(serde_json::json!({
            "task_id": spawned.task_id,
            "target_dek_id": target_dek_id,
        })),
    )
        .into_response())
}

async fn cancel_backfill(
    State(state): State<AppState>,
    user: ConsoleUser,
    Path(task_id): Path<String>,
) -> Result<Response, ConsoleError> {
    let absurd = state.encryption_absurd().ok_or_else(|| {
        ConsoleError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "encryption backfill worker is not ready",
        )
    })?;
    let pool = state.db_pool().ok_or_else(|| {
        ConsoleError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "database pool is not ready",
        )
    })?;

    // Only allow cancelling encryption backfill tasks, not arbitrary queue tasks.
    let exists: Option<bool> = sqlx::query_scalar(
        "SELECT true FROM absurd.t_console_encryption \
         WHERE task_id::text = $1 AND task_name = $2",
    )
    .bind(&task_id)
    .bind(BACKFILL_TASK)
    .fetch_optional(&pool)
    .await
    .map_err(ConsoleError::internal)?;

    if exists.is_none() {
        return Err(ConsoleError::not_found("Backfill task not found"));
    }

    absurd
        .client
        .cancel_task(&task_id, Some(ENCRYPTION_QUEUE))
        .await
        .map_err(ConsoleError::internal)?;

    info!(
        task_id = %task_id,
        user_id = user.id,
        user_email = %user.email,
        "admin cancelled encryption backfill task"
    );
    Ok(json_data(serde_json::json!({
        "task_id": task_id,
        "cancelled": true,
    })))
}
