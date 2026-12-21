//! Console's database column encryption.
//!
//! Several Console attributes are encrypted at rest (`secret_sources.secret`,
//! `oauth_apps.client_secret`, `broker_credentials.*`, `bots.slack_*`).
//!
//! When `api-rs` starts up, it initializes the global [`SecretCipher`] via
//! [`init_global_cipher`] (using Cloud KMS/HSM when `CENTAUR_KMS_KEY_NAME` is
//! set, with optional legacy Active Record fallback). Tests and local callers
//! that do not call `init_global_cipher` fall back lazily to legacy env vars
//! (`CENTAUR_CONSOLE_AR_ENCRYPTION_*`).

use std::sync::{Arc, OnceLock};

use centaur_crypto::{EncryptContext, SecretCipher};

use crate::{Error, Result};

static GLOBAL_CIPHER: OnceLock<Arc<SecretCipher>> = OnceLock::new();
static LEGACY_FALLBACK: OnceLock<std::result::Result<Arc<SecretCipher>, String>> = OnceLock::new();

/// Installs the process-wide [`SecretCipher`] built by `api-rs` at startup.
pub fn init_global_cipher(cipher: Arc<SecretCipher>) {
    let _ = GLOBAL_CIPHER.set(cipher);
}

/// The configured legacy key material, from the Console service environment.
pub fn keys() -> Result<(String, String)> {
    let primary_key = std::env::var("CENTAUR_CONSOLE_AR_ENCRYPTION_PRIMARY_KEY").ok();
    let salt = std::env::var("CENTAUR_CONSOLE_AR_ENCRYPTION_KEY_DERIVATION_SALT").ok();
    match (primary_key, salt) {
        (Some(primary_key), Some(salt)) if !primary_key.is_empty() && !salt.is_empty() => {
            Ok((primary_key, salt))
        }
        _ => Err(Error::InvalidData(
            "CENTAUR_KMS_KEY_NAME or CENTAUR_CONSOLE_AR_ENCRYPTION_PRIMARY_KEY and \
             CENTAUR_CONSOLE_AR_ENCRYPTION_KEY_DERIVATION_SALT must be set to read or \
             write Console secret values"
                .to_owned(),
        )),
    }
}

/// Returns the active [`SecretCipher`], preferring the startup-initialized
/// cipher (KMS or local) and falling back to legacy env vars in tests.
pub fn global_cipher() -> Result<Arc<SecretCipher>> {
    if let Some(cipher) = GLOBAL_CIPHER.get() {
        return Ok(Arc::clone(cipher));
    }
    LEGACY_FALLBACK
        .get_or_init(|| {
            let (primary_key, salt) = keys().map_err(|error| error.to_string())?;
            Ok(Arc::new(SecretCipher::legacy_only(&primary_key, &salt)))
        })
        .as_ref()
        .map(Arc::clone)
        .map_err(|message| Error::InvalidData(message.clone()))
}

pub async fn encrypt(plaintext: &str, ctx: EncryptContext) -> Result<String> {
    let cipher = global_cipher()?;
    Ok(cipher.encrypt(plaintext, ctx).await?)
}

pub async fn decrypt(ciphertext: &str, ctx: EncryptContext) -> Result<String> {
    let cipher = global_cipher()?;
    Ok(cipher.decrypt(ciphertext, ctx).await?)
}
