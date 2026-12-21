use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Generate, Payload, consts::U12},
};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::CryptoError;

const DEFAULT_KMS_API_BASE_URL: &str = "https://cloudkms.googleapis.com";
const DEFAULT_METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
const KMS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Output of wrapping a DEK with a KEK provider.
#[derive(Clone, Debug)]
pub struct WrappedDek {
    pub ciphertext: Vec<u8>,
    pub kek_version_name: String,
}

/// Pluggable Key Encryption Key (KEK) provider.
#[async_trait]
pub trait KekProvider: Send + Sync + std::fmt::Debug {
    /// Canonical KMS CryptoKey resource name (non-secret identifier).
    fn key_resource_name(&self) -> &str;

    /// Wraps a 32-byte plaintext DEK with the KEK.
    async fn wrap(&self, plaintext_dek: &[u8], aad: &[u8]) -> Result<WrappedDek, CryptoError>;

    /// Unwraps a wrapped DEK back into a 32-byte plaintext DEK.
    async fn unwrap(
        &self,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError>;

    /// Returns the current primary key version name if the provider supports it.
    async fn primary_key_version(&self) -> Result<Option<String>, CryptoError>;

    /// Verifies connectivity and IAM authorization to the KEK.
    async fn health_check(&self) -> Result<(), CryptoError>;
}

#[derive(Clone, Debug)]
struct CachedBearerToken {
    token: String,
    expires_at: Instant,
}

/// Google Cloud KMS / Cloud HSM KEK provider authenticating via GKE Workload
/// Identity (metadata server default service account token).
#[derive(Debug)]
pub struct GcpKmsKekProvider {
    client: reqwest::Client,
    key_resource_name: String,
    api_base_url: String,
    metadata_token_url: String,
    static_token: Option<String>,
    token_cache: RwLock<Option<CachedBearerToken>>,
}

#[derive(Deserialize)]
struct MetadataTokenResponse {
    access_token: String,
    expires_in: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KmsEncryptRequest {
    plaintext: String,
    additional_authenticated_data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KmsEncryptResponse {
    name: String,
    ciphertext: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KmsDecryptRequest {
    ciphertext: String,
    additional_authenticated_data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KmsDecryptResponse {
    plaintext: String,
}

#[derive(Deserialize)]
struct KmsCryptoKeyResponse {
    primary: Option<KmsCryptoKeyVersion>,
}

#[derive(Deserialize)]
struct KmsCryptoKeyVersion {
    name: String,
    state: String,
}

impl GcpKmsKekProvider {
    /// Creates a provider using GKE Workload Identity and production GCP endpoints.
    ///
    /// `key_resource_name` must be a Cloud KMS CryptoKey resource path such as
    /// `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`.
    pub fn new(key_resource_name: impl Into<String>) -> Result<Self, CryptoError> {
        let key_resource_name = key_resource_name
            .into()
            .trim()
            .trim_start_matches('/')
            .to_owned();
        if key_resource_name.is_empty() {
            return Err(CryptoError::Kms(
                "KMS key resource name must not be empty".to_owned(),
            ));
        }
        let api_base_url = std::env::var("CENTAUR_KMS_API_BASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_KMS_API_BASE_URL.to_owned());
        let metadata_token_url = std::env::var("CENTAUR_GCP_METADATA_TOKEN_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_METADATA_TOKEN_URL.to_owned());
        Self::with_endpoints(key_resource_name, api_base_url, metadata_token_url, None)
    }

    pub fn with_endpoints(
        key_resource_name: impl Into<String>,
        api_base_url: impl Into<String>,
        metadata_token_url: impl Into<String>,
        static_token: Option<String>,
    ) -> Result<Self, CryptoError> {
        let client = reqwest::Client::builder()
            .timeout(KMS_REQUEST_TIMEOUT)
            .build()
            .map_err(|error| CryptoError::Kms(format!("failed to build HTTP client: {error}")))?;
        Ok(Self {
            client,
            key_resource_name: key_resource_name
                .into()
                .trim()
                .trim_start_matches('/')
                .to_owned(),
            api_base_url: api_base_url.into().trim_end_matches('/').to_owned(),
            metadata_token_url: metadata_token_url.into(),
            static_token,
            token_cache: RwLock::new(None),
        })
    }

    async fn bearer_token(&self) -> Result<String, CryptoError> {
        if let Some(token) = &self.static_token {
            return Ok(token.clone());
        }
        let now = Instant::now();
        {
            let guard = self.token_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
            {
                return Ok(cached.token.clone());
            }
        }
        let response = self
            .client
            .get(&self.metadata_token_url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|error| CryptoError::Kms(format!("metadata token request failed: {error}")))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(CryptoError::Kms(format!(
                "metadata token request returned {status}: {body}"
            )));
        }
        let payload: MetadataTokenResponse = response.json().await.map_err(|error| {
            CryptoError::Kms(format!("invalid metadata token response: {error}"))
        })?;
        let ttl = Duration::from_secs(payload.expires_in).saturating_sub(TOKEN_REFRESH_MARGIN);
        let expires_at = Instant::now() + ttl;
        let token = payload.access_token;
        let mut guard = self.token_cache.write().await;
        *guard = Some(CachedBearerToken {
            token: token.clone(),
            expires_at,
        });
        Ok(token)
    }
}

#[async_trait]
impl KekProvider for GcpKmsKekProvider {
    fn key_resource_name(&self) -> &str {
        &self.key_resource_name
    }

    async fn wrap(&self, plaintext_dek: &[u8], aad: &[u8]) -> Result<WrappedDek, CryptoError> {
        let token = self.bearer_token().await?;
        let url = format!(
            "{}/v1/{}:encrypt",
            self.api_base_url, self.key_resource_name
        );
        let request = KmsEncryptRequest {
            plaintext: STANDARD.encode(plaintext_dek),
            additional_authenticated_data: STANDARD.encode(aad),
        };
        let response = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .json(&request)
            .send()
            .await
            .map_err(|error| CryptoError::Kms(format!("KMS encrypt request failed: {error}")))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(CryptoError::Kms(format!(
                "KMS encrypt returned {status}: {body}"
            )));
        }
        let parsed: KmsEncryptResponse = response
            .json()
            .await
            .map_err(|error| CryptoError::Kms(format!("invalid KMS encrypt response: {error}")))?;
        let ciphertext = STANDARD
            .decode(&parsed.ciphertext)
            .map_err(|error| CryptoError::Kms(format!("invalid KMS ciphertext base64: {error}")))?;
        Ok(WrappedDek {
            ciphertext,
            kek_version_name: parsed.name,
        })
    }

    async fn unwrap(
        &self,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let token = self.bearer_token().await?;
        let url = format!(
            "{}/v1/{}:decrypt",
            self.api_base_url, self.key_resource_name
        );
        let request = KmsDecryptRequest {
            ciphertext: STANDARD.encode(wrapped_dek),
            additional_authenticated_data: STANDARD.encode(aad),
        };
        let response = self
            .client
            .post(&url)
            .bearer_auth(&token)
            .json(&request)
            .send()
            .await
            .map_err(|error| CryptoError::Kms(format!("KMS decrypt request failed: {error}")))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(CryptoError::Kms(format!(
                "KMS decrypt returned {status}: {body}"
            )));
        }
        let parsed: KmsDecryptResponse = response
            .json()
            .await
            .map_err(|error| CryptoError::Kms(format!("invalid KMS decrypt response: {error}")))?;
        let plaintext = STANDARD
            .decode(&parsed.plaintext)
            .map_err(|error| CryptoError::Kms(format!("invalid KMS plaintext base64: {error}")))?;
        let key: [u8; 32] = plaintext
            .try_into()
            .map_err(|_| CryptoError::Kms("unwrapped DEK was not 32 bytes".to_owned()))?;
        Ok(Zeroizing::new(key))
    }

    async fn primary_key_version(&self) -> Result<Option<String>, CryptoError> {
        let token = self.bearer_token().await?;
        let url = format!("{}/v1/{}", self.api_base_url, self.key_resource_name);
        let response = self
            .client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|error| CryptoError::Kms(format!("KMS get key failed: {error}")))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(CryptoError::Kms(format!(
                "KMS get key returned {status}: {body}"
            )));
        }
        let parsed: KmsCryptoKeyResponse = response
            .json()
            .await
            .map_err(|error| CryptoError::Kms(format!("invalid KMS get key response: {error}")))?;
        Ok(parsed
            .primary
            .filter(|primary| primary.state == "ENABLED")
            .map(|primary| primary.name))
    }

    async fn health_check(&self) -> Result<(), CryptoError> {
        // Fetching the metadata token and key metadata validates Workload
        // Identity and KMS reachability without mutating state.
        let _ = self.primary_key_version().await?;
        Ok(())
    }
}

/// In-memory KEK provider for tests and local KMS simulation. Supports version
/// rotation so KEK re-wrap flows can be tested deterministically.
#[derive(Debug)]
pub struct MemoryKekProvider {
    key_resource_name: String,
    state: RwLock<MemoryKekState>,
}

#[derive(Debug)]
struct MemoryKekState {
    versions: Vec<Zeroizing<[u8; 32]>>,
}

impl MemoryKekProvider {
    pub fn new(key_resource_name: impl Into<String>) -> Arc<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS CSPRNG failed");
        Arc::new(Self {
            key_resource_name: key_resource_name.into(),
            state: RwLock::new(MemoryKekState {
                versions: vec![Zeroizing::new(key)],
            }),
        })
    }

    /// Simulates a Cloud KMS primary key version rotation.
    pub async fn rotate_version(&self) -> String {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS CSPRNG failed");
        let mut guard = self.state.write().await;
        guard.versions.push(Zeroizing::new(key));
        format!(
            "{}/cryptoKeyVersions/{}",
            self.key_resource_name,
            guard.versions.len()
        )
    }
}

#[async_trait]
impl KekProvider for MemoryKekProvider {
    fn key_resource_name(&self) -> &str {
        &self.key_resource_name
    }

    async fn wrap(&self, plaintext_dek: &[u8], aad: &[u8]) -> Result<WrappedDek, CryptoError> {
        let guard = self.state.read().await;
        let version_idx = guard.versions.len();
        let key = &guard.versions[version_idx - 1];
        let nonce = Nonce::<U12>::try_generate()
            .map_err(|_| CryptoError::Crypto("nonce generation failed".to_owned()))?;
        let cipher = Aes256Gcm::new_from_slice(&**key)
            .map_err(|_| CryptoError::Crypto("invalid KEK".to_owned()))?;
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext_dek,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Crypto("memory KEK wrap failed".to_owned()))?;
        // Format: [4-byte big-endian version_idx][12-byte nonce][ciphertext+tag]
        let mut out = Vec::with_capacity(4 + 12 + ct.len());
        out.extend_from_slice(&(version_idx as u32).to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(WrappedDek {
            ciphertext: out,
            kek_version_name: format!("{}/cryptoKeyVersions/{version_idx}", self.key_resource_name),
        })
    }

    async fn unwrap(
        &self,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if wrapped_dek.len() < 4 + 12 + 16 {
            return Err(CryptoError::Kms("wrapped DEK too short".to_owned()));
        }
        let version_idx = u32::from_be_bytes(wrapped_dek[..4].try_into().unwrap()) as usize;
        let nonce = <&Nonce<U12>>::try_from(&wrapped_dek[4..16])
            .map_err(|_| CryptoError::Kms("invalid nonce".to_owned()))?;
        let ct = &wrapped_dek[16..];
        let guard = self.state.read().await;
        let key = guard
            .versions
            .get(version_idx.saturating_sub(1))
            .ok_or_else(|| CryptoError::Kms(format!("unknown KEK version {version_idx}")))?;
        let cipher = Aes256Gcm::new_from_slice(&**key)
            .map_err(|_| CryptoError::Crypto("invalid KEK".to_owned()))?;
        let plaintext = cipher
            .decrypt(nonce, Payload { msg: ct, aad })
            .map_err(|_| CryptoError::Kms("memory KEK unwrap authentication failed".to_owned()))?;
        let dek: [u8; 32] = plaintext
            .try_into()
            .map_err(|_| CryptoError::Kms("unwrapped DEK was not 32 bytes".to_owned()))?;
        Ok(Zeroizing::new(dek))
    }

    async fn primary_key_version(&self) -> Result<Option<String>, CryptoError> {
        let guard = self.state.read().await;
        Ok(Some(format!(
            "{}/cryptoKeyVersions/{}",
            self.key_resource_name,
            guard.versions.len()
        )))
    }

    async fn health_check(&self) -> Result<(), CryptoError> {
        Ok(())
    }
}
