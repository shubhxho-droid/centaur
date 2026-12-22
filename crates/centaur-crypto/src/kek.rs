use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Generate, Payload, consts::U12},
};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use pbkdf2::pbkdf2_hmac;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::CryptoError;

const DEFAULT_KMS_API_BASE_URL: &str = "https://cloudkms.googleapis.com";
const DEFAULT_METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const DEFAULT_STS_TOKEN_URL: &str = "https://sts.googleapis.com/v1/token";
const DEFAULT_GCP_WI_TOKEN_PATH: &str = "/var/run/secrets/gcp-workload-identity/token";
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
pub trait KekProvider: Send + Sync + fmt::Debug {
    /// Canonical KMS CryptoKey resource name (non-secret identifier).
    fn key_resource_name(&self) -> &str;

    /// Whether this provider is backed by a remote cloud KMS/HSM (vs local KEK).
    fn is_remote_kms(&self) -> bool;

    /// Wraps a 32-byte plaintext DEK with the current KEK.
    async fn wrap(&self, plaintext_dek: &[u8], aad: &[u8]) -> Result<WrappedDek, CryptoError>;

    /// Unwraps a wrapped DEK using the `kek_resource_name` recorded on its row.
    async fn unwrap(
        &self,
        kek_resource_name: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError>;

    /// Returns the current primary key version name if discoverable (`Ok(None)`
    /// when IAM does not grant `cloudkms.cryptoKeys.get`).
    async fn primary_key_version(&self) -> Result<Option<String>, CryptoError>;

    /// Verifies connectivity and encrypt/decrypt authorization to the KEK.
    async fn health_check(&self) -> Result<(), CryptoError>;
}

/// Validates a GCP Cloud KMS CryptoKey resource path:
/// `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`.
pub fn validate_gcp_kms_key_name(name: &str) -> Result<String, CryptoError> {
    let trimmed = name.trim().trim_start_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 8
        || parts[0] != "projects"
        || parts[2] != "locations"
        || parts[4] != "keyRings"
        || parts[6] != "cryptoKeys"
        || [parts[1], parts[3], parts[5], parts[7]].iter().any(|seg| {
            seg.is_empty()
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(CryptoError::Kms(
            "invalid GCP KMS key resource name; expected projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Optional Workload Identity Federation (projected Kubernetes SA JWT -> STS)
/// configuration for non-GKE clusters.
#[derive(Clone, Debug)]
pub struct GcpWorkloadIdentityAuth {
    pub audience: String,
    pub token_path: String,
}

impl GcpWorkloadIdentityAuth {
    pub fn from_env() -> Option<Self> {
        let audience = std::env::var("GCP_WORKLOAD_IDENTITY_AUDIENCE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())?;
        let token_path = std::env::var("GCP_WORKLOAD_IDENTITY_TOKEN_PATH")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_GCP_WI_TOKEN_PATH.to_owned());
        Some(Self {
            audience,
            token_path,
        })
    }
}

#[derive(Clone)]
struct CachedBearerToken {
    token: Zeroizing<String>,
    expires_at: Instant,
}

impl fmt::Debug for CachedBearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedBearerToken")
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Google Cloud KMS / Cloud HSM KEK provider authenticating via GKE Workload
/// Identity (metadata server) or Workload Identity Federation (STS).
pub struct GcpKmsKekProvider {
    client: reqwest::Client,
    key_resource_name: String,
    api_base_url: String,
    metadata_token_url: String,
    sts_token_url: String,
    workload_identity: Option<GcpWorkloadIdentityAuth>,
    #[cfg(test)]
    static_token: Option<Zeroizing<String>>,
    token_cache: RwLock<Option<CachedBearerToken>>,
}

impl fmt::Debug for GcpKmsKekProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpKmsKekProvider")
            .field("key_resource_name", &self.key_resource_name)
            .field("api_base_url", &self.api_base_url)
            .field(
                "auth_mode",
                &if self.workload_identity.is_some() {
                    "sts"
                } else {
                    "metadata"
                },
            )
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct MetadataTokenResponse {
    access_token: String,
    expires_in: u64,
}

#[derive(Serialize)]
struct StsTokenRequest<'a> {
    grant_type: &'static str,
    audience: &'a str,
    scope: &'static str,
    requested_token_type: &'static str,
    subject_token_type: &'static str,
    subject_token: &'a str,
}

#[derive(Deserialize)]
struct StsTokenResponse {
    access_token: String,
    expires_in: Option<u64>,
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
    /// Creates a provider using production GCP endpoints and GKE Workload
    /// Identity (or STS federation when `GCP_WORKLOAD_IDENTITY_AUDIENCE` is set).
    pub fn new(key_resource_name: impl AsRef<str>) -> Result<Self, CryptoError> {
        let key_resource_name = validate_gcp_kms_key_name(key_resource_name.as_ref())?;
        let client = reqwest::Client::builder()
            .timeout(KMS_REQUEST_TIMEOUT)
            .build()
            .map_err(|_| CryptoError::Kms("failed to build KMS HTTP client".to_owned()))?;
        Ok(Self {
            client,
            key_resource_name,
            api_base_url: DEFAULT_KMS_API_BASE_URL.to_owned(),
            metadata_token_url: DEFAULT_METADATA_TOKEN_URL.to_owned(),
            sts_token_url: DEFAULT_STS_TOKEN_URL.to_owned(),
            workload_identity: GcpWorkloadIdentityAuth::from_env(),
            #[cfg(test)]
            static_token: None,
            token_cache: RwLock::new(None),
        })
    }

    #[cfg(test)]
    pub fn with_test_endpoints(
        key_resource_name: impl AsRef<str>,
        api_base_url: impl Into<String>,
        static_token: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let key_resource_name = validate_gcp_kms_key_name(key_resource_name.as_ref())?;
        let client = reqwest::Client::builder()
            .timeout(KMS_REQUEST_TIMEOUT)
            .build()
            .map_err(|_| CryptoError::Kms("failed to build KMS HTTP client".to_owned()))?;
        Ok(Self {
            client,
            key_resource_name,
            api_base_url: api_base_url.into().trim_end_matches('/').to_owned(),
            metadata_token_url: DEFAULT_METADATA_TOKEN_URL.to_owned(),
            sts_token_url: DEFAULT_STS_TOKEN_URL.to_owned(),
            workload_identity: None,
            static_token: Some(Zeroizing::new(static_token.into())),
            token_cache: RwLock::new(None),
        })
    }

    async fn bearer_token(&self) -> Result<Zeroizing<String>, CryptoError> {
        #[cfg(test)]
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

        let (access_token, expires_in) = match &self.workload_identity {
            Some(wi) => self.fetch_sts_token(wi).await?,
            None => self.fetch_metadata_token().await?,
        };

        let ttl = Duration::from_secs(expires_in).saturating_sub(TOKEN_REFRESH_MARGIN);
        let token = Zeroizing::new(access_token);
        let mut guard = self.token_cache.write().await;
        *guard = Some(CachedBearerToken {
            token: token.clone(),
            expires_at: Instant::now() + ttl,
        });
        Ok(token)
    }

    async fn fetch_metadata_token(&self) -> Result<(String, u64), CryptoError> {
        let response = self
            .client
            .get(&self.metadata_token_url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|_| CryptoError::Kms("metadata token request failed".to_owned()))?;
        if !response.status().is_success() {
            return Err(CryptoError::Kms(format!(
                "metadata token request returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let payload: MetadataTokenResponse = response
            .json()
            .await
            .map_err(|_| CryptoError::Kms("invalid metadata token response".to_owned()))?;
        Ok((payload.access_token, payload.expires_in))
    }

    async fn fetch_sts_token(
        &self,
        wi: &GcpWorkloadIdentityAuth,
    ) -> Result<(String, u64), CryptoError> {
        let jwt = Zeroizing::new(
            tokio::fs::read_to_string(&wi.token_path)
                .await
                .map_err(|_| CryptoError::Kms("failed to read workload identity token".to_owned()))?
                .trim()
                .to_owned(),
        );
        let req = StsTokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            audience: &wi.audience,
            scope: "https://www.googleapis.com/auth/cloudkms",
            requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
            subject_token: &jwt,
        };
        let response = self
            .client
            .post(&self.sts_token_url)
            .json(&req)
            .send()
            .await
            .map_err(|_| CryptoError::Kms("GCP STS token exchange failed".to_owned()))?;
        if !response.status().is_success() {
            return Err(CryptoError::Kms(format!(
                "GCP STS token exchange returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let payload: StsTokenResponse = response
            .json()
            .await
            .map_err(|_| CryptoError::Kms("invalid GCP STS token response".to_owned()))?;
        Ok((payload.access_token, payload.expires_in.unwrap_or(3600)))
    }
}

#[async_trait]
impl KekProvider for GcpKmsKekProvider {
    fn key_resource_name(&self) -> &str {
        &self.key_resource_name
    }

    fn is_remote_kms(&self) -> bool {
        true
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
            .bearer_auth(&*token)
            .json(&request)
            .send()
            .await
            .map_err(|_| CryptoError::Kms("KMS encrypt request failed".to_owned()))?;
        if !response.status().is_success() {
            return Err(CryptoError::Kms(format!(
                "KMS encrypt returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let parsed: KmsEncryptResponse = response
            .json()
            .await
            .map_err(|_| CryptoError::Kms("invalid KMS encrypt response".to_owned()))?;
        let ciphertext = STANDARD
            .decode(&parsed.ciphertext)
            .map_err(|_| CryptoError::Kms("invalid KMS ciphertext base64".to_owned()))?;
        Ok(WrappedDek {
            ciphertext,
            kek_version_name: parsed.name,
        })
    }

    async fn unwrap(
        &self,
        kek_resource_name: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let target_key = validate_gcp_kms_key_name(kek_resource_name)?;
        let token = self.bearer_token().await?;
        let url = format!("{}/v1/{target_key}:decrypt", self.api_base_url);
        let request = KmsDecryptRequest {
            ciphertext: STANDARD.encode(wrapped_dek),
            additional_authenticated_data: STANDARD.encode(aad),
        };
        let response = self
            .client
            .post(&url)
            .bearer_auth(&*token)
            .json(&request)
            .send()
            .await
            .map_err(|_| CryptoError::Kms("KMS decrypt request failed".to_owned()))?;
        if !response.status().is_success() {
            return Err(CryptoError::Kms(format!(
                "KMS decrypt returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let parsed: KmsDecryptResponse = response
            .json()
            .await
            .map_err(|_| CryptoError::Kms("invalid KMS decrypt response".to_owned()))?;
        let plaintext = Zeroizing::new(
            STANDARD
                .decode(&parsed.plaintext)
                .map_err(|_| CryptoError::Kms("invalid KMS plaintext base64".to_owned()))?,
        );
        let key: [u8; 32] = plaintext
            .as_slice()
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
            .bearer_auth(&*token)
            .send()
            .await
            .map_err(|_| CryptoError::Kms("KMS get key failed".to_owned()))?;
        if response.status() == StatusCode::FORBIDDEN {
            // Standard `roles/cloudkms.cryptoKeyEncrypterDecrypter` does not
            // grant `cloudkms.cryptoKeys.get`; treat as non-fatal.
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(CryptoError::Kms(format!(
                "KMS get key returned HTTP {}",
                response.status().as_u16()
            )));
        }
        let parsed: KmsCryptoKeyResponse = response
            .json()
            .await
            .map_err(|_| CryptoError::Kms("invalid KMS get key response".to_owned()))?;
        Ok(parsed
            .primary
            .filter(|primary| primary.state == "ENABLED")
            .map(|primary| primary.name))
    }

    async fn health_check(&self) -> Result<(), CryptoError> {
        // Round-trip a random 32-byte canary so health checks work with
        // least-privilege `roles/cloudkms.cryptoKeyEncrypterDecrypter` alone.
        let mut canary = Zeroizing::new([0u8; 32]);
        getrandom::fill(canary.as_mut())
            .map_err(|_| CryptoError::Crypto("CSPRNG failed".to_owned()))?;
        let aad = b"centaur-kms-healthcheck:v1";
        let wrapped = self.wrap(canary.as_slice(), aad).await?;
        let unwrapped = self
            .unwrap(&self.key_resource_name, &wrapped.ciphertext, aad)
            .await?;
        if unwrapped.as_slice() != canary.as_slice() {
            return Err(CryptoError::Kms(
                "KMS health check round-trip mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Local KEK provider for OSS / local `kind` deployments so they exercise the
/// exact same `data_encryption_keys` + v2 envelope + rotation codepath.
pub struct LocalKekProvider {
    key_resource_name: String,
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for LocalKekProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalKekProvider")
            .field("key_resource_name", &self.key_resource_name)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl LocalKekProvider {
    /// Derives a 256-bit local KEK from secret material + salt via PBKDF2-HMAC-SHA256.
    pub fn derive(secret: &str, salt: &str) -> Self {
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(
            secret.as_bytes(),
            format!("centaur-local-kek:v1:{salt}").as_bytes(),
            1 << 16,
            &mut key,
        );
        Self {
            key_resource_name: "local://centaur/kek/default".to_owned(),
            key: Zeroizing::new(key),
        }
    }
}

#[async_trait]
impl KekProvider for LocalKekProvider {
    fn key_resource_name(&self) -> &str {
        &self.key_resource_name
    }

    fn is_remote_kms(&self) -> bool {
        false
    }

    async fn wrap(&self, plaintext_dek: &[u8], aad: &[u8]) -> Result<WrappedDek, CryptoError> {
        let nonce = Nonce::<U12>::try_generate()
            .map_err(|_| CryptoError::Crypto("nonce generation failed".to_owned()))?;
        let cipher = Aes256Gcm::new_from_slice(&*self.key)
            .map_err(|_| CryptoError::Crypto("invalid local KEK".to_owned()))?;
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext_dek,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Crypto("local KEK wrap failed".to_owned()))?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(WrappedDek {
            ciphertext: out,
            kek_version_name: format!("{}/versions/1", self.key_resource_name),
        })
    }

    async fn unwrap(
        &self,
        _kek_resource_name: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if wrapped_dek.len() < 12 + 16 {
            return Err(CryptoError::Kms("wrapped DEK too short".to_owned()));
        }
        let nonce = <&Nonce<U12>>::try_from(&wrapped_dek[..12])
            .map_err(|_| CryptoError::Kms("invalid nonce".to_owned()))?;
        let ct = &wrapped_dek[12..];
        let cipher = Aes256Gcm::new_from_slice(&*self.key)
            .map_err(|_| CryptoError::Crypto("invalid local KEK".to_owned()))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce, Payload { msg: ct, aad })
                .map_err(|_| CryptoError::Kms("local KEK unwrap failed".to_owned()))?,
        );
        let dek: [u8; 32] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Kms("unwrapped DEK was not 32 bytes".to_owned()))?;
        Ok(Zeroizing::new(dek))
    }

    async fn primary_key_version(&self) -> Result<Option<String>, CryptoError> {
        Ok(Some(format!("{}/versions/1", self.key_resource_name)))
    }

    async fn health_check(&self) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// In-memory KEK provider for tests. Supports version rotation so KEK re-wrap
/// flows can be tested deterministically.
pub struct MemoryKekProvider {
    key_resource_name: String,
    state: RwLock<MemoryKekState>,
}

impl fmt::Debug for MemoryKekProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKekProvider")
            .field("key_resource_name", &self.key_resource_name)
            .finish_non_exhaustive()
    }
}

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

    fn is_remote_kms(&self) -> bool {
        true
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
        _kek_resource_name: &str,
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
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce, Payload { msg: ct, aad })
                .map_err(|_| {
                    CryptoError::Kms("memory KEK unwrap authentication failed".to_owned())
                })?,
        );
        let dek: [u8; 32] = plaintext
            .as_slice()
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
