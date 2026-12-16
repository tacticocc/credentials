//! Ed25519 JWTs, audit checkpoints, and end-to-end release grants.
//!
//! The signature primitive is `ed25519-dalek`. The JWT encoding is the compact
//! serialization from RFC 7519: this process only accepts `alg=EdDSA` and a
//! single audience. Dev builds keep the seed in memory or in a file marked
//! DEV ONLY. With `CREDENTIALS_ENV=production` the control plane loads its
//! seed from a separate file through [`DevSigner::load_production`]; there is
//! no KMS Sign backend in this build.
//!
//! A token carries identity and scope. It does not carry a decryption key.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use credentials_crypto::{sig_suite, DevPolicy, SigKeyPair, SigSuiteId};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::b64::{b64url_decode, b64url_encode};
use crate::ApiError;

pub const AUDIENCE: &str = "credentials-gateway";
pub const MAX_TTL_SECS: u64 = 15 * 60;
pub const DEFAULT_TTL_SECS: u64 = 5 * 60;
const LEEWAY_SECS: u64 = 30;

/// Domain prefix for an end-to-end release grant. The signed message is this
/// prefix followed by the exact grant JSON bytes.
pub const GRANT_PREFIX: &[u8] = b"credentials.grant.v1\n";

/// The bytes a grant signature covers.
pub fn grant_message(grant_json: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(GRANT_PREFIX.len() + grant_json.len());
    message.extend_from_slice(GRANT_PREFIX);
    message.extend_from_slice(grant_json);
    message
}

pub struct DevSigner {
    pub kid: String,
    pub grant_pq_kid: String,
    pub root_pq_kid: String,
    signing: SigningKey,
    grant_pq: SigKeyPair,
    root_pq: SigKeyPair,
}

#[derive(Clone, Debug)]
pub struct AgentClaims {
    pub exp: u64,
    pub iat: u64,
    pub jti: Uuid,
    pub workspace_id: Uuid,
    pub agent_id: Uuid,
    pub session_id: Uuid,
    pub scopes: Vec<String>,
    pub jkt: String,
}

#[derive(Serialize, Deserialize)]
struct WireClaims {
    iss: String,
    aud: String,
    sub: String,
    iat: u64,
    nbf: u64,
    exp: u64,
    jti: String,
    workspace_id: String,
    agent_id: String,
    session_id: String,
    scopes: Vec<String>,
    cnf: Cnf,
}

#[derive(Serialize, Deserialize)]
struct Cnf {
    jkt: String,
}

impl DevSigner {
    /// Generate three cryptographically independent signing keys from fresh OS
    /// entropy: legacy classical Ed25519, high-frequency hybrid
    /// `Ed25519+ML-DSA-65`, and long-lived hash-based `Ed25519+SLH-DSA-SHAKE-128f`.
    pub fn generate(kid: impl Into<String>) -> Result<Self, ApiError> {
        let kid = kid.into();
        let mut seed = Zeroizing::new([0u8; 32]);
        credentials_crypto::random_bytes(seed.as_mut_slice())
            .map_err(|_| ApiError::KmsUnavailable)?;
        let grant_pq = sig_suite(SigSuiteId::Ed25519MlDsa65)
            .generate_keypair()
            .map_err(|_| ApiError::KmsUnavailable)?;
        let root_pq = sig_suite(SigSuiteId::Ed25519SlhDsaShake128f)
            .generate_keypair()
            .map_err(|_| ApiError::KmsUnavailable)?;
        let grant_pq_kid = format!("{kid}-pq-grant");
        let root_pq_kid = format!("{kid}-pq-root");
        Ok(Self {
            kid,
            grant_pq_kid,
            root_pq_kid,
            signing: SigningKey::from_bytes(&seed),
            grant_pq,
            root_pq,
        })
    }

    /// Signing seed for the production control plane. Refused in dev, and
    /// refused if the file is a dev signer seed. This key signs tokens and
    /// audit tips. It does not unwrap secrets.
    pub fn load_production(path: &Path, policy: DevPolicy) -> Result<Self, ApiError> {
        if policy.allow_dev {
            return Err(ApiError::KmsUnavailable);
        }
        if path.exists() {
            let bytes = Zeroizing::new(fs::read(path).map_err(|_| ApiError::KmsUnavailable)?);
            let file: SignerFile =
                serde_json::from_slice(&bytes).map_err(|_| ApiError::KmsUnavailable)?;
            if file.warning.contains("DEV ONLY") {
                return Err(ApiError::KmsUnavailable);
            }
            let seed =
                Zeroizing::new(hex_decode(&file.seed_hex).map_err(|_| ApiError::KmsUnavailable)?);
            if seed.len() != 32 {
                return Err(ApiError::KmsUnavailable);
            }
            return Self::from_file(file.kid.clone(), seed.as_slice(), &file);
        }
        let signer = Self::generate("sign-1")?;
        let seed = Zeroizing::new(signer.signing.to_bytes());
        let file = SignerFile {
            warning: "Signing seed for tokens and audit tips. Not a secret-unwrapping key."
                .to_owned(),
            kid: signer.kid.clone(),
            grant_pq_kid: Some(signer.grant_pq_kid.clone()),
            root_pq_kid: Some(signer.root_pq_kid.clone()),
            seed_hex: hex_encode(&*seed),
            grant_pq_sk_hex: Some(hex_encode(signer.grant_pq.secret_key())),
            root_pq_sk_hex: Some(hex_encode(signer.root_pq.secret_key())),
        };
        Self::write_seed(path, &file)?;
        Ok(signer)
    }

    /// Dev signing seed on disk. Refused when `CREDENTIALS_ENV=production`.
    /// The database must not hold this seed.
    pub fn load_or_create(path: &Path, policy: DevPolicy) -> Result<Self, ApiError> {
        if !policy.allow_dev {
            return Err(ApiError::KmsUnavailable);
        }
        if path.exists() {
            let bytes = Zeroizing::new(fs::read(path).map_err(|_| ApiError::KmsUnavailable)?);
            let file: SignerFile =
                serde_json::from_slice(&bytes).map_err(|_| ApiError::KmsUnavailable)?;
            let seed =
                Zeroizing::new(hex_decode(&file.seed_hex).map_err(|_| ApiError::KmsUnavailable)?);
            if seed.len() != 32 {
                return Err(ApiError::KmsUnavailable);
            }
            return Self::from_file(file.kid.clone(), seed.as_slice(), &file);
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|_| ApiError::KmsUnavailable)?;
            }
        }
        let signer = Self::generate("dev-1")?;
        let seed = Zeroizing::new(signer.signing.to_bytes());
        let file = SignerFile {
            warning: "DEV ONLY. Not for production. This file contains a raw signing seed."
                .to_owned(),
            kid: signer.kid.clone(),
            grant_pq_kid: Some(signer.grant_pq_kid.clone()),
            root_pq_kid: Some(signer.root_pq_kid.clone()),
            seed_hex: hex_encode(&*seed),
            grant_pq_sk_hex: Some(hex_encode(signer.grant_pq.secret_key())),
            root_pq_sk_hex: Some(hex_encode(signer.root_pq.secret_key())),
        };
        Self::write_seed(path, &file)?;
        Ok(signer)
    }

    fn from_file(kid: impl Into<String>, seed: &[u8], file: &SignerFile) -> Result<Self, ApiError> {
        let kid = kid.into();
        let mut raw = Zeroizing::new([0u8; 32]);
        raw.copy_from_slice(&seed[..32]);
        let grant_pq = match &file.grant_pq_sk_hex {
            Some(hex) => {
                let bytes = Zeroizing::new(hex_decode(hex).map_err(|_| ApiError::KmsUnavailable)?);
                SigKeyPair::from_secret_key(SigSuiteId::Ed25519MlDsa65, &bytes)
                    .map_err(|_| ApiError::KmsUnavailable)?
            }
            // Backward-compatible migration for legacy single-seed SignerFiles only.
            None => SigKeyPair::derive_from_master_seed(SigSuiteId::Ed25519MlDsa65, &raw)
                .map_err(|_| ApiError::KmsUnavailable)?,
        };
        let root_pq = match &file.root_pq_sk_hex {
            Some(hex) => {
                let bytes = Zeroizing::new(hex_decode(hex).map_err(|_| ApiError::KmsUnavailable)?);
                SigKeyPair::from_secret_key(SigSuiteId::Ed25519SlhDsaShake128f, &bytes)
                    .map_err(|_| ApiError::KmsUnavailable)?
            }
            None => SigKeyPair::derive_from_master_seed(SigSuiteId::Ed25519SlhDsaShake128f, &raw)
                .map_err(|_| ApiError::KmsUnavailable)?,
        };
        let grant_pq_kid = file
            .grant_pq_kid
            .clone()
            .unwrap_or_else(|| format!("{kid}-pq-grant"));
        let root_pq_kid = file
            .root_pq_kid
            .clone()
            .unwrap_or_else(|| format!("{kid}-pq-root"));
        Ok(Self {
            kid,
            grant_pq_kid,
            root_pq_kid,
            signing: SigningKey::from_bytes(&raw),
            grant_pq,
            root_pq,
        })
    }

    /// Sign raw bytes with the gateway key.
    ///
    /// One Ed25519 key signs three kinds of message, and each is
    /// domain-separated: audit checkpoints start with
    /// `CHECKPOINT_PREFIX` (anchor.rs), release grants start with
    /// [`GRANT_PREFIX`], and JWTs sign `base64url(header).base64url(payload)`,
    /// which starts with `eyJ` and so cannot begin with either prefix. A
    /// caller must not pass a message without one of these framings.
    pub fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        self.signing.sign(message).to_bytes().to_vec()
    }

    /// Sign a release grant: `GRANT_PREFIX || grant_json`.
    pub fn sign_grant(&self, grant_json: &[u8]) -> Vec<u8> {
        self.sign_message(&grant_message(grant_json))
    }

    /// Sign a release grant with the high-frequency hybrid PQ suite
    /// (`Ed25519+ML-DSA-65`): covers `GRANT_PREFIX || grant_json`.
    pub fn sign_grant_pq(&self, grant_json: &[u8]) -> Result<Vec<u8>, ApiError> {
        sig_suite(SigSuiteId::Ed25519MlDsa65)
            .sign(self.grant_pq.secret_key(), &grant_message(grant_json))
            .map_err(|_| ApiError::KmsUnavailable)
    }

    /// Hybrid `Ed25519+ML-DSA-65` public key for grants and hybrid JWTs.
    pub fn grant_pq_public_key(&self) -> &[u8] {
        &self.grant_pq.public_key
    }

    /// Sign an audit checkpoint message with the long-lived hash-based hybrid
    /// root suite (`Ed25519+SLH-DSA-SHAKE-128f`).
    pub fn sign_checkpoint_pq(&self, message: &[u8]) -> Result<Vec<u8>, ApiError> {
        sig_suite(SigSuiteId::Ed25519SlhDsaShake128f)
            .sign(self.root_pq.secret_key(), message)
            .map_err(|_| ApiError::KmsUnavailable)
    }

    /// Verify an audit checkpoint message against the hybrid root key.
    pub fn verify_checkpoint_pq(&self, message: &[u8], signature: &[u8]) -> bool {
        sig_suite(SigSuiteId::Ed25519SlhDsaShake128f)
            .verify(&self.root_pq.public_key, message, signature)
            .is_ok()
    }

    /// Hybrid `Ed25519+SLH-DSA-SHAKE-128f` public key for audit checkpoints.
    pub fn root_pq_public_key(&self) -> &[u8] {
        &self.root_pq.public_key
    }

    /// The 32-byte Ed25519 public key. Published at `GET /v1/keys`.
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    fn write_seed(path: &Path, file: &SignerFile) -> Result<(), ApiError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|_| ApiError::KmsUnavailable)?;
            }
        }
        let bytes =
            Zeroizing::new(serde_json::to_vec_pretty(file).map_err(|_| ApiError::KmsUnavailable)?);
        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("signer.json");
        let tmp = path.with_file_name(format!(".{stem}.{}.tmp", Uuid::now_v7()));
        {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut out = options.open(&tmp).map_err(|_| ApiError::KmsUnavailable)?;
            if out.write_all(&bytes).is_err() || out.sync_all().is_err() {
                drop(out);
                let _ = fs::remove_file(&tmp);
                return Err(ApiError::KmsUnavailable);
            }
        }
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(ApiError::KmsUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn verify_message(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(bytes) = <[u8; 64]>::try_from(signature) else {
            return false;
        };
        let verifying = self.signing.verifying_key();
        !verifying.is_weak()
            && verifying
                .verify_strict(message, &Signature::from_bytes(&bytes))
                .is_ok()
    }

    pub fn sign(&self, iss: &str, aud: &str, claims: &AgentClaims) -> Result<String, ApiError> {
        if claims.exp <= claims.iat || claims.exp - claims.iat > MAX_TTL_SECS {
            return Err(ApiError::BadRequest);
        }
        let header = format!(
            r#"{{"alg":"EdDSA","kid":"{}","typ":"JWT"}}"#,
            json_escape(&self.kid)
        );
        let wire = WireClaims {
            iss: iss.to_owned(),
            aud: aud.to_owned(),
            sub: format!("agent:{}", claims.agent_id),
            iat: claims.iat,
            nbf: claims.iat,
            exp: claims.exp,
            jti: claims.jti.to_string(),
            workspace_id: claims.workspace_id.to_string(),
            agent_id: claims.agent_id.to_string(),
            session_id: claims.session_id.to_string(),
            scopes: claims.scopes.clone(),
            cnf: Cnf {
                jkt: claims.jkt.clone(),
            },
        };
        let payload = serde_json::to_vec(&wire).map_err(|_| ApiError::BadRequest)?;
        let signing_input = format!(
            "{}.{}",
            b64url_encode(header.as_bytes()),
            b64url_encode(&payload)
        );
        let signature = self.signing.sign(signing_input.as_bytes());
        Ok(format!(
            "{signing_input}.{}",
            b64url_encode(&signature.to_bytes())
        ))
    }

    /// Issue a hybrid post-quantum JWT (`alg = "Ed25519+ML-DSA-65"`).
    pub fn sign_hybrid(
        &self,
        iss: &str,
        aud: &str,
        claims: &AgentClaims,
    ) -> Result<String, ApiError> {
        if claims.exp <= claims.iat || claims.exp - claims.iat > MAX_TTL_SECS {
            return Err(ApiError::BadRequest);
        }
        let header = format!(
            r#"{{"alg":"{}","kid":"{}","typ":"JWT"}}"#,
            SigSuiteId::Ed25519MlDsa65.as_str(),
            json_escape(&self.grant_pq_kid)
        );
        let wire = WireClaims {
            iss: iss.to_owned(),
            aud: aud.to_owned(),
            sub: format!("agent:{}", claims.agent_id),
            iat: claims.iat,
            nbf: claims.iat,
            exp: claims.exp,
            jti: claims.jti.to_string(),
            workspace_id: claims.workspace_id.to_string(),
            agent_id: claims.agent_id.to_string(),
            session_id: claims.session_id.to_string(),
            scopes: claims.scopes.clone(),
            cnf: Cnf {
                jkt: claims.jkt.clone(),
            },
        };
        let payload = serde_json::to_vec(&wire).map_err(|_| ApiError::BadRequest)?;
        let signing_input = format!(
            "{}.{}",
            b64url_encode(header.as_bytes()),
            b64url_encode(&payload)
        );
        let signature = sig_suite(SigSuiteId::Ed25519MlDsa65)
            .sign(self.grant_pq.secret_key(), signing_input.as_bytes())
            .map_err(|_| ApiError::KmsUnavailable)?;
        Ok(format!("{signing_input}.{}", b64url_encode(&signature)))
    }

    pub fn verify(
        &self,
        token: &str,
        iss: &str,
        aud: &str,
        now: u64,
    ) -> Result<AgentClaims, ApiError> {
        self.verify_with_policy(token, iss, aud, now, false)
    }

    /// Verify an agent JWT under an explicit post-quantum policy.
    /// When `require_hybrid` is `true`, classical `EdDSA` tokens are rejected.
    pub fn verify_with_policy(
        &self,
        token: &str,
        iss: &str,
        aud: &str,
        now: u64,
        require_hybrid: bool,
    ) -> Result<AgentClaims, ApiError> {
        let (header_b64, payload_b64, sig_b64) = split_jwt(token)?;
        let header: serde_json::Value = serde_json::from_slice(&b64url_decode(header_b64)?)
            .map_err(|_| ApiError::Unauthenticated)?;
        if header.get("typ").and_then(|v| v.as_str()) != Some("JWT") {
            return Err(ApiError::Unauthenticated);
        }
        let alg = header
            .get("alg")
            .and_then(|v| v.as_str())
            .ok_or(ApiError::Unauthenticated)?;
        let kid = header
            .get("kid")
            .and_then(|v| v.as_str())
            .ok_or(ApiError::Unauthenticated)?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig_bytes = b64url_decode(sig_b64)?;
        match alg {
            "EdDSA" if !require_hybrid => {
                if kid != self.kid {
                    return Err(ApiError::Unauthenticated);
                }
                let sig_array: [u8; 64] = sig_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| ApiError::Unauthenticated)?;
                let signature = Signature::from_bytes(&sig_array);
                let verifying = self.signing.verifying_key();
                if verifying.is_weak() {
                    return Err(ApiError::Unauthenticated);
                }
                verifying
                    .verify_strict(signing_input.as_bytes(), &signature)
                    .map_err(|_| ApiError::Unauthenticated)?;
            }
            "Ed25519+ML-DSA-65" => {
                if kid != self.grant_pq_kid {
                    return Err(ApiError::Unauthenticated);
                }
                sig_suite(SigSuiteId::Ed25519MlDsa65)
                    .verify(
                        &self.grant_pq.public_key,
                        signing_input.as_bytes(),
                        &sig_bytes,
                    )
                    .map_err(|_| ApiError::Unauthenticated)?;
            }
            _ => return Err(ApiError::Unauthenticated),
        }
        let wire: WireClaims = serde_json::from_slice(&b64url_decode(payload_b64)?)
            .map_err(|_| ApiError::Unauthenticated)?;
        if wire.iss != iss || wire.aud != aud {
            return Err(ApiError::Unauthenticated);
        }
        if wire.exp <= wire.iat || wire.exp - wire.iat > MAX_TTL_SECS {
            return Err(ApiError::Unauthenticated);
        }
        if now.saturating_add(LEEWAY_SECS) < wire.nbf || wire.exp.saturating_add(LEEWAY_SECS) < now
        {
            return Err(ApiError::Unauthenticated);
        }
        let agent_id = Uuid::parse_str(&wire.agent_id).map_err(|_| ApiError::Unauthenticated)?;
        if wire.sub != format!("agent:{agent_id}") {
            return Err(ApiError::Unauthenticated);
        }
        Ok(AgentClaims {
            exp: wire.exp,
            iat: wire.iat,
            jti: Uuid::parse_str(&wire.jti).map_err(|_| ApiError::Unauthenticated)?,
            workspace_id: Uuid::parse_str(&wire.workspace_id)
                .map_err(|_| ApiError::Unauthenticated)?,
            agent_id,
            session_id: Uuid::parse_str(&wire.session_id).map_err(|_| ApiError::Unauthenticated)?,
            scopes: wire.scopes,
            jkt: wire.cnf.jkt,
        })
    }
}

fn split_jwt(token: &str) -> Result<(&str, &str, &str), ApiError> {
    let mut parts = token.split('.');
    let header = parts.next().ok_or(ApiError::Unauthenticated)?;
    let payload = parts.next().ok_or(ApiError::Unauthenticated)?;
    let sig = parts.next().ok_or(ApiError::Unauthenticated)?;
    if parts.next().is_some() || header.is_empty() || payload.is_empty() || sig.is_empty() {
        return Err(ApiError::Unauthenticated);
    }
    Ok((header, payload, sig))
}

fn json_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[derive(Serialize, Deserialize)]
struct SignerFile {
    warning: String,
    kid: String,
    #[serde(default)]
    grant_pq_kid: Option<String>,
    #[serde(default)]
    root_pq_kid: Option<String>,
    seed_hex: String,
    #[serde(default)]
    grant_pq_sk_hex: Option<String>,
    #[serde(default)]
    root_pq_sk_hex: Option<String>,
}

impl Drop for SignerFile {
    fn drop(&mut self) {
        self.seed_hex.zeroize();
        if let Some(hex) = &mut self.grant_pq_sk_hex {
            hex.zeroize();
        }
        if let Some(hex) = &mut self.root_pq_sk_hex {
            hex.zeroize();
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(value: &str) -> Result<Vec<u8>, ()> {
    if !value.len().is_multiple_of(2) {
        return Err(());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_token_is_rejected() {
        let signer = DevSigner::generate("dev-1").unwrap();
        let claims = AgentClaims {
            exp: 200,
            iat: 100,
            jti: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            agent_id: Uuid::now_v7(),
            session_id: Uuid::now_v7(),
            scopes: vec!["secret:inject:prod/a".into()],
            jkt: "thumb".into(),
        };
        let iss = "https://credentials.local/v1";
        let token = signer.sign(iss, AUDIENCE, &claims).unwrap();
        assert!(signer.verify(&token, iss, AUDIENCE, 100).is_ok());
        assert!(signer.verify(&token, iss, AUDIENCE, 10_000).is_err());
        assert!(signer
            .verify(&token, "https://other", AUDIENCE, 100)
            .is_err());
        assert!(signer.verify(&token, iss, "other-aud", 100).is_err());
    }

    #[test]
    fn grant_signature_is_domain_separated() {
        let signer = DevSigner::generate("sign-1").unwrap();
        let grant = br#"{"v":1}"#;
        let signature = signer.sign_grant(grant);
        assert!(signer.verify_message(&grant_message(grant), &signature));
        assert!(!signer.verify_message(grant, &signature));
        let key = ed25519_dalek::VerifyingKey::from_bytes(&signer.public_key()).unwrap();
        let sig = Signature::from_bytes(&<[u8; 64]>::try_from(signature.as_slice()).unwrap());
        assert!(key.verify_strict(&grant_message(grant), &sig).is_ok());
    }

    #[test]
    fn independent_keys_and_hybrid_jwt_policy_enforcement() {
        let signer = DevSigner::generate("sign-1").unwrap();
        // Distinct key IDs for classical, grant PQ, and root PQ keys.
        assert_ne!(signer.kid, signer.grant_pq_kid);
        assert_ne!(signer.kid, signer.root_pq_kid);
        assert_ne!(signer.grant_pq_kid, signer.root_pq_kid);
        // Independent OS-entropy keypairs (classical Ed25519 pubkey != hybrid Ed25519 halves).
        assert_ne!(signer.public_key(), signer.grant_pq_public_key()[..32]);
        assert_ne!(signer.public_key(), signer.root_pq_public_key()[..32]);
        assert_ne!(
            signer.grant_pq_public_key()[..32],
            signer.root_pq_public_key()[..32]
        );

        let claims = AgentClaims {
            exp: 200,
            iat: 100,
            jti: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            agent_id: Uuid::now_v7(),
            session_id: Uuid::now_v7(),
            scopes: vec!["secret:inject:prod/a".into()],
            jkt: "thumb".into(),
        };
        let iss = "https://credentials.local/v1";

        // Hybrid JWT succeeds under strict policy.
        let hybrid_tok = signer.sign_hybrid(iss, AUDIENCE, &claims).unwrap();
        let header_b64 = hybrid_tok.split('.').next().unwrap();
        let header_json: serde_json::Value =
            serde_json::from_slice(&b64url_decode(header_b64).unwrap()).unwrap();
        assert_eq!(header_json["alg"], "Ed25519+ML-DSA-65");
        assert_eq!(header_json["typ"], "JWT");
        assert_eq!(header_json["kid"], signer.grant_pq_kid);
        assert!(signer
            .verify_with_policy(&hybrid_tok, iss, AUDIENCE, 150, true)
            .is_ok());

        // Classical EdDSA JWT is REJECTED when require_hybrid == true.
        let classical_tok = signer.sign(iss, AUDIENCE, &claims).unwrap();
        assert!(signer
            .verify_with_policy(&classical_tok, iss, AUDIENCE, 150, true)
            .is_err());
        assert!(signer
            .verify_with_policy(&classical_tok, iss, AUDIENCE, 150, false)
            .is_ok());

        // Wrong typ header is rejected (signed directly as a valid hybrid JWT signature,
        // without GRANT_PREFIX, proving rejection is specifically due to typ != "JWT").
        let bad_header = serde_json::json!({
            "alg": "Ed25519+ML-DSA-65",
            "typ": "dpop+jwt",
            "kid": signer.grant_pq_kid,
        });
        let parts: Vec<&str> = hybrid_tok.split('.').collect();
        let bad_h = b64url_encode(&serde_json::to_vec(&bad_header).unwrap());
        let bad_input = format!("{bad_h}.{}", parts[1]);
        let bad_sig = sig_suite(SigSuiteId::Ed25519MlDsa65)
            .sign(signer.grant_pq.secret_key(), bad_input.as_bytes())
            .unwrap();
        let bad_tok = format!("{bad_input}.{}", b64url_encode(&bad_sig));
        assert!(signer
            .verify_with_policy(&bad_tok, iss, AUDIENCE, 150, true)
            .is_err());

        // load_production persists and reloads all 3 independent keys identically.
        let dir = std::env::temp_dir().join(format!("credentials-signer-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("signer.json");
        let policy = DevPolicy { allow_dev: false };
        let s1 = DevSigner::load_production(&path, policy).unwrap();
        let s2 = DevSigner::load_production(&path, policy).unwrap();
        assert_eq!(s1.public_key(), s2.public_key());
        assert_eq!(s1.grant_pq_public_key(), s2.grant_pq_public_key());
        assert_eq!(s1.root_pq_public_key(), s2.root_pq_public_key());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
