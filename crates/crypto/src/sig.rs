//! Tiered crypto-agile hybrid post-quantum signatures (`SigSuite`).
//!
//! Hybrid verification is strictly fail-closed: **both** classical Ed25519
//! (`verify_strict`) and the post-quantum signature must verify.
//! - [`SigSuiteId::Ed25519`] (`EdDSA`): legacy classical Ed25519.
//! - [`SigSuiteId::Ed25519MlDsa65`] (`Ed25519+ML-DSA-65`): high-frequency tier
//!   for per-release grants and agent session JWTs (FIPS 204 ML-DSA-65).
//! - [`SigSuiteId::Ed25519SlhDsaShake128f`] (`Ed25519+SLH-DSA-SHAKE-128f`):
//!   long-lived root tier for audit checkpoints, recovery, and workspace
//!   endorsements (FIPS 205 stateless hash-based signatures, zero lattice
//!   assumption).

use std::fmt;

use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedSignature as MlEncodedSignature, EncodedVerifyingKey as MlEncodedVerifyingKey, Keypair,
    MlDsa65, Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use slh_dsa::signature::Verifier as SlhVerifier;
use slh_dsa::{
    Shake128f, Signature as SlhSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};
use zeroize::Zeroizing;

use crate::random::random_array;
use crate::CryptoError;

const ED25519_PK_LEN: usize = 32;
const ED25519_SK_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

const MLDSA65_PK_LEN: usize = 1952;
const MLDSA65_SEED_LEN: usize = 32;
const MLDSA65_SIG_LEN: usize = 3309;

const SLHDSA128F_PK_LEN: usize = 32;
const SLHDSA128F_SK_LEN: usize = 64;
const SLHDSA128F_SIG_LEN: usize = 17088;

const HYBRID_SIG_PREFIX: &[u8] = b"credentials.sig.v1\0";

/// Registered signature suites.
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SigSuiteId {
    /// Legacy classical Ed25519.
    Ed25519 = 0x0001,
    /// High-frequency hybrid: Ed25519 + ML-DSA-65 (FIPS 204).
    Ed25519MlDsa65 = 0x0002,
    /// Long-lived root hybrid: Ed25519 + SLH-DSA-SHAKE-128f (FIPS 205, hash-based).
    Ed25519SlhDsaShake128f = 0x0003,
}

impl SigSuiteId {
    pub const ALL: &'static [SigSuiteId] = &[
        Self::Ed25519,
        Self::Ed25519MlDsa65,
        Self::Ed25519SlhDsaShake128f,
    ];

    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "EdDSA",
            Self::Ed25519MlDsa65 => "Ed25519+ML-DSA-65",
            Self::Ed25519SlhDsaShake128f => "Ed25519+SLH-DSA-SHAKE-128f",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "EdDSA" => Some(Self::Ed25519),
            "Ed25519+ML-DSA-65" => Some(Self::Ed25519MlDsa65),
            "Ed25519+SLH-DSA-SHAKE-128f" => Some(Self::Ed25519SlhDsaShake128f),
            _ => None,
        }
    }
}

/// A signing keypair for a [`SigSuiteId`]. Secret bytes are zeroized on drop.
pub struct SigKeyPair {
    pub suite: SigSuiteId,
    pub public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
}

impl SigKeyPair {
    pub fn secret_key(&self) -> &[u8] {
        &self.secret_key
    }

    /// Reconstruct a [`SigKeyPair`] from serialized secret key bytes.
    pub fn from_secret_key(suite: SigSuiteId, secret_key: &[u8]) -> Result<Self, CryptoError> {
        let impl_suite = sig_suite(suite);
        if secret_key.len() != impl_suite.secret_key_len() {
            return Err(CryptoError::KeyLength);
        }
        let public_key = match suite {
            SigSuiteId::Ed25519 => {
                let seed = Zeroizing::new(
                    <[u8; 32]>::try_from(secret_key).map_err(|_| CryptoError::KeyLength)?,
                );
                EdSigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec()
            }
            SigSuiteId::Ed25519MlDsa65 => {
                let ed_seed = Zeroizing::new(
                    <[u8; 32]>::try_from(&secret_key[..ED25519_SK_LEN])
                        .map_err(|_| CryptoError::KeyLength)?,
                );
                let ml_seed = Zeroizing::new(
                    <[u8; 32]>::try_from(&secret_key[ED25519_SK_LEN..])
                        .map_err(|_| CryptoError::KeyLength)?,
                );
                let ed_pk = EdSigningKey::from_bytes(&ed_seed)
                    .verifying_key()
                    .to_bytes();
                let ml_pk = MlSigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from(*ml_seed))
                    .verifying_key()
                    .encode();
                let mut pk = Vec::with_capacity(ED25519_PK_LEN + MLDSA65_PK_LEN);
                pk.extend_from_slice(&ed_pk);
                pk.extend_from_slice(ml_pk.as_slice());
                pk
            }
            SigSuiteId::Ed25519SlhDsaShake128f => {
                let ed_seed = Zeroizing::new(
                    <[u8; 32]>::try_from(&secret_key[..ED25519_SK_LEN])
                        .map_err(|_| CryptoError::KeyLength)?,
                );
                let slh_sk = SlhSigningKey::<Shake128f>::try_from(&secret_key[ED25519_SK_LEN..])
                    .map_err(|_| CryptoError::KeyLength)?;
                let ed_pk = EdSigningKey::from_bytes(&ed_seed)
                    .verifying_key()
                    .to_bytes();
                let slh_pk = slh_sk.verifying_key().to_bytes();
                let mut pk = Vec::with_capacity(ED25519_PK_LEN + SLHDSA128F_PK_LEN);
                pk.extend_from_slice(&ed_pk);
                pk.extend_from_slice(slh_pk.as_slice());
                pk
            }
        };
        Ok(Self {
            suite,
            public_key,
            secret_key: Zeroizing::new(secret_key.to_vec()),
        })
    }

    /// Deterministically derive a hybrid keypair from a master 32-byte Ed25519
    /// seed and a domain label (used when upgrading legacy `signing.json` files).
    pub fn derive_from_master_seed(
        suite: SigSuiteId,
        ed25519_seed: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        match suite {
            SigSuiteId::Ed25519 => Self::from_secret_key(suite, ed25519_seed),
            SigSuiteId::Ed25519MlDsa65 => {
                let ml_seed = derive_32(b"credentials.signer.mldsa65.v1\0", ed25519_seed);
                let mut sk = Zeroizing::new(Vec::with_capacity(ED25519_SK_LEN + MLDSA65_SEED_LEN));
                sk.extend_from_slice(ed25519_seed);
                sk.extend_from_slice(&*ml_seed);
                Self::from_secret_key(suite, &sk)
            }
            SigSuiteId::Ed25519SlhDsaShake128f => {
                // SLH-DSA-SHAKE-128f uses 16-byte sk_seed, sk_prf, pk_seed (48 bytes total).
                let s1 = derive_32(b"credentials.signer.slhdsa128f.a.v1\0", ed25519_seed);
                let s2 = derive_32(b"credentials.signer.slhdsa128f.b.v1\0", ed25519_seed);
                let mut rng = DeterministicRng::new(&s1, &s2);
                let slh_sk = SlhSigningKey::<Shake128f>::new(&mut rng);
                let slh_bytes = Zeroizing::new(slh_sk.to_bytes().as_slice().to_vec());
                let mut sk = Zeroizing::new(Vec::with_capacity(ED25519_SK_LEN + SLHDSA128F_SK_LEN));
                sk.extend_from_slice(ed25519_seed);
                sk.extend_from_slice(&slh_bytes);
                Self::from_secret_key(suite, &sk)
            }
        }
    }
}

impl fmt::Debug for SigKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigKeyPair")
            .field("suite", &self.suite)
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

/// Trait implemented by every registered signature suite.
pub trait SigSuite: Send + Sync {
    fn id(&self) -> SigSuiteId;
    fn name(&self) -> &'static str {
        self.id().as_str()
    }
    fn public_key_len(&self) -> usize;
    fn secret_key_len(&self) -> usize;
    fn signature_len(&self) -> usize;
    fn generate_keypair(&self) -> Result<SigKeyPair, CryptoError>;
    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError>;
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;
}

/// Look up the static [`SigSuite`] implementation for a [`SigSuiteId`].
pub fn sig_suite(id: SigSuiteId) -> &'static dyn SigSuite {
    match id {
        SigSuiteId::Ed25519 => &ED25519_SUITE,
        SigSuiteId::Ed25519MlDsa65 => &ED25519_MLDSA65_SUITE,
        SigSuiteId::Ed25519SlhDsaShake128f => &ED25519_SLHDSA128F_SUITE,
    }
}

static ED25519_SUITE: Ed25519Suite = Ed25519Suite;
static ED25519_MLDSA65_SUITE: Ed25519MlDsa65Suite = Ed25519MlDsa65Suite;
static ED25519_SLHDSA128F_SUITE: Ed25519SlhDsa128fSuite = Ed25519SlhDsa128fSuite;

fn hybrid_domain_message(suite: SigSuiteId, message: &[u8]) -> Vec<u8> {
    let name = suite.as_str().as_bytes();
    let mut out = Vec::with_capacity(HYBRID_SIG_PREFIX.len() + name.len() + 1 + message.len());
    out.extend_from_slice(HYBRID_SIG_PREFIX);
    out.extend_from_slice(name);
    out.push(0);
    out.extend_from_slice(message);
    out
}

struct Ed25519Suite;

impl SigSuite for Ed25519Suite {
    fn id(&self) -> SigSuiteId {
        SigSuiteId::Ed25519
    }
    fn public_key_len(&self) -> usize {
        ED25519_PK_LEN
    }
    fn secret_key_len(&self) -> usize {
        ED25519_SK_LEN
    }
    fn signature_len(&self) -> usize {
        ED25519_SIG_LEN
    }
    fn generate_keypair(&self) -> Result<SigKeyPair, CryptoError> {
        let seed = Zeroizing::new(random_array::<32>()?);
        SigKeyPair::from_secret_key(self.id(), seed.as_slice())
    }
    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let seed =
            Zeroizing::new(<[u8; 32]>::try_from(secret_key).map_err(|_| CryptoError::KeyLength)?);
        Ok(EdSigningKey::from_bytes(&seed)
            .sign(message)
            .to_bytes()
            .to_vec())
    }
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let pk: [u8; 32] = public_key.try_into().map_err(|_| CryptoError::Signature)?;
        let sig: [u8; 64] = signature.try_into().map_err(|_| CryptoError::Signature)?;
        let vk = EdVerifyingKey::from_bytes(&pk).map_err(|_| CryptoError::Signature)?;
        vk.verify_strict(message, &EdSignature::from_bytes(&sig))
            .map_err(|_| CryptoError::Signature)
    }
}

struct Ed25519MlDsa65Suite;

impl SigSuite for Ed25519MlDsa65Suite {
    fn id(&self) -> SigSuiteId {
        SigSuiteId::Ed25519MlDsa65
    }
    fn public_key_len(&self) -> usize {
        ED25519_PK_LEN + MLDSA65_PK_LEN
    }
    fn secret_key_len(&self) -> usize {
        ED25519_SK_LEN + MLDSA65_SEED_LEN
    }
    fn signature_len(&self) -> usize {
        ED25519_SIG_LEN + MLDSA65_SIG_LEN
    }
    fn generate_keypair(&self) -> Result<SigKeyPair, CryptoError> {
        let ed_seed = Zeroizing::new(random_array::<32>()?);
        let ml_seed = Zeroizing::new(random_array::<32>()?);
        let mut sk = Zeroizing::new(Vec::with_capacity(self.secret_key_len()));
        sk.extend_from_slice(&*ed_seed);
        sk.extend_from_slice(&*ml_seed);
        SigKeyPair::from_secret_key(self.id(), &sk)
    }
    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if secret_key.len() != self.secret_key_len() {
            return Err(CryptoError::KeyLength);
        }
        let domain_msg = hybrid_domain_message(self.id(), message);
        let ed_seed = Zeroizing::new(
            <[u8; 32]>::try_from(&secret_key[..ED25519_SK_LEN])
                .map_err(|_| CryptoError::KeyLength)?,
        );
        let ml_seed = Zeroizing::new(
            <[u8; 32]>::try_from(&secret_key[ED25519_SK_LEN..])
                .map_err(|_| CryptoError::KeyLength)?,
        );
        let ed_sig = EdSigningKey::from_bytes(&ed_seed)
            .sign(&domain_msg)
            .to_bytes();
        let ml_sig = MlSigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from(*ml_seed))
            .sign(&domain_msg)
            .encode();
        let mut out = Vec::with_capacity(self.signature_len());
        out.extend_from_slice(&ed_sig);
        out.extend_from_slice(ml_sig.as_slice());
        Ok(out)
    }
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if public_key.len() != self.public_key_len() || signature.len() != self.signature_len() {
            return Err(CryptoError::Signature);
        }
        let domain_msg = hybrid_domain_message(self.id(), message);
        let ed_pk: [u8; 32] = public_key[..ED25519_PK_LEN]
            .try_into()
            .map_err(|_| CryptoError::Signature)?;
        let ed_sig: [u8; 64] = signature[..ED25519_SIG_LEN]
            .try_into()
            .map_err(|_| CryptoError::Signature)?;
        let ed_vk = EdVerifyingKey::from_bytes(&ed_pk).map_err(|_| CryptoError::Signature)?;
        ed_vk
            .verify_strict(&domain_msg, &EdSignature::from_bytes(&ed_sig))
            .map_err(|_| CryptoError::Signature)?;

        let ml_pk_enc = MlEncodedVerifyingKey::<MlDsa65>::try_from(&public_key[ED25519_PK_LEN..])
            .map_err(|_| CryptoError::Signature)?;
        let ml_vk = MlVerifyingKey::<MlDsa65>::decode(&ml_pk_enc);
        let ml_sig_enc = MlEncodedSignature::<MlDsa65>::try_from(&signature[ED25519_SIG_LEN..])
            .map_err(|_| CryptoError::Signature)?;
        let ml_sig = MlSignature::<MlDsa65>::decode(&ml_sig_enc).ok_or(CryptoError::Signature)?;
        ml_vk
            .verify_with_context(&domain_msg, &[], &ml_sig)
            .then_some(())
            .ok_or(CryptoError::Signature)
    }
}

struct Ed25519SlhDsa128fSuite;

impl SigSuite for Ed25519SlhDsa128fSuite {
    fn id(&self) -> SigSuiteId {
        SigSuiteId::Ed25519SlhDsaShake128f
    }
    fn public_key_len(&self) -> usize {
        ED25519_PK_LEN + SLHDSA128F_PK_LEN
    }
    fn secret_key_len(&self) -> usize {
        ED25519_SK_LEN + SLHDSA128F_SK_LEN
    }
    fn signature_len(&self) -> usize {
        ED25519_SIG_LEN + SLHDSA128F_SIG_LEN
    }
    fn generate_keypair(&self) -> Result<SigKeyPair, CryptoError> {
        let ed_seed = Zeroizing::new(random_array::<32>()?);
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let slh_sk = SlhSigningKey::<Shake128f>::new(&mut rng);
        let slh_bytes = Zeroizing::new(slh_sk.to_bytes().as_slice().to_vec());
        let mut sk = Zeroizing::new(Vec::with_capacity(self.secret_key_len()));
        sk.extend_from_slice(&*ed_seed);
        sk.extend_from_slice(&slh_bytes);
        SigKeyPair::from_secret_key(self.id(), &sk)
    }
    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if secret_key.len() != self.secret_key_len() {
            return Err(CryptoError::KeyLength);
        }
        let domain_msg = hybrid_domain_message(self.id(), message);
        let ed_seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            secret_key[..ED25519_SK_LEN]
                .try_into()
                .map_err(|_| CryptoError::KeyLength)?,
        );
        let slh_sk = SlhSigningKey::<Shake128f>::try_from(&secret_key[ED25519_SK_LEN..])
            .map_err(|_| CryptoError::KeyLength)?;
        let ed_sig = EdSigningKey::from_bytes(&ed_seed)
            .sign(&domain_msg)
            .to_bytes();
        let slh_sig = slh_sk.sign(&domain_msg).to_bytes();
        let mut out = Vec::with_capacity(self.signature_len());
        out.extend_from_slice(&ed_sig);
        out.extend_from_slice(slh_sig.as_slice());
        Ok(out)
    }
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if public_key.len() != self.public_key_len() || signature.len() != self.signature_len() {
            return Err(CryptoError::Signature);
        }
        let domain_msg = hybrid_domain_message(self.id(), message);
        let ed_pk: [u8; 32] = public_key[..ED25519_PK_LEN]
            .try_into()
            .map_err(|_| CryptoError::Signature)?;
        let ed_sig: [u8; 64] = signature[..ED25519_SIG_LEN]
            .try_into()
            .map_err(|_| CryptoError::Signature)?;
        let ed_vk = EdVerifyingKey::from_bytes(&ed_pk).map_err(|_| CryptoError::Signature)?;
        ed_vk
            .verify_strict(&domain_msg, &EdSignature::from_bytes(&ed_sig))
            .map_err(|_| CryptoError::Signature)?;

        let slh_vk = SlhVerifyingKey::<Shake128f>::try_from(&public_key[ED25519_PK_LEN..])
            .map_err(|_| CryptoError::Signature)?;
        let slh_sig = SlhSignature::<Shake128f>::try_from(&signature[ED25519_SIG_LEN..])
            .map_err(|_| CryptoError::Signature)?;
        slh_vk
            .verify(&domain_msg, &slh_sig)
            .map_err(|_| CryptoError::Signature)
    }
}

fn derive_32(prefix: &[u8], seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(prefix);
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

/// Deterministic RNG for deriving SLH-DSA keys from legacy 32-byte seeds.
struct DeterministicRng {
    buf: Zeroizing<[u8; 64]>,
    pos: usize,
}

impl DeterministicRng {
    fn new(a: &[u8; 32], b: &[u8; 32]) -> Self {
        let mut buf = Zeroizing::new([0u8; 64]);
        buf[..32].copy_from_slice(a);
        buf[32..].copy_from_slice(b);
        Self { buf, pos: 0 }
    }
}

impl rand::TryRng for DeterministicRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dst {
            if self.pos >= self.buf.len() {
                let next_a =
                    derive_32(b"credentials.drng.a\0", &self.buf[..32].try_into().unwrap());
                let next_b =
                    derive_32(b"credentials.drng.b\0", &self.buf[32..].try_into().unwrap());
                self.buf[..32].copy_from_slice(&*next_a);
                self.buf[32..].copy_from_slice(&*next_b);
                self.pos = 0;
            }
            *byte = self.buf[self.pos];
            self.pos += 1;
        }
        Ok(())
    }
}

impl rand::TryCryptoRng for DeterministicRng {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_sig_suites_sign_verify_and_fail_closed_on_either_half() {
        let message = b"credentials.crd3.sig.test";
        for &id in SigSuiteId::ALL {
            let suite = sig_suite(id);
            let kp = suite.generate_keypair().unwrap();
            assert_eq!(kp.public_key.len(), suite.public_key_len());
            assert_eq!(kp.secret_key().len(), suite.secret_key_len());

            let sig = suite.sign(kp.secret_key(), message).unwrap();
            assert_eq!(sig.len(), suite.signature_len());
            suite.verify(&kp.public_key, message, &sig).unwrap();

            // Tampering the message fails.
            assert!(suite.verify(&kp.public_key, b"other", &sig).is_err());

            // Tampering classical Ed25519 half fails.
            let mut bad_ed = sig.clone();
            bad_ed[0] ^= 0x01;
            assert!(suite.verify(&kp.public_key, message, &bad_ed).is_err());

            // Tampering PQ half fails for hybrid suites.
            if sig.len() > ED25519_SIG_LEN {
                let mut bad_pq = sig.clone();
                bad_pq[ED25519_SIG_LEN] ^= 0x01;
                assert!(suite.verify(&kp.public_key, message, &bad_pq).is_err());
            }

            // Round-tripping secret key reproduces identical public key.
            let reloaded = SigKeyPair::from_secret_key(id, kp.secret_key()).unwrap();
            assert_eq!(reloaded.public_key, kp.public_key);
        }
    }

    #[test]
    fn deterministic_master_seed_derivation_is_stable() {
        let seed = [0x42u8; 32];
        for id in [
            SigSuiteId::Ed25519MlDsa65,
            SigSuiteId::Ed25519SlhDsaShake128f,
        ] {
            let k1 = SigKeyPair::derive_from_master_seed(id, &seed).unwrap();
            let k2 = SigKeyPair::derive_from_master_seed(id, &seed).unwrap();
            assert_eq!(k1.public_key, k2.public_key);
            let sig = sig_suite(id).sign(k1.secret_key(), b"checkpoint").unwrap();
            sig_suite(id)
                .verify(&k2.public_key, b"checkpoint", &sig)
                .unwrap();
        }
    }
}
