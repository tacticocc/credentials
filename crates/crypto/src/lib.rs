//! Envelope encryption for Credentials.
//!
//! The byte layout follows `docs/ENCRYPTION.md`.
//! AES-256-GCM comes from the RustCrypto `aes-gcm` crate.
//! X-Wing comes from the RustCrypto `x-wing` crate.
//! This crate does not implement a cipher, a KEM, or a combiner.
//!
//! The dev root-key file holds raw keys.
//! `CREDENTIALS_ENV=production` rejects that provider.

#![forbid(unsafe_code)]

mod aad;
mod aead;
mod crd2;
mod crd3;
mod envelope;
mod error;
mod hybrid;
mod kem;
mod kms;
mod random;
mod recovery;
mod sig;
#[cfg(test)]
mod xwing_kat;

pub use aad::{
    dek_aad, dek_aad_crd3, payload_aad, payload_aad_crd3, ALG_AES_256_GCM_V1, DEK_AAD_CRD3_LEN,
    MAGIC_CRD3, PAYLOAD_AAD_CRD3_LEN, PURPOSE_DEK, PURPOSE_PAYLOAD,
};
pub use crd2::{
    open_e2e, seal_e2e, E2eSealed, E2E_DEK_WRAP_ALG, E2E_ENCAPSULATION_KEY_LEN,
    E2E_ENCAPSULATION_LEN,
};
pub use crd3::{open_crd3, open_e2e_any, rewrap_crd2_to_crd3, seal_crd3, Crd3Sealed};
pub use envelope::{
    open_secret, rewrap_dek, seal_secret, OpenSecret, SealedSecret, UnwrappedKek, VersionIds,
    DEFAULT_MAX_SECRET_BYTES, DEK_WRAP_ALG, HARD_MAX_SECRET_BYTES, PAYLOAD_ALG,
};
pub use error::CryptoError;
pub use hybrid::{
    generate_hybrid_keypair, unwrap_key, unwrap_key_with_aad, wrap_key, wrap_key_with_aad,
    HybridKeyPair, HybridWrapped,
};
pub use kem::{kem_suite, KemKeyPair, KemSuite, KemSuiteId};
pub use kms::{
    CountingProvider, DevFileRootKeys, DevPolicy, KekContext, MemoryRootKeys, RejectingRootKeys,
    RootKeyProvider, RootKeyState,
};
pub use random::random_bytes;
pub use recovery::{
    derive_kit_key, open_from_device, open_from_device_crd3, open_from_passkey, open_recovery_kit,
    open_secret_from_passkey, open_secret_recovery_kit, seal_recovery_kit,
    seal_secret_recovery_kit, seal_secret_to_passkey, seal_to_device, seal_to_device_crd3,
    seal_to_passkey, KemWrappedKey, KitParams, SymmetricWrap, KIT_MEMORY_KIB, KIT_PARALLELISM,
    KIT_TIME_COST,
};
pub use sig::{sig_suite, SigKeyPair, SigSuite, SigSuiteId};
