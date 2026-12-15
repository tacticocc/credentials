//! CRD3, the crypto-agile end-to-end secret encoding.
//!
//! Extends CRD2 with a versioned [`KemSuiteId`] bound into both payload and
//! DEK-wrap associated data (`CRD3` magic). Supports fast hybrid (`xwing-768`,
//! `x25519-mlkem1024`) and lattice-hedged multi-assumption
//! (`x25519-mlkem768-hqc192`) profiles, plus zero-knowledge client/injector
//! rewrap from `CRD2` to `CRD3`.

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aad::{dek_aad_crd3, payload_aad_crd3};
use crate::aead::{open, seal};
use crate::crd2::{open_e2e, E2eSealed, E2E_DEK_WRAP_ALG};
use crate::envelope::{VersionIds, HARD_MAX_SECRET_BYTES};
use crate::kem::{kem_suite, KemSuiteId};
use crate::random::random_array;
use crate::CryptoError;

/// Ciphertext columns for one CRD3 crypto-agile end-to-end secret version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Crd3Sealed {
    pub suite: KemSuiteId,
    pub workspace_key_id: Uuid,
    pub payload_nonce: [u8; 12],
    pub payload_ciphertext: Vec<u8>,
    pub dek_wrap_nonce: [u8; 12],
    pub dek_wrapped: Vec<u8>,
    pub encapsulation: Vec<u8>,
    pub plaintext_len: usize,
}

impl Crd3Sealed {
    pub const fn dek_wrap_alg(&self) -> &'static str {
        self.suite.crd3_wrap_alg()
    }

    pub fn to_e2e_sealed(&self) -> E2eSealed {
        E2eSealed {
            workspace_key_id: self.workspace_key_id,
            payload_nonce: self.payload_nonce,
            payload_ciphertext: self.payload_ciphertext.clone(),
            dek_wrap_nonce: self.dek_wrap_nonce,
            dek_wrapped: self.dek_wrapped.clone(),
            encapsulation: self.encapsulation.clone(),
            plaintext_len: self.plaintext_len,
        }
    }
}

/// Seal `plaintext` under a CRD3 [`KemSuiteId`] to a customer encapsulation key.
pub fn seal_crd3(
    suite_id: KemSuiteId,
    encapsulation_key: &[u8],
    workspace_key_id: Uuid,
    ids: VersionIds,
    plaintext: &[u8],
    max_bytes: usize,
) -> Result<Crd3Sealed, CryptoError> {
    let max_bytes = max_bytes.min(HARD_MAX_SECRET_BYTES);
    if plaintext.is_empty() || plaintext.len() > max_bytes {
        return Err(CryptoError::SecretLength);
    }
    let suite = kem_suite(suite_id);
    if encapsulation_key.len() != suite.encapsulation_key_len() {
        return Err(CryptoError::KeyLength);
    }
    let dek = Zeroizing::new(random_array::<32>()?);
    let payload_nonce: [u8; 12] = random_array()?;
    let payload_aad = payload_aad_crd3(
        ids.workspace_id,
        ids.secret_id,
        ids.version_id,
        suite_id.code(),
    );
    let payload_ciphertext = seal(&dek, &payload_nonce, plaintext, &payload_aad)?;

    let (encapsulation, shared_secret) = suite.encapsulate(encapsulation_key)?;
    if encapsulation.len() != suite.encapsulation_len() {
        return Err(CryptoError::Hybrid);
    }
    let dek_wrap_nonce: [u8; 12] = random_array()?;
    let wrap_aad = dek_aad_crd3(
        ids.workspace_id,
        ids.secret_id,
        ids.version_id,
        workspace_key_id,
        suite_id.code(),
    );
    let dek_wrapped = seal(&shared_secret, &dek_wrap_nonce, dek.as_slice(), &wrap_aad)?;

    Ok(Crd3Sealed {
        suite: suite_id,
        workspace_key_id,
        payload_nonce,
        payload_ciphertext,
        dek_wrap_nonce,
        dek_wrapped,
        encapsulation,
        plaintext_len: plaintext.len(),
    })
}

/// Open a CRD3 row with the customer's decapsulation key for `sealed.suite`.
pub fn open_crd3(
    decapsulation_key: &[u8],
    sealed: &Crd3Sealed,
    ids: VersionIds,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let suite = kem_suite(sealed.suite);
    if decapsulation_key.len() != suite.decapsulation_key_len() {
        return Err(CryptoError::KeyLength);
    }
    if sealed.encapsulation.len() != suite.encapsulation_len() {
        return Err(CryptoError::Hybrid);
    }
    let shared_secret = suite.decapsulate(decapsulation_key, &sealed.encapsulation)?;
    let wrap_aad = dek_aad_crd3(
        ids.workspace_id,
        ids.secret_id,
        ids.version_id,
        sealed.workspace_key_id,
        sealed.suite.code(),
    );
    let dek_vec = open(
        &shared_secret,
        &sealed.dek_wrap_nonce,
        &sealed.dek_wrapped,
        &wrap_aad,
    )?;
    if dek_vec.len() != 32 {
        return Err(CryptoError::KeyLength);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_vec);
    let payload_aad = payload_aad_crd3(
        ids.workspace_id,
        ids.secret_id,
        ids.version_id,
        sealed.suite.code(),
    );
    let plaintext = open(
        &dek,
        &sealed.payload_nonce,
        &sealed.payload_ciphertext,
        &payload_aad,
    )?;
    if plaintext.len() != sealed.plaintext_len {
        return Err(CryptoError::Decrypt);
    }
    Ok(plaintext)
}

/// Open either a legacy CRD2 (`crd2-xwing-aes-256-gcm-v1`) or any CRD3
/// (`crd3-*-aes-256-gcm-v1`) end-to-end secret row.
pub fn open_e2e_any(
    dek_wrap_alg: &str,
    decapsulation_key: &[u8],
    sealed: &E2eSealed,
    ids: VersionIds,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if dek_wrap_alg == E2E_DEK_WRAP_ALG {
        let key32: &[u8; 32] = decapsulation_key
            .try_into()
            .map_err(|_| CryptoError::KeyLength)?;
        return open_e2e(key32, sealed, ids);
    }
    let suite =
        KemSuiteId::from_crd3_wrap_alg(dek_wrap_alg).ok_or(CryptoError::UnsupportedSuite)?;
    let crd3 = Crd3Sealed {
        suite,
        workspace_key_id: sealed.workspace_key_id,
        payload_nonce: sealed.payload_nonce,
        payload_ciphertext: sealed.payload_ciphertext.clone(),
        dek_wrap_nonce: sealed.dek_wrap_nonce,
        dek_wrapped: sealed.dek_wrapped.clone(),
        encapsulation: sealed.encapsulation.clone(),
        plaintext_len: sealed.plaintext_len,
    };
    open_crd3(decapsulation_key, &crd3, ids)
}

/// Zero-knowledge client/injector upgrade from a legacy CRD2 row to CRD3.
///
/// Opens the CRD2 ciphertext locally under `old_decapsulation_key`, re-seals
/// the plaintext under `target_suite` with a fresh `new_version_id`, and wipes
/// all intermediate plaintext bytes via `Zeroizing`.
#[allow(clippy::too_many_arguments)]
pub fn rewrap_crd2_to_crd3(
    old_decapsulation_key: &[u8; 32],
    old_sealed: &E2eSealed,
    old_ids: VersionIds,
    target_suite: KemSuiteId,
    new_encapsulation_key: &[u8],
    new_workspace_key_id: Uuid,
    new_version_id: Uuid,
    max_bytes: usize,
) -> Result<Crd3Sealed, CryptoError> {
    let plaintext = open_e2e(old_decapsulation_key, old_sealed, old_ids)?;
    let new_ids = VersionIds {
        workspace_id: old_ids.workspace_id,
        secret_id: old_ids.secret_id,
        version_id: new_version_id,
    };
    seal_crd3(
        target_suite,
        new_encapsulation_key,
        new_workspace_key_id,
        new_ids,
        &plaintext,
        max_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd2::seal_e2e;
    use crate::hybrid::generate_hybrid_keypair;

    #[test]
    fn all_crd3_suites_seal_open_and_reject_suite_downgrade() {
        let ids = VersionIds {
            workspace_id: Uuid::now_v7(),
            secret_id: Uuid::now_v7(),
            version_id: Uuid::now_v7(),
        };
        let key_id = Uuid::now_v7();
        for &suite_id in KemSuiteId::ALL {
            let pair = kem_suite(suite_id).generate_keypair().unwrap();
            let sealed = seal_crd3(
                suite_id,
                &pair.encapsulation_key,
                key_id,
                ids,
                b"sk-crd3-canary",
                4096,
            )
            .unwrap();
            let opened = open_crd3(pair.decapsulation_key(), &sealed, ids).unwrap();
            assert_eq!(opened.as_slice(), b"sk-crd3-canary");

            // open_e2e_any dispatches transparently.
            let opened_any = open_e2e_any(
                sealed.dek_wrap_alg(),
                pair.decapsulation_key(),
                &sealed.to_e2e_sealed(),
                ids,
            )
            .unwrap();
            assert_eq!(opened_any.as_slice(), b"sk-crd3-canary");

            // Claiming CRD2 on CRD3 ciphertext fails because magic/AAD differ.
            if suite_id == KemSuiteId::XWing768 {
                assert!(open_e2e_any(
                    E2E_DEK_WRAP_ALG,
                    pair.decapsulation_key(),
                    &sealed.to_e2e_sealed(),
                    ids
                )
                .is_err());
            }
        }
    }

    #[test]
    fn rewrap_crd2_to_lattice_hedged_crd3_preserves_secret() {
        let old_pair = generate_hybrid_keypair().unwrap();
        let old_key_id = Uuid::now_v7();
        let old_ids = VersionIds {
            workspace_id: Uuid::now_v7(),
            secret_id: Uuid::now_v7(),
            version_id: Uuid::now_v7(),
        };
        let old_sealed = seal_e2e(
            &old_pair.encapsulation_key,
            old_key_id,
            old_ids,
            b"sk-legacy-to-hedged",
            4096,
        )
        .unwrap();

        let new_pair = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
            .generate_keypair()
            .unwrap();
        let new_key_id = Uuid::now_v7();
        let new_version_id = Uuid::now_v7();
        let upgraded = rewrap_crd2_to_crd3(
            old_pair.decapsulation_key(),
            &old_sealed,
            old_ids,
            KemSuiteId::X25519MlKem768Hqc192,
            &new_pair.encapsulation_key,
            new_key_id,
            new_version_id,
            4096,
        )
        .unwrap();

        let new_ids = VersionIds {
            workspace_id: old_ids.workspace_id,
            secret_id: old_ids.secret_id,
            version_id: new_version_id,
        };
        let opened = open_crd3(new_pair.decapsulation_key(), &upgraded, new_ids).unwrap();
        assert_eq!(opened.as_slice(), b"sk-legacy-to-hedged");
    }
}
