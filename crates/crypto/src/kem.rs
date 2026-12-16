//! Crypto-agile KEM suite registry for CRD3.
//!
//! Provides a trait-based [`KemSuite`] registry supporting variable-length
//! encapsulation keys, decapsulation keys, and ciphertexts:
//! - [`KemSuiteId::XWing768`] (`xwing-768`): fast hybrid X25519 + ML-KEM-768
//! - [`KemSuiteId::X25519MlKem1024`] (`x25519-mlkem1024`): X25519 + ML-KEM-1024
//! - [`KemSuiteId::X25519MlKem768Hqc192`] (`x25519-mlkem768-hqc192`):
//!   **Lattice-Hedged multi-assumption KEM** combining ECC (X25519) +
//!   structured lattice (FIPS 203 ML-KEM-768) + code-based (FIPS 207 HQC-192).
//!
//! Multi-KEM combiners hash all component shared secrets, ciphertexts, and
//! public keys under a suite-specific domain prefix with SHA3-256.

use std::fmt;

use hqc_kem::{hqc192, Hqc192};
use ml_kem::kem::{
    Decapsulate as MlDecapsulate, Encapsulate as MlEncapsulate, KeyExport as MlKeyExport,
};
use ml_kem::{MlKem1024, MlKem768};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use x_wing::kem::Kem as _;
use zeroize::Zeroizing;

use crate::random::random_array;
use crate::CryptoError;

const X25519_KEY_LEN: usize = 32;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const MLKEM1024_EK_LEN: usize = 1568;
const MLKEM1024_CT_LEN: usize = 1568;
const MLKEM_SEED_LEN: usize = 64;
const HQC192_SEED_LEN: usize = 32;

const XWING768_EK_LEN: usize = 1216;
const XWING768_DK_LEN: usize = 32;
const XWING768_CT_LEN: usize = 1120;

const MLKEM1024_HYBRID_EK_LEN: usize = X25519_KEY_LEN + MLKEM1024_EK_LEN;
const MLKEM1024_HYBRID_DK_LEN: usize = X25519_KEY_LEN + MLKEM_SEED_LEN;
const MLKEM1024_HYBRID_CT_LEN: usize = X25519_KEY_LEN + MLKEM1024_CT_LEN;

const HEDGED_EK_LEN: usize = X25519_KEY_LEN + MLKEM768_EK_LEN + hqc192::PUBLIC_KEY_SIZE;
const HEDGED_DK_LEN: usize = X25519_KEY_LEN + MLKEM_SEED_LEN + HQC192_SEED_LEN;
const HEDGED_CT_LEN: usize = X25519_KEY_LEN + MLKEM768_CT_LEN + hqc192::CIPHERTEXT_SIZE;

const DOMAIN_X25519_MLKEM1024: &[u8] = b"credentials.crd3.kem.x25519-mlkem1024.v1\0";
const DOMAIN_X25519_MLKEM768_HQC192: &[u8] = b"credentials.crd3.kem.x25519-mlkem768-hqc192.v1\0";

/// Registered KEM suites for CRD3 crypto-agile key transport.
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum KemSuiteId {
    /// Fast standard hybrid: X25519 + ML-KEM-768 (X-Wing draft-11).
    XWing768 = 0x0001,
    /// High-security structured-lattice hybrid: X25519 + ML-KEM-1024 (FIPS 203).
    X25519MlKem1024 = 0x0002,
    /// Lattice-hedged multi-assumption hybrid: X25519 + ML-KEM-768 (FIPS 203)
    /// + HQC-192 (FIPS 207 code-based KEM).
    X25519MlKem768Hqc192 = 0x0003,
}

impl KemSuiteId {
    pub const ALL: &'static [KemSuiteId] = &[
        Self::XWing768,
        Self::X25519MlKem1024,
        Self::X25519MlKem768Hqc192,
    ];

    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XWing768 => "xwing-768",
            Self::X25519MlKem1024 => "x25519-mlkem1024",
            Self::X25519MlKem768Hqc192 => "x25519-mlkem768-hqc192",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "xwing-768" => Some(Self::XWing768),
            "x25519-mlkem1024" => Some(Self::X25519MlKem1024),
            "x25519-mlkem768-hqc192" => Some(Self::X25519MlKem768Hqc192),
            _ => None,
        }
    }

    pub const fn crd3_wrap_alg(self) -> &'static str {
        match self {
            Self::XWing768 => "crd3-xwing-768-aes-256-gcm-v1",
            Self::X25519MlKem1024 => "crd3-x25519-mlkem1024-aes-256-gcm-v1",
            Self::X25519MlKem768Hqc192 => "crd3-x25519-mlkem768-hqc192-aes-256-gcm-v1",
        }
    }

    pub fn from_crd3_wrap_alg(alg: &str) -> Option<Self> {
        match alg {
            "crd3-xwing-768-aes-256-gcm-v1" => Some(Self::XWing768),
            "crd3-x25519-mlkem1024-aes-256-gcm-v1" => Some(Self::X25519MlKem1024),
            "crd3-x25519-mlkem768-hqc192-aes-256-gcm-v1" => Some(Self::X25519MlKem768Hqc192),
            _ => None,
        }
    }
}

/// A customer-generated keypair for a [`KemSuiteId`].
///
/// The decapsulation key is wiped on drop and redacted from `Debug`.
pub struct KemKeyPair {
    pub suite: KemSuiteId,
    pub encapsulation_key: Vec<u8>,
    decapsulation_key: Zeroizing<Vec<u8>>,
}

impl KemKeyPair {
    pub fn decapsulation_key(&self) -> &[u8] {
        &self.decapsulation_key
    }
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("suite", &self.suite)
            .field("encapsulation_key_len", &self.encapsulation_key.len())
            .field("decapsulation_key", &"<redacted>")
            .finish()
    }
}

/// Trait implemented by every registered CRD3 KEM suite.
pub trait KemSuite: Send + Sync {
    fn id(&self) -> KemSuiteId;
    fn name(&self) -> &'static str {
        self.id().as_str()
    }
    fn encapsulation_key_len(&self) -> usize;
    fn decapsulation_key_len(&self) -> usize;
    fn encapsulation_len(&self) -> usize;
    fn generate_keypair(&self) -> Result<KemKeyPair, CryptoError>;
    fn encapsulate(
        &self,
        encapsulation_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError>;
    fn decapsulate(
        &self,
        decapsulation_key: &[u8],
        encapsulation: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError>;
}

/// Look up the static [`KemSuite`] implementation for a [`KemSuiteId`].
pub fn kem_suite(id: KemSuiteId) -> &'static dyn KemSuite {
    match id {
        KemSuiteId::XWing768 => &XWING_768_SUITE,
        KemSuiteId::X25519MlKem1024 => &X25519_MLKEM1024_SUITE,
        KemSuiteId::X25519MlKem768Hqc192 => &X25519_MLKEM768_HQC192_SUITE,
    }
}

static XWING_768_SUITE: XWing768Suite = XWing768Suite;
static X25519_MLKEM1024_SUITE: X25519MlKem1024Suite = X25519MlKem1024Suite;
static X25519_MLKEM768_HQC192_SUITE: X25519MlKem768Hqc192Suite = X25519MlKem768Hqc192Suite;

struct XWing768Suite;

impl KemSuite for XWing768Suite {
    fn id(&self) -> KemSuiteId {
        KemSuiteId::XWing768
    }

    fn encapsulation_key_len(&self) -> usize {
        XWING768_EK_LEN
    }

    fn decapsulation_key_len(&self) -> usize {
        XWING768_DK_LEN
    }

    fn encapsulation_len(&self) -> usize {
        XWING768_CT_LEN
    }

    fn generate_keypair(&self) -> Result<KemKeyPair, CryptoError> {
        let (sk, pk) = x_wing::XWingKem::generate_keypair();
        Ok(KemKeyPair {
            suite: self.id(),
            encapsulation_key: pk.to_bytes().as_slice().to_vec(),
            decapsulation_key: Zeroizing::new(sk.as_bytes().to_vec()),
        })
    }

    fn encapsulate(
        &self,
        encapsulation_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
        let pk = x_wing::EncapsulationKey::try_from(encapsulation_key)
            .map_err(|_| CryptoError::Hybrid)?;
        let (ct, shared) = pk.encapsulate();
        let ss = arr32_from_slice(shared.as_slice())?;
        Ok((ct.as_slice().to_vec(), ss))
    }

    fn decapsulate(
        &self,
        decapsulation_key: &[u8],
        encapsulation: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let seed = Zeroizing::new(
            <[u8; 32]>::try_from(decapsulation_key).map_err(|_| CryptoError::KeyLength)?,
        );
        let sk = x_wing::DecapsulationKey::from(*seed);
        let shared = sk
            .decapsulate_slice(encapsulation)
            .map_err(|_| CryptoError::Hybrid)?;
        arr32_from_slice(shared.as_slice())
    }
}

struct X25519MlKem1024Suite;

impl KemSuite for X25519MlKem1024Suite {
    fn id(&self) -> KemSuiteId {
        KemSuiteId::X25519MlKem1024
    }

    fn encapsulation_key_len(&self) -> usize {
        MLKEM1024_HYBRID_EK_LEN
    }

    fn decapsulation_key_len(&self) -> usize {
        MLKEM1024_HYBRID_DK_LEN
    }

    fn encapsulation_len(&self) -> usize {
        MLKEM1024_HYBRID_CT_LEN
    }

    fn generate_keypair(&self) -> Result<KemKeyPair, CryptoError> {
        let x_seed = Zeroizing::new(random_array::<32>()?);
        let ml_seed = Zeroizing::new(random_array::<64>()?);
        keygen_x25519_mlkem1024(&x_seed, &ml_seed)
    }

    fn encapsulate(
        &self,
        encapsulation_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
        if encapsulation_key.len() != MLKEM1024_HYBRID_EK_LEN {
            return Err(CryptoError::KeyLength);
        }
        let pk_x_bytes: [u8; 32] = encapsulation_key[..X25519_KEY_LEN]
            .try_into()
            .map_err(|_| CryptoError::KeyLength)?;
        let pk_ml_bytes = &encapsulation_key[X25519_KEY_LEN..];

        let pk_x = X25519PublicKey::from(pk_x_bytes);
        let ephem_seed = Zeroizing::new(random_array::<32>()?);
        let ephem_sk = X25519StaticSecret::from(*ephem_seed);
        let ct_x = X25519PublicKey::from(&ephem_sk).to_bytes();
        let ss_x = Zeroizing::new(ephem_sk.diffie_hellman(&pk_x).to_bytes());
        ensure_nonzero(&ss_x)?;

        let ml_key_arr =
            ml_kem::array::Array::try_from(pk_ml_bytes).map_err(|_| CryptoError::Hybrid)?;
        let ek_ml = ml_kem::EncapsulationKey::<MlKem1024>::new(&ml_key_arr)
            .map_err(|_| CryptoError::Hybrid)?;
        let (ct_ml, ss_ml) = ek_ml.encapsulate();
        let ss_ml_bytes = arr32_from_slice(ss_ml.as_slice())?;

        let combined = combine_x25519_mlkem1024(
            &ss_ml_bytes,
            &ss_x,
            ct_ml.as_slice(),
            &ct_x,
            pk_ml_bytes,
            &pk_x_bytes,
        );
        let mut ct = Vec::with_capacity(MLKEM1024_HYBRID_CT_LEN);
        ct.extend_from_slice(&ct_x);
        ct.extend_from_slice(ct_ml.as_slice());
        Ok((ct, combined))
    }

    fn decapsulate(
        &self,
        decapsulation_key: &[u8],
        encapsulation: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if decapsulation_key.len() != MLKEM1024_HYBRID_DK_LEN {
            return Err(CryptoError::KeyLength);
        }
        if encapsulation.len() != MLKEM1024_HYBRID_CT_LEN {
            return Err(CryptoError::Hybrid);
        }
        let x_seed = Zeroizing::new(
            <[u8; 32]>::try_from(&decapsulation_key[..X25519_KEY_LEN])
                .map_err(|_| CryptoError::KeyLength)?,
        );
        let ml_seed = Zeroizing::new(
            <[u8; 64]>::try_from(&decapsulation_key[X25519_KEY_LEN..])
                .map_err(|_| CryptoError::KeyLength)?,
        );

        let sk_x = X25519StaticSecret::from(*x_seed);
        let pk_x_bytes = X25519PublicKey::from(&sk_x).to_bytes();
        let ct_x: [u8; 32] = encapsulation[..X25519_KEY_LEN]
            .try_into()
            .map_err(|_| CryptoError::Hybrid)?;
        let ss_x = Zeroizing::new(sk_x.diffie_hellman(&X25519PublicKey::from(ct_x)).to_bytes());
        ensure_nonzero(&ss_x)?;

        let dk_ml =
            ml_kem::DecapsulationKey::<MlKem1024>::from_seed(ml_kem::array::Array::from(*ml_seed));
        let pk_ml_bytes = dk_ml.encapsulation_key().to_bytes();
        let ct_ml_arr = ml_kem::array::Array::try_from(&encapsulation[X25519_KEY_LEN..])
            .map_err(|_| CryptoError::Hybrid)?;
        let ss_ml = dk_ml.decapsulate(&ct_ml_arr);
        let ss_ml_bytes = arr32_from_slice(ss_ml.as_slice())?;

        Ok(combine_x25519_mlkem1024(
            &ss_ml_bytes,
            &ss_x,
            ct_ml_arr.as_slice(),
            &ct_x,
            pk_ml_bytes.as_slice(),
            &pk_x_bytes,
        ))
    }
}

struct X25519MlKem768Hqc192Suite;

impl KemSuite for X25519MlKem768Hqc192Suite {
    fn id(&self) -> KemSuiteId {
        KemSuiteId::X25519MlKem768Hqc192
    }

    fn encapsulation_key_len(&self) -> usize {
        HEDGED_EK_LEN
    }

    fn decapsulation_key_len(&self) -> usize {
        HEDGED_DK_LEN
    }

    fn encapsulation_len(&self) -> usize {
        HEDGED_CT_LEN
    }

    fn generate_keypair(&self) -> Result<KemKeyPair, CryptoError> {
        let x_seed = Zeroizing::new(random_array::<32>()?);
        let ml_seed = Zeroizing::new(random_array::<64>()?);
        let hqc_seed = Zeroizing::new(random_array::<32>()?);
        keygen_x25519_mlkem768_hqc192(&x_seed, &ml_seed, &hqc_seed)
    }

    fn encapsulate(
        &self,
        encapsulation_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
        if encapsulation_key.len() != HEDGED_EK_LEN {
            return Err(CryptoError::KeyLength);
        }
        let pk_x_bytes: [u8; 32] = encapsulation_key[..X25519_KEY_LEN]
            .try_into()
            .map_err(|_| CryptoError::KeyLength)?;
        let pk_ml_bytes = &encapsulation_key[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN];
        let pk_hqc_bytes = &encapsulation_key[X25519_KEY_LEN + MLKEM768_EK_LEN..];

        let pk_x = X25519PublicKey::from(pk_x_bytes);
        let ephem_seed = Zeroizing::new(random_array::<32>()?);
        let ephem_sk = X25519StaticSecret::from(*ephem_seed);
        let ct_x = X25519PublicKey::from(&ephem_sk).to_bytes();
        let ss_x = Zeroizing::new(ephem_sk.diffie_hellman(&pk_x).to_bytes());
        ensure_nonzero(&ss_x)?;

        let ml_key_arr =
            ml_kem::array::Array::try_from(pk_ml_bytes).map_err(|_| CryptoError::Hybrid)?;
        let ek_ml = ml_kem::EncapsulationKey::<MlKem768>::new(&ml_key_arr)
            .map_err(|_| CryptoError::Hybrid)?;
        let (ct_ml, ss_ml) = ek_ml.encapsulate();
        let ss_ml_bytes = arr32_from_slice(ss_ml.as_slice())?;

        let ek_hqc =
            hqc192::EncapsulationKey::try_from(pk_hqc_bytes).map_err(|_| CryptoError::Hybrid)?;
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let (ct_hqc, ss_hqc) = ek_hqc.encapsulate(&mut rng);
        let ss_hqc_bytes = arr32_from_slice(ss_hqc.as_ref())?;

        let combined = combine_x25519_mlkem768_hqc192(
            &ss_hqc_bytes,
            &ss_ml_bytes,
            &ss_x,
            ct_hqc.as_ref(),
            ct_ml.as_slice(),
            &ct_x,
            pk_hqc_bytes,
            pk_ml_bytes,
            &pk_x_bytes,
        );
        let mut ct = Vec::with_capacity(HEDGED_CT_LEN);
        ct.extend_from_slice(&ct_x);
        ct.extend_from_slice(ct_ml.as_slice());
        ct.extend_from_slice(ct_hqc.as_ref());
        Ok((ct, combined))
    }

    fn decapsulate(
        &self,
        decapsulation_key: &[u8],
        encapsulation: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if decapsulation_key.len() != HEDGED_DK_LEN {
            return Err(CryptoError::KeyLength);
        }
        if encapsulation.len() != HEDGED_CT_LEN {
            return Err(CryptoError::Hybrid);
        }
        let x_seed = Zeroizing::new(
            <[u8; 32]>::try_from(&decapsulation_key[..X25519_KEY_LEN])
                .map_err(|_| CryptoError::KeyLength)?,
        );
        let ml_seed = Zeroizing::new(
            <[u8; 64]>::try_from(
                &decapsulation_key[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM_SEED_LEN],
            )
            .map_err(|_| CryptoError::KeyLength)?,
        );
        let hqc_seed = Zeroizing::new(
            <[u8; 32]>::try_from(&decapsulation_key[X25519_KEY_LEN + MLKEM_SEED_LEN..])
                .map_err(|_| CryptoError::KeyLength)?,
        );

        let sk_x = X25519StaticSecret::from(*x_seed);
        let pk_x_bytes = X25519PublicKey::from(&sk_x).to_bytes();
        let ct_x: [u8; 32] = encapsulation[..X25519_KEY_LEN]
            .try_into()
            .map_err(|_| CryptoError::Hybrid)?;
        let ss_x = Zeroizing::new(sk_x.diffie_hellman(&X25519PublicKey::from(ct_x)).to_bytes());
        ensure_nonzero(&ss_x)?;

        let dk_ml =
            ml_kem::DecapsulationKey::<MlKem768>::from_seed(ml_kem::array::Array::from(*ml_seed));
        let pk_ml_bytes = dk_ml.encapsulation_key().to_bytes();
        let ct_ml_arr = ml_kem::array::Array::try_from(
            &encapsulation[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_CT_LEN],
        )
        .map_err(|_| CryptoError::Hybrid)?;
        let ss_ml = dk_ml.decapsulate(&ct_ml_arr);
        let ss_ml_bytes = arr32_from_slice(ss_ml.as_slice())?;

        let (ek_hqc, dk_hqc) = Hqc192::generate_key_deterministic(&hqc_seed);
        let ct_hqc =
            hqc192::Ciphertext::try_from(&encapsulation[X25519_KEY_LEN + MLKEM768_CT_LEN..])
                .map_err(|_| CryptoError::Hybrid)?;
        let ss_hqc = dk_hqc.decapsulate(&ct_hqc);
        let ss_hqc_bytes = arr32_from_slice(ss_hqc.as_ref())?;

        Ok(combine_x25519_mlkem768_hqc192(
            &ss_hqc_bytes,
            &ss_ml_bytes,
            &ss_x,
            ct_hqc.as_ref(),
            ct_ml_arr.as_slice(),
            &ct_x,
            ek_hqc.as_ref(),
            pk_ml_bytes.as_slice(),
            &pk_x_bytes,
        ))
    }
}

fn keygen_x25519_mlkem1024(
    x_seed: &[u8; 32],
    ml_seed: &[u8; 64],
) -> Result<KemKeyPair, CryptoError> {
    let sk_x = X25519StaticSecret::from(*x_seed);
    let pk_x = X25519PublicKey::from(&sk_x);
    let dk_ml =
        ml_kem::DecapsulationKey::<MlKem1024>::from_seed(ml_kem::array::Array::from(*ml_seed));
    let pk_ml = dk_ml.encapsulation_key().to_bytes();

    let mut ek = Vec::with_capacity(MLKEM1024_HYBRID_EK_LEN);
    ek.extend_from_slice(pk_x.as_bytes());
    ek.extend_from_slice(pk_ml.as_slice());

    let mut dk = Zeroizing::new(Vec::with_capacity(MLKEM1024_HYBRID_DK_LEN));
    dk.extend_from_slice(x_seed);
    dk.extend_from_slice(ml_seed);
    Ok(KemKeyPair {
        suite: KemSuiteId::X25519MlKem1024,
        encapsulation_key: ek,
        decapsulation_key: dk,
    })
}

fn keygen_x25519_mlkem768_hqc192(
    x_seed: &[u8; 32],
    ml_seed: &[u8; 64],
    hqc_seed: &[u8; 32],
) -> Result<KemKeyPair, CryptoError> {
    let sk_x = X25519StaticSecret::from(*x_seed);
    let pk_x = X25519PublicKey::from(&sk_x);
    let dk_ml =
        ml_kem::DecapsulationKey::<MlKem768>::from_seed(ml_kem::array::Array::from(*ml_seed));
    let pk_ml = dk_ml.encapsulation_key().to_bytes();
    let (ek_hqc, _dk_hqc) = Hqc192::generate_key_deterministic(hqc_seed);

    let mut ek = Vec::with_capacity(HEDGED_EK_LEN);
    ek.extend_from_slice(pk_x.as_bytes());
    ek.extend_from_slice(pk_ml.as_slice());
    ek.extend_from_slice(ek_hqc.as_ref());

    let mut dk = Zeroizing::new(Vec::with_capacity(HEDGED_DK_LEN));
    dk.extend_from_slice(x_seed);
    dk.extend_from_slice(ml_seed);
    dk.extend_from_slice(hqc_seed);
    Ok(KemKeyPair {
        suite: KemSuiteId::X25519MlKem768Hqc192,
        encapsulation_key: ek,
        decapsulation_key: dk,
    })
}

fn combine_x25519_mlkem1024(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem: &[u8],
    ct_x25519: &[u8; 32],
    pk_mlkem: &[u8],
    pk_x25519: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_X25519_MLKEM1024);
    hasher.update(ss_mlkem);
    hasher.update(ss_x25519);
    hasher.update(ct_mlkem);
    hasher.update(ct_x25519);
    hasher.update(pk_mlkem);
    hasher.update(pk_x25519);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

#[allow(clippy::too_many_arguments)]
fn combine_x25519_mlkem768_hqc192(
    ss_hqc: &[u8; 32],
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_hqc: &[u8],
    ct_mlkem: &[u8],
    ct_x25519: &[u8; 32],
    pk_hqc: &[u8],
    pk_mlkem: &[u8],
    pk_x25519: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_X25519_MLKEM768_HQC192);
    hasher.update(ss_hqc);
    hasher.update(ss_mlkem);
    hasher.update(ss_x25519);
    hasher.update(ct_hqc);
    hasher.update(ct_mlkem);
    hasher.update(ct_x25519);
    hasher.update(pk_hqc);
    hasher.update(pk_mlkem);
    hasher.update(pk_x25519);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

fn ensure_nonzero(shared: &[u8; 32]) -> Result<(), CryptoError> {
    let mut acc = 0u8;
    for byte in shared {
        acc |= byte;
    }
    if acc == 0 {
        Err(CryptoError::Hybrid)
    } else {
        Ok(())
    }
}

fn arr32_from_slice(slice: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if slice.len() != 32 {
        return Err(CryptoError::Hybrid);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(slice);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_kem_suites_round_trip_and_match_declared_sizes() {
        for &id in KemSuiteId::ALL {
            let suite = kem_suite(id);
            let pair = suite.generate_keypair().unwrap();
            assert_eq!(pair.suite, id);
            assert_eq!(pair.encapsulation_key.len(), suite.encapsulation_key_len());
            assert_eq!(
                pair.decapsulation_key().len(),
                suite.decapsulation_key_len()
            );
            assert!(!format!("{pair:?}").contains("0x"));

            let (ct, ss_enc) = suite.encapsulate(&pair.encapsulation_key).unwrap();
            assert_eq!(ct.len(), suite.encapsulation_len());
            let ss_dec = suite.decapsulate(pair.decapsulation_key(), &ct).unwrap();
            assert_eq!(ss_enc.as_slice(), ss_dec.as_slice());
        }
    }

    #[test]
    fn lattice_hedged_kem_tampering_any_component_changes_shared_secret() {
        let suite = kem_suite(KemSuiteId::X25519MlKem768Hqc192);
        let pair = suite.generate_keypair().unwrap();
        let (ct, ss_honest) = suite.encapsulate(&pair.encapsulation_key).unwrap();

        // Flip 1 bit in X25519, ML-KEM-768, and HQC-192 sub-ciphertexts respectively.
        for offset in [0usize, X25519_KEY_LEN, X25519_KEY_LEN + MLKEM768_CT_LEN] {
            let mut tampered = ct.clone();
            tampered[offset] ^= 0x01;
            let ss_tampered = suite
                .decapsulate(pair.decapsulation_key(), &tampered)
                .unwrap();
            assert_ne!(
                ss_tampered.as_slice(),
                ss_honest.as_slice(),
                "tampering offset {offset} must change combined shared secret"
            );
        }
    }

    #[test]
    fn deterministic_kats_for_crd3_multi_kem_combiners() {
        // Deterministic X25519 + ML-KEM-1024 KAT
        let kp_1024 = keygen_x25519_mlkem1024(&[0x11; 32], &[0x22; 64]).unwrap();
        let pk_x =
            X25519PublicKey::from(<[u8; 32]>::try_from(&kp_1024.encapsulation_key[..32]).unwrap());
        let ephem_sk = X25519StaticSecret::from([0x33; 32]);
        let ct_x = X25519PublicKey::from(&ephem_sk).to_bytes();
        let ss_x = ephem_sk.diffie_hellman(&pk_x).to_bytes();
        let ml_key_arr = ml_kem::array::Array::try_from(&kp_1024.encapsulation_key[32..]).unwrap();
        let ek_ml = ml_kem::EncapsulationKey::<MlKem1024>::new(&ml_key_arr).unwrap();
        let m = ml_kem::array::Array::try_from([0x44u8; 32].as_slice()).unwrap();
        let (ct_ml, ss_ml) = ek_ml.encapsulate_deterministic(&m);
        let ss_ml_arr = arr32_from_slice(ss_ml.as_slice()).unwrap();
        let ss_enc = combine_x25519_mlkem1024(
            &ss_ml_arr,
            &ss_x,
            ct_ml.as_slice(),
            &ct_x,
            &kp_1024.encapsulation_key[32..],
            &kp_1024.encapsulation_key[..32].try_into().unwrap(),
        );
        let mut ct_1024 = Vec::with_capacity(MLKEM1024_HYBRID_CT_LEN);
        ct_1024.extend_from_slice(&ct_x);
        ct_1024.extend_from_slice(ct_ml.as_slice());
        let ss_dec = kem_suite(KemSuiteId::X25519MlKem1024)
            .decapsulate(kp_1024.decapsulation_key(), &ct_1024)
            .unwrap();
        assert_eq!(ss_enc.as_slice(), ss_dec.as_slice());

        // Deterministic X25519 + ML-KEM-768 + HQC-192 KAT
        let kp_hedged =
            keygen_x25519_mlkem768_hqc192(&[0x51; 32], &[0x52; 64], &[0x53; 32]).unwrap();
        let pk_x = X25519PublicKey::from(
            <[u8; 32]>::try_from(&kp_hedged.encapsulation_key[..32]).unwrap(),
        );
        let ephem_sk = X25519StaticSecret::from([0x54; 32]);
        let ct_x = X25519PublicKey::from(&ephem_sk).to_bytes();
        let ss_x = ephem_sk.diffie_hellman(&pk_x).to_bytes();
        let pk_ml = &kp_hedged.encapsulation_key[32..32 + MLKEM768_EK_LEN];
        let pk_hqc = &kp_hedged.encapsulation_key[32 + MLKEM768_EK_LEN..];
        let ek_ml = ml_kem::EncapsulationKey::<MlKem768>::new(
            &ml_kem::array::Array::try_from(pk_ml).unwrap(),
        )
        .unwrap();
        let m_ml = ml_kem::array::Array::try_from([0x55u8; 32].as_slice()).unwrap();
        let (ct_ml, ss_ml) = ek_ml.encapsulate_deterministic(&m_ml);
        let ss_ml_arr = arr32_from_slice(ss_ml.as_slice()).unwrap();
        let ek_hqc = hqc192::EncapsulationKey::try_from(pk_hqc).unwrap();
        let (ct_hqc, ss_hqc) = ek_hqc
            .encapsulate_deterministic(
                &[0x56u8; hqc192::MESSAGE_SIZE],
                &[0x57u8; hqc192::SALT_SIZE],
            )
            .unwrap();
        let ss_hqc_arr = arr32_from_slice(ss_hqc.as_ref()).unwrap();
        let ss_enc_h = combine_x25519_mlkem768_hqc192(
            &ss_hqc_arr,
            &ss_ml_arr,
            &ss_x,
            ct_hqc.as_ref(),
            ct_ml.as_slice(),
            &ct_x,
            pk_hqc,
            pk_ml,
            &kp_hedged.encapsulation_key[..32].try_into().unwrap(),
        );
        let mut ct_h = Vec::with_capacity(HEDGED_CT_LEN);
        ct_h.extend_from_slice(&ct_x);
        ct_h.extend_from_slice(ct_ml.as_slice());
        ct_h.extend_from_slice(ct_hqc.as_ref());
        let ss_dec_h = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
            .decapsulate(kp_hedged.decapsulation_key(), &ct_h)
            .unwrap();
        assert_eq!(ss_enc_h.as_slice(), ss_dec_h.as_slice());
        // Determinism check: decapsulating again produces identical bytes.
        let ss_dec_h2 = kem_suite(KemSuiteId::X25519MlKem768Hqc192)
            .decapsulate(kp_hedged.decapsulation_key(), &ct_h)
            .unwrap();
        assert_eq!(ss_dec_h.as_slice(), ss_dec_h2.as_slice());
    }
}
