//! Associated data for payload encryption and DEK wrapping.
//!
//! Layouts are normative in `docs/ENCRYPTION.md`. Gateway rows use `CRD1`.
//! End-to-end rows use `CRD2`. A reader switches on the magic.

use uuid::Uuid;

pub const MAGIC: &[u8; 4] = b"CRD1";
pub const MAGIC_E2E: &[u8; 4] = b"CRD2";
pub const MAGIC_CRD3: &[u8; 4] = b"CRD3";
pub const E2E_WRAP_GENERATION: u32 = 1;
pub const PURPOSE_PAYLOAD: u8 = 0x01;
pub const PURPOSE_DEK: u8 = 0x02;
pub const ALG_AES_256_GCM_V1: u8 = 0x01;

pub const PAYLOAD_AAD_LEN: usize = 54;
pub const DEK_AAD_LEN: usize = 74;
pub const PAYLOAD_AAD_CRD3_LEN: usize = 56;
pub const DEK_AAD_CRD3_LEN: usize = 76;

/// 54-byte payload associated data.
pub fn payload_aad(workspace_id: Uuid, secret_id: Uuid, version_id: Uuid) -> [u8; PAYLOAD_AAD_LEN] {
    let mut out = [0u8; PAYLOAD_AAD_LEN];
    out[0..4].copy_from_slice(MAGIC);
    out[4] = PURPOSE_PAYLOAD;
    out[5..21].copy_from_slice(workspace_id.as_bytes());
    out[21..37].copy_from_slice(secret_id.as_bytes());
    out[37..53].copy_from_slice(version_id.as_bytes());
    out[53] = ALG_AES_256_GCM_V1;
    out
}

/// 74-byte DEK-wrap associated data.
pub fn dek_aad(
    workspace_id: Uuid,
    secret_id: Uuid,
    version_id: Uuid,
    kek_id: Uuid,
    kek_version: u32,
) -> [u8; DEK_AAD_LEN] {
    let mut out = [0u8; DEK_AAD_LEN];
    out[0..4].copy_from_slice(MAGIC);
    out[4] = PURPOSE_DEK;
    out[5..21].copy_from_slice(workspace_id.as_bytes());
    out[21..37].copy_from_slice(secret_id.as_bytes());
    out[37..53].copy_from_slice(version_id.as_bytes());
    out[53..69].copy_from_slice(kek_id.as_bytes());
    out[69..73].copy_from_slice(&kek_version.to_be_bytes());
    out[73] = ALG_AES_256_GCM_V1;
    out
}

/// 54-byte payload associated data for an end-to-end row.
pub fn payload_aad_e2e(
    workspace_id: Uuid,
    secret_id: Uuid,
    version_id: Uuid,
) -> [u8; PAYLOAD_AAD_LEN] {
    let mut out = payload_aad(workspace_id, secret_id, version_id);
    out[0..4].copy_from_slice(MAGIC_E2E);
    out
}

/// 74-byte data-key wrap associated data for an end-to-end row.
///
/// The 16-byte id is the customer workspace key, not a tenant KEK.
pub fn dek_aad_e2e(
    workspace_id: Uuid,
    secret_id: Uuid,
    version_id: Uuid,
    workspace_key_id: Uuid,
) -> [u8; DEK_AAD_LEN] {
    let mut out = [0u8; DEK_AAD_LEN];
    out[0..4].copy_from_slice(MAGIC_E2E);
    out[4] = PURPOSE_DEK;
    out[5..21].copy_from_slice(workspace_id.as_bytes());
    out[21..37].copy_from_slice(secret_id.as_bytes());
    out[37..53].copy_from_slice(version_id.as_bytes());
    out[53..69].copy_from_slice(workspace_key_id.as_bytes());
    out[69..73].copy_from_slice(&E2E_WRAP_GENERATION.to_be_bytes());
    out[73] = ALG_AES_256_GCM_V1;
    out
}

/// 56-byte payload associated data for a CRD3 crypto-agile end-to-end row.
///
/// Binds `CRD3` magic, purpose, workspace/secret/version UUIDs, payload cipher
/// (`AES-256-GCM-v1`), and the 2-byte big-endian `KemSuiteId` so a suite
/// downgrade or swap always fails AEAD authentication.
pub fn payload_aad_crd3(
    workspace_id: Uuid,
    secret_id: Uuid,
    version_id: Uuid,
    kem_suite_id: u16,
) -> [u8; PAYLOAD_AAD_CRD3_LEN] {
    let mut out = [0u8; PAYLOAD_AAD_CRD3_LEN];
    out[0..4].copy_from_slice(MAGIC_CRD3);
    out[4] = PURPOSE_PAYLOAD;
    out[5..21].copy_from_slice(workspace_id.as_bytes());
    out[21..37].copy_from_slice(secret_id.as_bytes());
    out[37..53].copy_from_slice(version_id.as_bytes());
    out[53] = ALG_AES_256_GCM_V1;
    out[54..56].copy_from_slice(&kem_suite_id.to_be_bytes());
    out
}

/// 76-byte DEK-wrap associated data for a CRD3 crypto-agile end-to-end row.
pub fn dek_aad_crd3(
    workspace_id: Uuid,
    secret_id: Uuid,
    version_id: Uuid,
    workspace_key_id: Uuid,
    kem_suite_id: u16,
) -> [u8; DEK_AAD_CRD3_LEN] {
    let mut out = [0u8; DEK_AAD_CRD3_LEN];
    out[0..4].copy_from_slice(MAGIC_CRD3);
    out[4] = PURPOSE_DEK;
    out[5..21].copy_from_slice(workspace_id.as_bytes());
    out[21..37].copy_from_slice(secret_id.as_bytes());
    out[37..53].copy_from_slice(version_id.as_bytes());
    out[53..69].copy_from_slice(workspace_key_id.as_bytes());
    out[69..73].copy_from_slice(&E2E_WRAP_GENERATION.to_be_bytes());
    out[73] = ALG_AES_256_GCM_V1;
    out[74..76].copy_from_slice(&kem_suite_id.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(s: &str) -> Uuid {
        Uuid::parse_str(s).unwrap()
    }

    #[test]
    fn payload_known_answer() {
        let aad = payload_aad(
            uuid("00000000-0000-7000-8000-000000000001"),
            uuid("00000000-0000-7000-8000-000000000002"),
            uuid("00000000-0000-7000-8000-000000000003"),
        );
        let expected = hex(
            "435244310100000000000070008000000000000001000000000000700080000000000000020000000000007000800000000000000301",
        );
        assert_eq!(aad.as_slice(), expected.as_slice());
    }

    #[test]
    fn dek_known_answer() {
        let aad = dek_aad(
            uuid("00000000-0000-7000-8000-000000000001"),
            uuid("00000000-0000-7000-8000-000000000002"),
            uuid("00000000-0000-7000-8000-000000000003"),
            uuid("00000000-0000-7000-8000-000000000004"),
            1,
        );
        let expected = hex(
            "4352443102000000000000700080000000000000010000000000007000800000000000000200000000000070008000000000000003000000000000700080000000000000040000000101",
        );
        assert_eq!(aad.as_slice(), expected.as_slice());
    }

    #[test]
    fn crd3_aad_known_answers() {
        let payload = payload_aad_crd3(
            uuid("00000000-0000-7000-8000-000000000001"),
            uuid("00000000-0000-7000-8000-000000000002"),
            uuid("00000000-0000-7000-8000-000000000003"),
            0x0003,
        );
        let expected_payload = hex(
            "4352443301000000000000700080000000000000010000000000007000800000000000000200000000000070008000000000000003010003",
        );
        assert_eq!(payload.as_slice(), expected_payload.as_slice());

        let dek = dek_aad_crd3(
            uuid("00000000-0000-7000-8000-000000000001"),
            uuid("00000000-0000-7000-8000-000000000002"),
            uuid("00000000-0000-7000-8000-000000000003"),
            uuid("00000000-0000-7000-8000-000000000004"),
            0x0003,
        );
        let expected_dek = hex(
            "43524433020000000000007000800000000000000100000000000070008000000000000002000000000000700080000000000000030000000000007000800000000000000400000001010003",
        );
        assert_eq!(dek.as_slice(), expected_dek.as_slice());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
