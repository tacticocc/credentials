//! Store seam for the gateway.
//!
//! [`MemoryStore`] backs unit tests. [`crate::sql_store::SqlStore`] is the
//! durable adapter for SQLite (local and CI on every OS) and Postgres
//! (production, and the Ubuntu CI job). Audit append and the rows it records
//! share one critical section, so a failed append does not leave a
//! half-written access.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;
use credentials_crypto::SealedSecret;
use uuid::Uuid;

use crate::audit::{commit_event, AuditDraft, AuditRecord};
use crate::policy::DeliveryPolicy;
use crate::ApiError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WrapMode {
    Gateway,
    /// Reserved for M3. Writers reject it. The column exists so a later mode
    /// does not rewrite the meaning of gateway rows.
    E2e,
}

impl WrapMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::E2e => "e2e",
        }
    }

    pub fn parse(value: &str) -> Result<Self, ApiError> {
        match value {
            "gateway" => Ok(Self::Gateway),
            "e2e" => Ok(Self::E2e),
            _ => Err(ApiError::DecryptFailed),
        }
    }
}

/// Gateway-wrapped rows carry no X-Wing encapsulation.
pub fn ensure_gateway(mode: WrapMode, encapsulation: Option<&[u8]>) -> Result<(), ApiError> {
    if mode == WrapMode::Gateway && encapsulation.is_none() {
        Ok(())
    } else {
        Err(ApiError::BadRequest)
    }
}

/// Accept a gateway row, a legacy CRD2 X-Wing row (1120-byte encapsulation),
/// or a crypto-agile CRD3 row whose `dek_wrap_alg` names a registered KEM
/// suite and whose encapsulation length matches that suite.
pub fn ensure_stored(version: &VersionRow) -> Result<(), ApiError> {
    match version.wrap_mode {
        WrapMode::Gateway => {
            ensure_gateway(version.wrap_mode, version.e2e_encapsulation.as_deref())
        }
        WrapMode::E2e => {
            let expected_len =
                if version.sealed.dek_wrap_alg == credentials_crypto::E2E_DEK_WRAP_ALG {
                    credentials_crypto::E2E_ENCAPSULATION_LEN
                } else if let Some(suite_id) =
                    credentials_crypto::KemSuiteId::from_crd3_wrap_alg(&version.sealed.dek_wrap_alg)
                {
                    credentials_crypto::kem_suite(suite_id).encapsulation_len()
                } else {
                    return Err(ApiError::BadRequest);
                };
            match version.e2e_encapsulation.as_deref() {
                Some(bytes) if bytes.len() == expected_len => Ok(()),
                _ => Err(ApiError::BadRequest),
            }
        }
    }
}

const RECIPIENT_KINDS: &[&str] = &["device", "passkey", "recovery_kit", "teammate"];

pub fn ensure_recipient(row: &RecipientRow) -> Result<(), ApiError> {
    if !RECIPIENT_KINDS.contains(&row.kind.as_str())
        || row.wrap_nonce.len() != 12
        || row.wrapped_key.is_empty()
    {
        return Err(ApiError::BadRequest);
    }
    match row.kind.as_str() {
        "device" | "teammate" => {
            let suite_name = row.kem_suite.as_deref().unwrap_or("xwing-768");
            let suite_id = credentials_crypto::KemSuiteId::from_name(suite_name)
                .ok_or(ApiError::BadRequest)?;
            let suite = credentials_crypto::kem_suite(suite_id);
            match (&row.encapsulation_key, &row.encapsulation) {
                (Some(key), Some(enc))
                    if key.len() == suite.encapsulation_key_len()
                        && enc.len() == suite.encapsulation_len() =>
                {
                    Ok(())
                }
                _ => Err(ApiError::BadRequest),
            }
        }
        "passkey" => match &row.prf_salt {
            Some(salt) if !salt.is_empty() && salt.len() <= 64 => Ok(()),
            _ => Err(ApiError::BadRequest),
        },
        "recovery_kit" => match &row.kdf_params {
            Some(params) if params.contains("memory_kib") => Ok(()),
            _ => Err(ApiError::BadRequest),
        },
        _ => Err(ApiError::BadRequest),
    }
}

pub fn ensure_workspace_key(row: &WorkspaceKeyRow) -> Result<(), ApiError> {
    let suite_id =
        credentials_crypto::KemSuiteId::from_name(&row.kem_suite).ok_or(ApiError::BadRequest)?;
    let suite = credentials_crypto::kem_suite(suite_id);
    if row.encapsulation_key.len() != suite.encapsulation_key_len() {
        return Err(ApiError::BadRequest);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct WorkspaceRow {
    pub id: Uuid,
    pub status: String,
    pub kms_key_ref: String,
    pub credential_hash: [u8; 32],
    pub audit_seq: u64,
    /// Stays true after customer key rows are deleted so retries never
    /// misreport an end-to-end workspace as cryptographically shredded.
    pub has_customer_key: bool,
    /// Unix seconds after which a `deleting` workspace reaches its terminal
    /// `shredded` or `deleted` state. `None` while the workspace is active.
    pub delete_after: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct KekRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub version: u32,
    pub status: String,
    pub wrapped_kek: Vec<u8>,
    pub kms_key_ref: String,
}

#[derive(Clone, Debug)]
pub struct SecretRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    pub status: String,
    pub secret_format: String,
    pub policy: DeliveryPolicy,
}

#[derive(Clone, Debug)]
pub struct VersionRow {
    pub id: Uuid,
    pub secret_id: Uuid,
    pub workspace_id: Uuid,
    pub version: u32,
    pub sealed: SealedSecret,
    pub kek_id: Uuid,
    pub wrap_mode: WrapMode,
    pub e2e_encapsulation: Option<Vec<u8>>,
    pub workspace_key_id: Option<Uuid>,
}

#[derive(Clone, Debug)]
pub struct AgentRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub display_name: String,
    pub status: String,
}

#[derive(Clone, Debug)]
pub struct SessionRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub agent_id: Uuid,
    pub dpop_jkt: String,
    pub scopes: Vec<String>,
    pub expires_at: u64,
    pub revoked_at: Option<u64>,
    pub token_jti: Option<Uuid>,
}

#[derive(Clone, Debug)]
pub struct RewrapJobRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub from_kek_id: Uuid,
    pub to_kek_id: Uuid,
    pub status: String,
    pub wrapped_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ByosSeatRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub provider: String,
    pub label: String,
    pub plan: String,
    pub account_hint: String,
    pub secret_name: String,
    pub secret_format: String,
    pub priority: u32,
    pub enabled: bool,
    pub cooldown_until: Option<u64>,
    pub cooldown_reason: Option<String>,
    pub token_expires_at: Option<u64>,
    pub renewal_lease_owner: Option<String>,
    pub renewal_lease_until: Option<u64>,
    pub renewal_fence: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ByosSeatUpdate {
    pub label: Option<String>,
    pub plan: Option<String>,
    pub account_hint: Option<String>,
    pub priority: Option<u32>,
    pub enabled: Option<bool>,
}

#[async_trait]
pub trait Store: Send + Sync {
    async fn insert_workspace(&self, row: WorkspaceRow, kek: KekRow) -> Result<(), ApiError>;
    async fn workspace_by_hash(&self, hash: &[u8; 32]) -> Result<WorkspaceRow, ApiError>;
    async fn workspace(&self, id: Uuid) -> Result<WorkspaceRow, ApiError>;
    async fn set_workspace_status(&self, id: Uuid, status: &str) -> Result<(), ApiError>;
    /// Move an `active` workspace to `deleting` with its shred deadline in one
    /// write. A workspace in any other state is left alone and the call
    /// returns `WorkspaceDeleting`.
    async fn schedule_workspace_deletion(
        &self,
        id: Uuid,
        delete_after: u64,
    ) -> Result<(), ApiError>;
    /// Move a `deleting` workspace back to `active` and clear the deadline.
    /// Any other state returns `BadRequest`.
    async fn cancel_workspace_deletion(&self, id: Uuid) -> Result<(), ApiError>;
    /// Revoke the presented credential hash and store a new one, with the
    /// audit event, in one transaction. An unknown or revoked `old_hash`
    /// returns `Unauthenticated`.
    async fn rotate_workspace_credential(
        &self,
        workspace_id: Uuid,
        old_hash: &[u8; 32],
        new_hash: [u8; 32],
        at: u64,
        audit: AuditDraft,
    ) -> Result<(), ApiError>;
    async fn insert_kek(&self, kek: KekRow) -> Result<(), ApiError>;
    /// Retire the current active KEK and insert the next active row in one step.
    /// A partial unique index allows only one active KEK, so the two writes
    /// cannot be separate commits.
    async fn swap_active_kek(&self, old_id: Uuid, new_kek: KekRow) -> Result<(), ApiError>;
    async fn active_kek(&self, workspace_id: Uuid) -> Result<KekRow, ApiError>;
    async fn kek(&self, workspace_id: Uuid, id: Uuid) -> Result<KekRow, ApiError>;
    async fn list_keks(&self, workspace_id: Uuid) -> Result<Vec<KekRow>, ApiError>;
    async fn set_kek_status(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        status: &str,
    ) -> Result<(), ApiError>;
    async fn next_kek_version(&self, workspace_id: Uuid) -> Result<u32, ApiError>;
    async fn insert_agent(&self, row: AgentRow) -> Result<(), ApiError>;
    async fn agent(&self, workspace_id: Uuid, id: Uuid) -> Result<AgentRow, ApiError>;
    async fn insert_session(&self, row: SessionRow) -> Result<(), ApiError>;
    async fn session(&self, workspace_id: Uuid, id: Uuid) -> Result<SessionRow, ApiError>;
    async fn revoke_session(&self, workspace_id: Uuid, id: Uuid, at: u64) -> Result<(), ApiError>;
    async fn insert_secret(
        &self,
        secret: SecretRow,
        version: VersionRow,
        audit: AuditDraft,
    ) -> Result<(), ApiError>;
    async fn insert_version(&self, version: VersionRow, audit: AuditDraft)
        -> Result<u32, ApiError>;
    async fn secret_by_name(&self, workspace_id: Uuid, name: &str) -> Result<SecretRow, ApiError>;
    async fn latest_version(
        &self,
        workspace_id: Uuid,
        secret_id: Uuid,
    ) -> Result<VersionRow, ApiError>;
    async fn versions_for_kek(
        &self,
        workspace_id: Uuid,
        kek_id: Uuid,
    ) -> Result<Vec<VersionRow>, ApiError>;
    /// Replace the data-key wrap only when the row still names `expected_kek`.
    /// Payload columns stay as they are. `false` means another writer already
    /// moved the row.
    async fn update_wrap(
        &self,
        workspace_id: Uuid,
        version_id: Uuid,
        expected_kek: Uuid,
        sealed: SealedSecret,
        new_kek: Uuid,
    ) -> Result<bool, ApiError>;
    async fn append_audit(&self, draft: AuditDraft) -> Result<AuditRecord, ApiError>;
    async fn audit_for_workspace(&self, workspace_id: Uuid) -> Result<Vec<AuditRecord>, ApiError>;
    async fn audit_for_agent(
        &self,
        workspace_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Vec<AuditRecord>, ApiError>;
    /// Up to `limit` events with `seq > after_seq`, in `seq` order. With an
    /// agent, only that agent's events.
    async fn audit_page(
        &self,
        workspace_id: Uuid,
        agent_id: Option<Uuid>,
        after_seq: u64,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, ApiError>;
    /// One workspace event by `seq`.
    async fn audit_event(
        &self,
        workspace_id: Uuid,
        seq: u64,
    ) -> Result<Option<AuditRecord>, ApiError>;
    async fn revoke_workspace_sessions(&self, workspace_id: Uuid, at: u64) -> Result<(), ApiError>;
    async fn revoke_workspace_credentials(
        &self,
        workspace_id: Uuid,
        at: u64,
    ) -> Result<(), ApiError>;
    async fn delete_secret_material(&self, workspace_id: Uuid) -> Result<(), ApiError>;
    /// Remove server-held end-to-end key metadata and recovery wraps. The
    /// durable workspace marker remains so a retry cannot claim crypto-shred.
    async fn delete_customer_key_material(&self, workspace_id: Uuid) -> Result<(), ApiError>;
    async fn workspaces_with_status(&self, status: &str) -> Result<Vec<WorkspaceRow>, ApiError>;
    async fn audit_tip(&self, workspace_id: Uuid) -> Result<Option<(u64, [u8; 32])>, ApiError>;
    /// Return the anchored event and every following event in sequence order.
    /// Implementations must read the complete window in one snapshot or
    /// critical section so a writer cannot swap histories during validation.
    async fn audit_window_from(
        &self,
        workspace_id: Uuid,
        anchored_seq: u64,
    ) -> Result<Vec<AuditRecord>, ApiError>;
    async fn insert_checkpoint(&self, row: CheckpointRow) -> Result<(), ApiError>;
    async fn latest_checkpoint(
        &self,
        workspace_id: Uuid,
    ) -> Result<Option<CheckpointRow>, ApiError>;
    async fn set_secret_status(
        &self,
        workspace_id: Uuid,
        name: &str,
        status: &str,
    ) -> Result<(), ApiError>;
    async fn list_sessions(&self, workspace_id: Uuid) -> Result<Vec<SessionRow>, ApiError>;
    async fn insert_workspace_key(&self, row: WorkspaceKeyRow) -> Result<(), ApiError>;
    async fn rotate_workspace_key(
        &self,
        row: WorkspaceKeyRow,
        audit: AuditDraft,
    ) -> Result<(), ApiError>;
    async fn workspace_key(&self, workspace_id: Uuid) -> Result<WorkspaceKeyRow, ApiError>;
    async fn insert_recipient(&self, row: RecipientRow) -> Result<(), ApiError>;
    async fn list_recipients(&self, workspace_id: Uuid) -> Result<Vec<RecipientRow>, ApiError>;
    async fn revoke_recipient(&self, workspace_id: Uuid, id: Uuid, at: u64)
        -> Result<(), ApiError>;
    async fn revoke_jti(
        &self,
        jti: Uuid,
        workspace_id: Uuid,
        expires_at: u64,
    ) -> Result<(), ApiError>;
    async fn jti_is_revoked(
        &self,
        workspace_id: Uuid,
        jti: Uuid,
        now: u64,
    ) -> Result<bool, ApiError>;
    /// Record a DPoP `jti` for one workspace. A repeat of the same
    /// (workspace, jti) pair returns `Unauthenticated`.
    async fn claim_dpop_jti(
        &self,
        jti: &str,
        workspace_id: Uuid,
        expires_at: u64,
    ) -> Result<(), ApiError>;
    async fn purge_dpop(&self, now: u64) -> Result<(), ApiError>;
    async fn insert_rewrap_job(&self, job: RewrapJobRow) -> Result<(), ApiError>;
    async fn finish_rewrap_job(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        status: &str,
        wrapped_count: u64,
    ) -> Result<(), ApiError>;
    async fn pending_rewrap_jobs(&self) -> Result<Vec<RewrapJobRow>, ApiError>;
    async fn insert_byos_seat(&self, row: ByosSeatRow, audit: AuditDraft) -> Result<(), ApiError>;
    async fn byos_seat(&self, workspace_id: Uuid, id: Uuid) -> Result<ByosSeatRow, ApiError>;
    async fn list_byos_seats(
        &self,
        workspace_id: Uuid,
        provider: Option<&str>,
    ) -> Result<Vec<ByosSeatRow>, ApiError>;
    async fn update_byos_seat(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        update: ByosSeatUpdate,
        now: u64,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError>;
    async fn set_byos_seat_cooldown(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        cooldown_until: Option<u64>,
        cooldown_reason: Option<String>,
        now: u64,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError>;
    async fn delete_byos_seat(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        audit: AuditDraft,
    ) -> Result<(), ApiError>;
    async fn acquire_byos_renewal_lease(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        owner: &str,
        now: u64,
        lease_until: u64,
        audit: AuditDraft,
    ) -> Result<(ByosSeatRow, Option<VersionRow>), ApiError>;
    async fn release_byos_renewal_lease(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        fence: u64,
        now: u64,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError>;
    #[allow(clippy::too_many_arguments)]
    async fn commit_byos_renewal(
        &self,
        workspace_id: Uuid,
        seat_id: Uuid,
        fence: u64,
        now: u64,
        token_expires_at: Option<u64>,
        version: VersionRow,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError>;
}

#[derive(Clone, Debug)]
pub struct WorkspaceKeyRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub encapsulation_key: Vec<u8>,
    pub kem_suite: String,
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct RecipientRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub kind: String,
    pub encapsulation_key: Option<Vec<u8>>,
    pub encapsulation: Option<Vec<u8>>,
    pub prf_salt: Option<Vec<u8>>,
    pub kdf_params: Option<String>,
    pub wrap_nonce: Vec<u8>,
    pub wrapped_key: Vec<u8>,
    pub revoked_at: Option<u64>,
    pub kem_suite: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CheckpointRow {
    pub workspace_id: Uuid,
    pub seq: u64,
    pub tip_hash: [u8; 32],
    pub kid: String,
    pub signature: Vec<u8>,
    pub anchored_at: Option<u64>,
    pub pq_alg: Option<String>,
    pub pq_signature: Option<Vec<u8>>,
}

#[derive(Default)]
struct State {
    workspaces: HashMap<Uuid, WorkspaceRow>,
    by_hash: HashMap<[u8; 32], Uuid>,
    keks: HashMap<Uuid, KekRow>,
    secrets: HashMap<Uuid, SecretRow>,
    versions: HashMap<Uuid, VersionRow>,
    agents: HashMap<Uuid, AgentRow>,
    sessions: HashMap<Uuid, SessionRow>,
    audits: Vec<AuditRecord>,
    checkpoints: Vec<CheckpointRow>,
    tips: HashMap<Uuid, [u8; 32]>,
    agent_tips: HashMap<(Uuid, Uuid), ([u8; 32], u64)>,
    workspace_keys: HashMap<Uuid, WorkspaceKeyRow>,
    recipients: HashMap<Uuid, RecipientRow>,
    revoked_jtis: HashMap<Uuid, (Uuid, u64)>,
    dpop_replay: HashMap<(Uuid, String), u64>,
    rewrap_jobs: HashMap<Uuid, RewrapJobRow>,
    byos_seats: HashMap<Uuid, ByosSeatRow>,
}

pub struct MemoryStore {
    inner: Mutex<State>,
    fail_appends: AtomicBool,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(State::default()),
            fail_appends: AtomicBool::new(false),
        }
    }

    pub fn set_fail_appends(&self, fail: bool) {
        self.fail_appends.store(fail, Ordering::Relaxed);
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
#[allow(clippy::unused_async)]
impl Store for MemoryStore {
    async fn insert_workspace(&self, row: WorkspaceRow, kek: KekRow) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        state.by_hash.insert(row.credential_hash, row.id);
        state.workspaces.insert(row.id, row);
        state.keks.insert(kek.id, kek);
        Ok(())
    }

    async fn workspace_by_hash(&self, hash: &[u8; 32]) -> Result<WorkspaceRow, ApiError> {
        let state = lock(&self.inner);
        let id = state.by_hash.get(hash).ok_or(ApiError::Unauthenticated)?;
        state
            .workspaces
            .get(id)
            .cloned()
            .ok_or(ApiError::Unauthenticated)
    }

    async fn workspace(&self, id: Uuid) -> Result<WorkspaceRow, ApiError> {
        lock(&self.inner)
            .workspaces
            .get(&id)
            .cloned()
            .ok_or(ApiError::NotFound)
    }

    async fn set_workspace_status(&self, id: Uuid, status: &str) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let row = state.workspaces.get_mut(&id).ok_or(ApiError::NotFound)?;
        row.status = status.to_owned();
        Ok(())
    }

    async fn schedule_workspace_deletion(
        &self,
        id: Uuid,
        delete_after: u64,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let row = state.workspaces.get_mut(&id).ok_or(ApiError::NotFound)?;
        if row.status != "active" {
            return Err(ApiError::WorkspaceDeleting);
        }
        row.status = "deleting".to_owned();
        row.delete_after = Some(delete_after);
        Ok(())
    }

    async fn cancel_workspace_deletion(&self, id: Uuid) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let row = state.workspaces.get_mut(&id).ok_or(ApiError::NotFound)?;
        if row.status != "deleting" {
            return Err(ApiError::BadRequest);
        }
        row.status = "active".to_owned();
        row.delete_after = None;
        Ok(())
    }

    async fn rotate_workspace_credential(
        &self,
        workspace_id: Uuid,
        old_hash: &[u8; 32],
        new_hash: [u8; 32],
        _at: u64,
        audit: AuditDraft,
    ) -> Result<(), ApiError> {
        let fail = self.fail_appends.load(Ordering::Relaxed);
        self.write_checked(|state| {
            if state.by_hash.get(old_hash) != Some(&workspace_id) {
                return Err(ApiError::Unauthenticated);
            }
            if state.by_hash.contains_key(&new_hash) {
                return Err(ApiError::BadRequest);
            }
            append_locked(state, audit, fail)?;
            state.by_hash.remove(old_hash);
            state.by_hash.insert(new_hash, workspace_id);
            if let Some(row) = state.workspaces.get_mut(&workspace_id) {
                row.credential_hash = new_hash;
            }
            Ok(())
        })
    }

    async fn insert_kek(&self, kek: KekRow) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        if kek.status == "active"
            && state
                .keks
                .values()
                .any(|row| row.workspace_id == kek.workspace_id && row.status == "active")
        {
            return Err(ApiError::BadRequest);
        }
        state.keks.insert(kek.id, kek);
        Ok(())
    }

    async fn swap_active_kek(&self, old_id: Uuid, new_kek: KekRow) -> Result<(), ApiError> {
        if new_kek.status != "active" {
            return Err(ApiError::BadRequest);
        }
        let mut state = lock(&self.inner);
        let old = state.keks.get_mut(&old_id).ok_or(ApiError::NotFound)?;
        if old.status != "active" || old.workspace_id != new_kek.workspace_id {
            return Err(ApiError::BadRequest);
        }
        old.status = "decrypt_only".to_owned();
        state.keks.insert(new_kek.id, new_kek);
        Ok(())
    }

    async fn active_kek(&self, workspace_id: Uuid) -> Result<KekRow, ApiError> {
        lock(&self.inner)
            .keks
            .values()
            .find(|kek| kek.workspace_id == workspace_id && kek.status == "active")
            .cloned()
            .ok_or(ApiError::KmsUnavailable)
    }

    async fn kek(&self, workspace_id: Uuid, id: Uuid) -> Result<KekRow, ApiError> {
        lock(&self.inner)
            .keks
            .get(&id)
            .filter(|kek| kek.workspace_id == workspace_id)
            .cloned()
            .ok_or(ApiError::KmsUnavailable)
    }

    async fn list_keks(&self, workspace_id: Uuid) -> Result<Vec<KekRow>, ApiError> {
        Ok(lock(&self.inner)
            .keks
            .values()
            .filter(|kek| kek.workspace_id == workspace_id)
            .cloned()
            .collect())
    }

    async fn set_kek_status(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        status: &str,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let existing_ws = state
            .keks
            .get(&id)
            .map(|kek| kek.workspace_id)
            .ok_or(ApiError::NotFound)?;
        if existing_ws != workspace_id {
            return Err(ApiError::NotFound);
        }
        if status == "active"
            && state.keks.values().any(|kek| {
                kek.id != id && kek.status == "active" && kek.workspace_id == workspace_id
            })
        {
            return Err(ApiError::BadRequest);
        }
        state.keks.get_mut(&id).ok_or(ApiError::NotFound)?.status = status.to_owned();
        Ok(())
    }

    async fn next_kek_version(&self, workspace_id: Uuid) -> Result<u32, ApiError> {
        let state = lock(&self.inner);
        let max = state
            .keks
            .values()
            .filter(|kek| kek.workspace_id == workspace_id)
            .map(|kek| kek.version)
            .max()
            .unwrap_or(0);
        Ok(max + 1)
    }

    async fn insert_agent(&self, row: AgentRow) -> Result<(), ApiError> {
        lock(&self.inner).agents.insert(row.id, row);
        Ok(())
    }

    async fn agent(&self, workspace_id: Uuid, id: Uuid) -> Result<AgentRow, ApiError> {
        lock(&self.inner)
            .agents
            .get(&id)
            .filter(|agent| agent.workspace_id == workspace_id)
            .cloned()
            .ok_or(ApiError::NotFound)
    }

    async fn insert_session(&self, row: SessionRow) -> Result<(), ApiError> {
        lock(&self.inner).sessions.insert(row.id, row);
        Ok(())
    }

    async fn session(&self, workspace_id: Uuid, id: Uuid) -> Result<SessionRow, ApiError> {
        lock(&self.inner)
            .sessions
            .get(&id)
            .filter(|session| session.workspace_id == workspace_id)
            .cloned()
            .ok_or(ApiError::Unauthenticated)
    }

    async fn revoke_session(&self, workspace_id: Uuid, id: Uuid, at: u64) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let session = state
            .sessions
            .get_mut(&id)
            .filter(|session| session.workspace_id == workspace_id)
            .ok_or(ApiError::NotFound)?;
        session.revoked_at = Some(at);
        Ok(())
    }

    async fn insert_secret(
        &self,
        secret: SecretRow,
        version: VersionRow,
        audit: AuditDraft,
    ) -> Result<(), ApiError> {
        ensure_stored(&version)?;
        self.write_checked(|state| {
            append_locked(state, audit, self.fail_appends.load(Ordering::Relaxed))?;
            state.secrets.insert(secret.id, secret);
            state.versions.insert(version.id, version);
            Ok(())
        })
    }

    async fn insert_version(
        &self,
        mut version: VersionRow,
        audit: AuditDraft,
    ) -> Result<u32, ApiError> {
        ensure_stored(&version)?;
        let mut assigned = 0u32;
        self.write_checked(|state| {
            if !state.secrets.contains_key(&version.secret_id) {
                return Err(ApiError::NotFound);
            }
            let max_v = state
                .versions
                .values()
                .filter(|v| v.secret_id == version.secret_id)
                .map(|v| v.version)
                .max()
                .unwrap_or(0);
            let next_v = max_v.checked_add(1).ok_or(ApiError::BadRequest)?;
            version.version = next_v;
            assigned = next_v;
            append_locked(state, audit, self.fail_appends.load(Ordering::Relaxed))?;
            state.versions.insert(version.id, version);
            Ok(())
        })?;
        Ok(assigned)
    }

    async fn secret_by_name(&self, workspace_id: Uuid, name: &str) -> Result<SecretRow, ApiError> {
        lock(&self.inner)
            .secrets
            .values()
            .find(|secret| secret.workspace_id == workspace_id && secret.name == name)
            .cloned()
            .ok_or(ApiError::NotFound)
    }

    async fn latest_version(
        &self,
        workspace_id: Uuid,
        secret_id: Uuid,
    ) -> Result<VersionRow, ApiError> {
        lock(&self.inner)
            .versions
            .values()
            .filter(|version| {
                version.workspace_id == workspace_id && version.secret_id == secret_id
            })
            .max_by_key(|version| version.version)
            .cloned()
            .ok_or(ApiError::NotFound)
    }

    async fn versions_for_kek(
        &self,
        workspace_id: Uuid,
        kek_id: Uuid,
    ) -> Result<Vec<VersionRow>, ApiError> {
        Ok(lock(&self.inner)
            .versions
            .values()
            .filter(|version| {
                version.workspace_id == workspace_id
                    && version.kek_id == kek_id
                    && version.wrap_mode == WrapMode::Gateway
            })
            .cloned()
            .collect())
    }

    async fn update_wrap(
        &self,
        workspace_id: Uuid,
        version_id: Uuid,
        expected_kek: Uuid,
        sealed: SealedSecret,
        new_kek: Uuid,
    ) -> Result<bool, ApiError> {
        let mut state = lock(&self.inner);
        let version = state
            .versions
            .get_mut(&version_id)
            .filter(|version| version.workspace_id == workspace_id)
            .ok_or(ApiError::NotFound)?;
        if version.wrap_mode != WrapMode::Gateway {
            return Err(ApiError::BadRequest);
        }
        if version.kek_id != expected_kek {
            return Ok(false);
        }
        version.sealed.dek_wrap_alg = sealed.dek_wrap_alg;
        version.sealed.dek_wrap_nonce = sealed.dek_wrap_nonce;
        version.sealed.dek_wrapped = sealed.dek_wrapped;
        version.kek_id = new_kek;
        Ok(true)
    }

    async fn append_audit(&self, draft: AuditDraft) -> Result<AuditRecord, ApiError> {
        let mut state = lock(&self.inner);
        append_locked(&mut state, draft, self.fail_appends.load(Ordering::Relaxed))
    }

    async fn audit_for_workspace(&self, workspace_id: Uuid) -> Result<Vec<AuditRecord>, ApiError> {
        Ok(lock(&self.inner)
            .audits
            .iter()
            .filter(|event| event.workspace_id == workspace_id)
            .cloned()
            .collect())
    }

    async fn audit_for_agent(
        &self,
        workspace_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Vec<AuditRecord>, ApiError> {
        Ok(lock(&self.inner)
            .audits
            .iter()
            .filter(|event| event.workspace_id == workspace_id && event.agent_id == Some(agent_id))
            .cloned()
            .collect())
    }

    async fn audit_page(
        &self,
        workspace_id: Uuid,
        agent_id: Option<Uuid>,
        after_seq: u64,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, ApiError> {
        let mut events: Vec<AuditRecord> = lock(&self.inner)
            .audits
            .iter()
            .filter(|event| {
                event.workspace_id == workspace_id
                    && event.seq > after_seq
                    && agent_id.is_none_or(|agent| event.agent_id == Some(agent))
            })
            .cloned()
            .collect();
        events.sort_by_key(|event| event.seq);
        events.truncate(limit as usize);
        Ok(events)
    }

    async fn audit_event(
        &self,
        workspace_id: Uuid,
        seq: u64,
    ) -> Result<Option<AuditRecord>, ApiError> {
        Ok(lock(&self.inner)
            .audits
            .iter()
            .find(|event| event.workspace_id == workspace_id && event.seq == seq)
            .cloned())
    }

    async fn revoke_workspace_sessions(&self, workspace_id: Uuid, at: u64) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let jtis: Vec<(Uuid, u64)> = state
            .sessions
            .values()
            .filter(|session| session.workspace_id == workspace_id && session.revoked_at.is_none())
            .filter_map(|session| session.token_jti.map(|jti| (jti, session.expires_at)))
            .collect();
        for (jti, expires_at) in jtis {
            state.revoked_jtis.insert(jti, (workspace_id, expires_at));
        }
        for session in state.sessions.values_mut() {
            if session.workspace_id == workspace_id && session.revoked_at.is_none() {
                session.revoked_at = Some(at);
            }
        }
        Ok(())
    }

    async fn revoke_workspace_credentials(
        &self,
        workspace_id: Uuid,
        _at: u64,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let hashes: Vec<[u8; 32]> = state
            .by_hash
            .iter()
            .filter(|(_, id)| **id == workspace_id)
            .map(|(hash, _)| *hash)
            .collect();
        for hash in hashes {
            state.by_hash.remove(&hash);
        }
        Ok(())
    }

    async fn delete_secret_material(&self, workspace_id: Uuid) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let secret_ids: Vec<Uuid> = state
            .secrets
            .values()
            .filter(|secret| secret.workspace_id == workspace_id)
            .map(|secret| secret.id)
            .collect();
        state
            .versions
            .retain(|_, version| version.workspace_id != workspace_id);
        for id in &secret_ids {
            state.secrets.remove(id);
        }
        state.keks.retain(|_, kek| kek.workspace_id != workspace_id);
        state
            .byos_seats
            .retain(|_, seat| seat.workspace_id != workspace_id);
        Ok(())
    }

    async fn delete_customer_key_material(&self, workspace_id: Uuid) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        state
            .workspace_keys
            .retain(|_, key| key.workspace_id != workspace_id);
        state
            .recipients
            .retain(|_, recipient| recipient.workspace_id != workspace_id);
        Ok(())
    }

    async fn workspaces_with_status(&self, status: &str) -> Result<Vec<WorkspaceRow>, ApiError> {
        Ok(lock(&self.inner)
            .workspaces
            .values()
            .filter(|row| row.status == status)
            .cloned()
            .collect())
    }

    async fn audit_tip(&self, workspace_id: Uuid) -> Result<Option<(u64, [u8; 32])>, ApiError> {
        let state = lock(&self.inner);
        let Some(workspace) = state.workspaces.get(&workspace_id) else {
            return Ok(None);
        };
        if workspace.audit_seq == 0 {
            return Ok(None);
        }
        let hash = state.tips.get(&workspace_id).copied().unwrap_or([0u8; 32]);
        Ok(Some((workspace.audit_seq, hash)))
    }

    async fn audit_window_from(
        &self,
        workspace_id: Uuid,
        anchored_seq: u64,
    ) -> Result<Vec<AuditRecord>, ApiError> {
        Ok(lock(&self.inner)
            .audits
            .iter()
            .filter(|event| event.workspace_id == workspace_id && event.seq >= anchored_seq)
            .cloned()
            .collect())
    }

    async fn insert_checkpoint(&self, row: CheckpointRow) -> Result<(), ApiError> {
        lock(&self.inner).checkpoints.push(row);
        Ok(())
    }

    async fn latest_checkpoint(
        &self,
        workspace_id: Uuid,
    ) -> Result<Option<CheckpointRow>, ApiError> {
        Ok(lock(&self.inner)
            .checkpoints
            .iter()
            .rev()
            .find(|row| row.workspace_id == workspace_id)
            .cloned())
    }

    async fn set_secret_status(
        &self,
        workspace_id: Uuid,
        name: &str,
        status: &str,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let secret = state
            .secrets
            .values_mut()
            .find(|secret| secret.workspace_id == workspace_id && secret.name == name)
            .ok_or(ApiError::NotFound)?;
        secret.status = status.to_owned();
        Ok(())
    }

    async fn list_sessions(&self, workspace_id: Uuid) -> Result<Vec<SessionRow>, ApiError> {
        Ok(lock(&self.inner)
            .sessions
            .values()
            .filter(|session| session.workspace_id == workspace_id)
            .cloned()
            .collect())
    }

    async fn insert_workspace_key(&self, mut row: WorkspaceKeyRow) -> Result<(), ApiError> {
        ensure_workspace_key(&row)?;
        row.active = true;
        self.write_checked(|state| {
            if !state.workspaces.contains_key(&row.workspace_id) {
                return Err(ApiError::NotFound);
            }
            if state
                .workspace_keys
                .values()
                .any(|key| key.workspace_id == row.workspace_id && key.active)
            {
                return Err(ApiError::BadRequest);
            }
            state
                .workspaces
                .get_mut(&row.workspace_id)
                .expect("workspace checked")
                .has_customer_key = true;
            state.workspace_keys.insert(row.id, row);
            Ok(())
        })
    }

    async fn rotate_workspace_key(
        &self,
        mut row: WorkspaceKeyRow,
        audit: AuditDraft,
    ) -> Result<(), ApiError> {
        ensure_workspace_key(&row)?;
        row.active = true;
        let fail = self.fail_appends.load(Ordering::Relaxed);
        self.write_checked(|state| {
            if !state.workspaces.contains_key(&row.workspace_id) {
                return Err(ApiError::NotFound);
            }
            append_locked(state, audit, fail)?;
            for key in state.workspace_keys.values_mut() {
                if key.workspace_id == row.workspace_id && key.active {
                    key.active = false;
                }
            }
            state
                .workspaces
                .get_mut(&row.workspace_id)
                .expect("workspace checked")
                .has_customer_key = true;
            state.workspace_keys.insert(row.id, row);
            Ok(())
        })
    }

    async fn workspace_key(&self, workspace_id: Uuid) -> Result<WorkspaceKeyRow, ApiError> {
        lock(&self.inner)
            .workspace_keys
            .values()
            .find(|key| key.workspace_id == workspace_id && key.active)
            .cloned()
            .ok_or(ApiError::NotFound)
    }

    async fn insert_recipient(&self, row: RecipientRow) -> Result<(), ApiError> {
        ensure_recipient(&row)?;
        self.write_checked(|state| {
            state.recipients.insert(row.id, row);
            Ok(())
        })
    }

    async fn list_recipients(&self, workspace_id: Uuid) -> Result<Vec<RecipientRow>, ApiError> {
        Ok(lock(&self.inner)
            .recipients
            .values()
            .filter(|row| row.workspace_id == workspace_id)
            .cloned()
            .collect())
    }

    async fn revoke_recipient(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        at: u64,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let row = state.recipients.get_mut(&id).ok_or(ApiError::NotFound)?;
        if row.workspace_id != workspace_id {
            return Err(ApiError::NotFound);
        }
        row.revoked_at = Some(at);
        Ok(())
    }

    async fn revoke_jti(
        &self,
        jti: Uuid,
        workspace_id: Uuid,
        expires_at: u64,
    ) -> Result<(), ApiError> {
        lock(&self.inner)
            .revoked_jtis
            .insert(jti, (workspace_id, expires_at));
        Ok(())
    }

    async fn jti_is_revoked(
        &self,
        workspace_id: Uuid,
        jti: Uuid,
        now: u64,
    ) -> Result<bool, ApiError> {
        let state = lock(&self.inner);
        Ok(state
            .revoked_jtis
            .get(&jti)
            .is_some_and(|(ws, expires)| *ws == workspace_id && *expires > now))
    }

    async fn claim_dpop_jti(
        &self,
        jti: &str,
        workspace_id: Uuid,
        expires_at: u64,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        state
            .dpop_replay
            .retain(|_, exp| *exp > expires_at.saturating_sub(900));
        let key = (workspace_id, jti.to_owned());
        if state.dpop_replay.contains_key(&key) {
            return Err(ApiError::Unauthenticated);
        }
        state.dpop_replay.insert(key, expires_at);
        Ok(())
    }

    async fn purge_dpop(&self, now: u64) -> Result<(), ApiError> {
        lock(&self.inner).dpop_replay.retain(|_, exp| *exp > now);
        Ok(())
    }

    async fn insert_rewrap_job(&self, job: RewrapJobRow) -> Result<(), ApiError> {
        lock(&self.inner).rewrap_jobs.insert(job.id, job);
        Ok(())
    }

    async fn finish_rewrap_job(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        status: &str,
        wrapped_count: u64,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        let job = state
            .rewrap_jobs
            .get_mut(&id)
            .filter(|job| job.workspace_id == workspace_id)
            .ok_or(ApiError::NotFound)?;
        job.status = status.to_owned();
        job.wrapped_count = wrapped_count;
        Ok(())
    }

    async fn pending_rewrap_jobs(&self) -> Result<Vec<RewrapJobRow>, ApiError> {
        Ok(lock(&self.inner)
            .rewrap_jobs
            .values()
            .filter(|job| job.status == "pending")
            .cloned()
            .collect())
    }

    async fn insert_byos_seat(&self, row: ByosSeatRow, audit: AuditDraft) -> Result<(), ApiError> {
        self.write_checked(|state| {
            let duplicate = state
                .byos_seats
                .values()
                .any(|s| s.workspace_id == row.workspace_id && s.secret_name == row.secret_name);
            if duplicate {
                return Err(ApiError::Conflict);
            }
            append_locked(state, audit, self.fail_appends.load(Ordering::Relaxed))?;
            state.byos_seats.insert(row.id, row);
            Ok(())
        })
    }

    async fn byos_seat(&self, workspace_id: Uuid, id: Uuid) -> Result<ByosSeatRow, ApiError> {
        lock(&self.inner)
            .byos_seats
            .get(&id)
            .filter(|seat| seat.workspace_id == workspace_id)
            .cloned()
            .ok_or(ApiError::NotFound)
    }

    async fn list_byos_seats(
        &self,
        workspace_id: Uuid,
        provider: Option<&str>,
    ) -> Result<Vec<ByosSeatRow>, ApiError> {
        let state = lock(&self.inner);
        let mut seats: Vec<ByosSeatRow> = state
            .byos_seats
            .values()
            .filter(|seat| {
                seat.workspace_id == workspace_id
                    && provider.is_none_or(|wanted| seat.provider == wanted)
            })
            .cloned()
            .collect();
        seats.sort_by(|a, b| {
            a.provider
                .cmp(&b.provider)
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(seats)
    }

    async fn update_byos_seat(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        update: ByosSeatUpdate,
        now: u64,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError> {
        let mut state = lock(&self.inner);
        let exists = state
            .byos_seats
            .get(&id)
            .is_some_and(|seat| seat.workspace_id == workspace_id);
        if !exists {
            return Err(ApiError::NotFound);
        }
        append_locked(&mut state, audit, self.fail_appends.load(Ordering::Relaxed))?;
        let seat = state.byos_seats.get_mut(&id).ok_or(ApiError::NotFound)?;
        if let Some(label) = update.label {
            seat.label = label;
        }
        if let Some(plan) = update.plan {
            seat.plan = plan;
        }
        if let Some(account_hint) = update.account_hint {
            seat.account_hint = account_hint;
        }
        if let Some(priority) = update.priority {
            seat.priority = priority;
        }
        if let Some(enabled) = update.enabled {
            seat.enabled = enabled;
        }
        seat.updated_at = now;
        Ok(seat.clone())
    }

    async fn set_byos_seat_cooldown(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        cooldown_until: Option<u64>,
        cooldown_reason: Option<String>,
        now: u64,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError> {
        let mut state = lock(&self.inner);
        let exists = state
            .byos_seats
            .get(&id)
            .is_some_and(|seat| seat.workspace_id == workspace_id);
        if !exists {
            return Err(ApiError::NotFound);
        }
        append_locked(&mut state, audit, self.fail_appends.load(Ordering::Relaxed))?;
        let seat = state.byos_seats.get_mut(&id).ok_or(ApiError::NotFound)?;
        seat.cooldown_until = cooldown_until;
        seat.cooldown_reason = cooldown_reason;
        seat.updated_at = now;
        Ok(seat.clone())
    }

    async fn delete_byos_seat(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        audit: AuditDraft,
    ) -> Result<(), ApiError> {
        self.write_checked(|state| {
            let exists = state
                .byos_seats
                .get(&id)
                .is_some_and(|seat| seat.workspace_id == workspace_id);
            if !exists {
                return Err(ApiError::NotFound);
            }
            append_locked(state, audit, self.fail_appends.load(Ordering::Relaxed))?;
            state.byos_seats.remove(&id);
            Ok(())
        })
    }

    async fn acquire_byos_renewal_lease(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        owner: &str,
        now: u64,
        lease_until: u64,
        audit: AuditDraft,
    ) -> Result<(ByosSeatRow, Option<VersionRow>), ApiError> {
        let mut state = lock(&self.inner);
        let Some(existing) = state
            .byos_seats
            .get(&id)
            .filter(|seat| seat.workspace_id == workspace_id)
        else {
            return Err(ApiError::NotFound);
        };
        if existing
            .renewal_lease_until
            .is_some_and(|until| until > now)
        {
            return Err(ApiError::Conflict);
        }
        append_locked(&mut state, audit, self.fail_appends.load(Ordering::Relaxed))?;
        let seat = state.byos_seats.get_mut(&id).ok_or(ApiError::NotFound)?;
        seat.renewal_fence = seat.renewal_fence.saturating_add(1);
        seat.renewal_lease_owner = Some(owner.to_owned());
        seat.renewal_lease_until = Some(lease_until);
        seat.updated_at = now;
        let seat_cloned = seat.clone();
        let current_version = state
            .secrets
            .values()
            .find(|s| s.workspace_id == workspace_id && s.name == seat_cloned.secret_name)
            .and_then(|secret| {
                state
                    .versions
                    .values()
                    .filter(|v| v.workspace_id == workspace_id && v.secret_id == secret.id)
                    .max_by_key(|v| v.version)
                    .filter(|v| v.wrap_mode == WrapMode::E2e)
                    .cloned()
            });
        Ok((seat_cloned, current_version))
    }

    async fn release_byos_renewal_lease(
        &self,
        workspace_id: Uuid,
        id: Uuid,
        fence: u64,
        now: u64,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError> {
        let mut state = lock(&self.inner);
        let Some(existing) = state
            .byos_seats
            .get(&id)
            .filter(|seat| seat.workspace_id == workspace_id)
        else {
            return Err(ApiError::NotFound);
        };
        if existing.renewal_fence != fence || existing.renewal_lease_owner.is_none() {
            return Err(ApiError::Conflict);
        }
        append_locked(&mut state, audit, self.fail_appends.load(Ordering::Relaxed))?;
        let seat = state.byos_seats.get_mut(&id).ok_or(ApiError::NotFound)?;
        seat.renewal_lease_owner = None;
        seat.renewal_lease_until = None;
        seat.updated_at = now;
        Ok(seat.clone())
    }

    async fn commit_byos_renewal(
        &self,
        workspace_id: Uuid,
        seat_id: Uuid,
        fence: u64,
        now: u64,
        token_expires_at: Option<u64>,
        mut version: VersionRow,
        audit: AuditDraft,
    ) -> Result<ByosSeatRow, ApiError> {
        ensure_stored(&version)?;
        let mut state = lock(&self.inner);
        let Some(existing) = state
            .byos_seats
            .get(&seat_id)
            .filter(|seat| seat.workspace_id == workspace_id)
        else {
            return Err(ApiError::NotFound);
        };
        if existing.renewal_fence != fence || existing.renewal_lease_owner.is_none() {
            return Err(ApiError::Conflict);
        }
        let max_v = state
            .versions
            .values()
            .filter(|v| v.secret_id == version.secret_id)
            .map(|v| v.version)
            .max()
            .unwrap_or(0);
        version.version = max_v.checked_add(1).ok_or(ApiError::BadRequest)?;
        append_locked(&mut state, audit, self.fail_appends.load(Ordering::Relaxed))?;
        state.versions.insert(version.id, version);
        let seat = state
            .byos_seats
            .get_mut(&seat_id)
            .ok_or(ApiError::NotFound)?;
        seat.token_expires_at = token_expires_at;
        seat.cooldown_until = None;
        seat.cooldown_reason = None;
        seat.renewal_lease_owner = None;
        seat.renewal_lease_until = None;
        seat.updated_at = now;
        Ok(seat.clone())
    }
}

impl MemoryStore {
    fn write_checked(
        &self,
        op: impl FnOnce(&mut State) -> Result<(), ApiError>,
    ) -> Result<(), ApiError> {
        let mut state = lock(&self.inner);
        op(&mut state)
    }
}

fn append_locked(
    state: &mut State,
    draft: AuditDraft,
    fail: bool,
) -> Result<AuditRecord, ApiError> {
    if fail {
        return Err(ApiError::AuditFailed);
    }
    let seq = {
        let workspace = state
            .workspaces
            .get_mut(&draft.workspace_id)
            .ok_or(ApiError::NotFound)?;
        workspace.audit_seq += 1;
        workspace.audit_seq
    };
    let prev = state
        .tips
        .get(&draft.workspace_id)
        .copied()
        .unwrap_or([0u8; 32]);
    let (agent_prev, agent_seq) = if let Some(agent) = draft.agent_id {
        let (hash, seq) = state
            .agent_tips
            .get(&(draft.workspace_id, agent))
            .copied()
            .unwrap_or(([0u8; 32], 0));
        (hash, seq + 1)
    } else {
        ([0u8; 32], 0)
    };
    let record = commit_event(draft, seq, prev, agent_prev, agent_seq);
    if let Some(agent) = record.agent_id {
        if let Some(hash) = record.agent_hash {
            state
                .agent_tips
                .insert((record.workspace_id, agent), (hash, record.agent_seq));
        }
    }
    state.tips.insert(record.workspace_id, record.hash);
    state.audits.push(record.clone());
    Ok(record)
}

fn lock(mutex: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    mutex.lock().expect("store lock poisoned")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditDraft;
    use credentials_crypto::SealedSecret;

    #[tokio::test]
    async fn writers_reject_a_malformed_e2e_row() {
        let store = MemoryStore::new();
        let err = store
            .insert_version(dummy_version(WrapMode::E2e), dummy_audit())
            .await
            .unwrap_err();
        assert_eq!(err.code(), "bad_request");
    }

    #[tokio::test]
    async fn audit_window_starts_at_the_anchor() {
        let store = MemoryStore::new();
        let workspace_id = Uuid::now_v7();
        lock(&store.inner).workspaces.insert(
            workspace_id,
            WorkspaceRow {
                id: workspace_id,
                status: "active".into(),
                kms_key_ref: "memory".into(),
                credential_hash: [0; 32],
                audit_seq: 0,
                delete_after: None,
                has_customer_key: false,
            },
        );
        let first = store
            .append_audit(AuditDraft {
                workspace_id,
                agent_id: None,
                event_type: "workspace.created".into(),
                occurred_at_nanos: 1,
                fields: Vec::new(),
            })
            .await
            .unwrap();
        let second = store
            .append_audit(AuditDraft {
                workspace_id,
                agent_id: None,
                event_type: "secret.created".into(),
                occurred_at_nanos: 2,
                fields: Vec::new(),
            })
            .await
            .unwrap();

        let window = store
            .audit_window_from(workspace_id, first.seq)
            .await
            .unwrap();
        assert_eq!(window.len(), 2);
        assert_eq!(window[0].seq, first.seq);
        assert_eq!(window[0].hash, first.hash);
        assert_eq!(window[1].seq, second.seq);
        assert_eq!(window[1].hash, second.hash);
    }

    fn dummy_version(mode: WrapMode) -> VersionRow {
        VersionRow {
            id: Uuid::now_v7(),
            secret_id: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            version: 1,
            sealed: SealedSecret {
                payload_alg: "aes-256-gcm-v1".into(),
                payload_nonce: [0; 12],
                payload_ciphertext: vec![1, 2, 3],
                dek_wrap_alg: "aes-256-gcm-v1".into(),
                dek_wrap_nonce: [0; 12],
                dek_wrapped: vec![4, 5, 6],
                plaintext_len: 1,
            },
            kek_id: Uuid::now_v7(),
            wrap_mode: mode,
            e2e_encapsulation: Some(vec![7]),
            workspace_key_id: None,
        }
    }

    fn dummy_audit() -> AuditDraft {
        AuditDraft {
            workspace_id: Uuid::now_v7(),
            agent_id: None,
            event_type: "secret.write".into(),
            occurred_at_nanos: 1,
            fields: Vec::new(),
        }
    }
}
