//! Durable, atomic claims for single-use grants.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::InjectorError;

/// Durable state shared by every injector process using the same trust domain.
///
/// Each grant is claimed with an atomic file creation before its ciphertext is
/// opened. The directory must remain private and stable across process
/// restarts; choosing a different directory creates a different replay domain.
#[derive(Debug)]
pub struct ReplayCache {
    root: PathBuf,
}

impl ReplayCache {
    /// Use `root` for durable single-use grant claims.
    ///
    /// The directory is created on first use. On Unix it must have no group or
    /// other permissions, because deleting a claim would permit a replay.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub(crate) fn claim(
        &self,
        grant_id: Uuid,
        expires_at: u64,
        now_unix: u64,
    ) -> Result<(), InjectorError> {
        create_private_directory(&self.root)?;
        self.prune_expired(now_unix);

        // Expiration buckets keep routine pruning bounded to the grant
        // lifetime while the signed random id remains the atomic claim key.
        let bucket = self.root.join(expires_at.to_string());
        create_private_directory(&bucket)?;
        sync_directory(&self.root)?;

        let marker = bucket.join(grant_id.hyphenated().to_string());
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(marker) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(InjectorError::Replay)
            }
            Err(_) => return Err(InjectorError::ReplayState),
        };

        // A claim survives a process restart before delivery begins. Any
        // failure after create_new is deliberately fail-closed: the marker is
        // left in place and the caller must request a new grant.
        file.write_all(b"claimed\n")
            .and_then(|()| file.sync_all())
            .map_err(|_| InjectorError::ReplayState)?;
        sync_directory(&bucket)?;
        Ok(())
    }

    fn prune_expired(&self, now_unix: u64) {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(expires_at) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u64>().ok())
            else {
                continue;
            };
            let is_directory = entry.file_type().is_ok_and(|kind| kind.is_dir());
            if is_directory
                && expires_at.saturating_add(crate::grant::MAX_CLOCK_SKEW_SECS) <= now_unix
            {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn create_private_directory(path: &Path) -> Result<(), InjectorError> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|_| InjectorError::ReplayState)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| InjectorError::ReplayState)?;
    if !metadata.file_type().is_dir() {
        return Err(InjectorError::ReplayState);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(InjectorError::ReplayState);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), InjectorError> {
    std::fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| InjectorError::ReplayState)
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), InjectorError> {
    Ok(())
}
