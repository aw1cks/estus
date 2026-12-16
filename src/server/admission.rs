use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
#[cfg(unix)]
use std::{fs::File, os::fd::AsFd};

#[cfg(unix)]
use nix::{
    dir::Dir,
    errno::Errno,
    fcntl::{OFlag, openat, renameat},
    sys::stat::{Mode, SFlag, fstat},
    unistd::{UnlinkatFlags, unlinkat},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, OwnedSemaphorePermit, RwLock, Semaphore},
    time::{Instant, sleep_until},
};
use tokio_util::sync::CancellationToken;

use crate::{
    audit,
    config::ConfigError,
    reply::{ErrorCode, ToolError},
    strict_json,
};

const READ_SLOTS: usize = 4;
const MAX_DYNAMIC_GATES: usize = 256;
const MAX_PERSISTED_RECORD_BYTES: usize = 4096;
static PERSIST_NONCE: AtomicU64 = AtomicU64::new(1);
/// Identifies each recorded uncertainty, so a clear only removes the one its
/// acknowledgement covered. Restored records use 0; recordings start at 1.
static QUARANTINE_EPOCH: AtomicU64 = AtomicU64::new(1);

const KNOWN_EXECUTORS: &[&str] = &[
    "native_sftp",
    "native_shell",
    "native_argv",
    "native_sudo",
    "native_payload",
    "ansible_module",
    "unknown",
];

/// Closed set of quarantine causes; persisted and audited by wire string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QuarantineCause {
    Error(ErrorCode),
    UnsupportedWorkspaceEntry,
    WorkerLost,
}

impl QuarantineCause {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Error(code) => ErrorCode::as_str(code),
            Self::UnsupportedWorkspaceEntry => "unsupported_workspace_entry",
            Self::WorkerLost => "worker_lost",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        let extra = match value {
            "unsupported_workspace_entry" => Some(Self::UnsupportedWorkspaceEntry),
            "worker_lost" => Some(Self::WorkerLost),
            _ => None,
        };
        serde_json::from_value(serde_json::Value::String(value.into()))
            .map(Self::Error)
            .ok()
            .or(extra)
    }
}

fn intern_known(table: &[&'static str], value: &str) -> Option<&'static str> {
    table.iter().copied().find(|candidate| *candidate == value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionMode {
    /// Shared 4-slot read; allowed while quarantined; never quarantines target.
    SharedRead,
    /// Exclusive non-mutating probe; allowed while quarantined; never quarantines target.
    ExclusiveProbe,
    /// Multiplexed channel execution holding shared read gate; overlaps with other execs
    /// while excluding ExclusiveWrite/ExclusiveProbe; blocked while quarantined; quarantines
    /// target on lost ack/owner.
    MultiplexedExec,
    /// Exclusive target mutation; blocked while quarantined; quarantines target on lost ack/owner.
    ExclusiveWrite,
}

#[derive(Clone)]
struct QuarantineState {
    authority: String,
    executor: &'static str,
    cause: QuarantineCause,
    persisted: bool,
    epoch: u64,
}

pub(super) struct ClearedQuarantine {
    pub(super) authority: String,
    pub(super) executor: &'static str,
    pub(super) cause: &'static str,
}

struct DispatchContext {
    host: String,
    authority: String,
    executor: &'static str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRecord {
    schema: u32,
    host: String,
    authority: String,
    executor: String,
    cause: String,
}

struct Persistence {
    #[cfg(unix)]
    dir: File,
    #[cfg(windows)]
    dir: crate::windows_fs::PinnedDir,
    /// Serializes record writes against unlinks so one transition's file
    /// operation cannot interleave with another's.
    transition: Mutex<()>,
}

fn record_stem(host: &str) -> String {
    hex::encode(Sha256::digest(host.as_bytes()))
}

/// The record stem named by a state directory entry, `None` for a temporary file.
fn record_entry(name: &str) -> Result<Option<&str>, &'static str> {
    if name.starts_with(".tmp-") {
        return Ok(None);
    }
    let Some(stem) = name.strip_suffix(".json") else {
        return Err("unexpected entry in quarantine state directory");
    };
    if stem.len() != 64 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid quarantine state filename");
    }
    Ok(Some(stem))
}

/// Reads and validates the record stored under `stem`.
fn read_record(file: impl Read, stem: &str) -> Result<(String, QuarantineState), &'static str> {
    let mut bytes = Vec::new();
    file.take(MAX_PERSISTED_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read quarantine state record")?;
    if bytes.len() > MAX_PERSISTED_RECORD_BYTES {
        return Err("quarantine state record exceeds size bound");
    }
    let record: PersistedRecord = strict_json::parse(&bytes)
        .and_then(serde_json::from_value)
        .map_err(|_| "malformed quarantine state record")?;
    if record.schema != 1
        || record.host.is_empty()
        || record.host.len() > 256
        || record.host.chars().any(char::is_control)
        || record.authority.is_empty()
        || record.authority.len() > 128
        || record_stem(&record.host) != stem
    {
        return Err("invalid quarantine state record identity");
    }
    let executor = intern_known(KNOWN_EXECUTORS, &record.executor)
        .ok_or("unknown executor in quarantine state record")?;
    let cause = QuarantineCause::from_str(&record.cause)
        .ok_or("unknown cause in quarantine state record")?;
    Ok((
        record.host,
        QuarantineState {
            authority: record.authority,
            executor,
            cause,
            persisted: true,
            epoch: 0,
        },
    ))
}

fn record_payload(host: &str, state: &QuarantineState) -> std::io::Result<Vec<u8>> {
    serde_json::to_vec(&PersistedRecord {
        schema: 1,
        host: host.to_owned(),
        authority: state.authority.clone(),
        executor: state.executor.to_owned(),
        cause: state.cause.as_str().to_owned(),
    })
    .map_err(std::io::Error::other)
}

#[cfg(unix)]
impl Persistence {
    fn open(path: &Path) -> Result<(Self, BTreeMap<String, QuarantineState>), ConfigError> {
        let invalid = |reason: &'static str| ConfigError::new("quarantine.state_dir", reason);
        let dir = File::from(
            openat(
                nix::fcntl::AT_FDCWD,
                path,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| invalid("cannot open private quarantine state directory"))?,
        );
        let st = fstat(&dir).map_err(|_| invalid("cannot inspect quarantine state directory"))?;
        if !SFlag::from_bits_truncate(st.st_mode).contains(SFlag::S_IFDIR)
            || st.st_uid != nix::unistd::geteuid().as_raw()
            || (st.st_mode & 0o077) != 0
        {
            return Err(invalid(
                "quarantine state directory must be owned by the current UID with mode 0700",
            ));
        }
        let mut stream = Dir::openat(
            &dir,
            c".",
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| invalid("cannot enumerate quarantine state directory"))?;
        let mut restored = BTreeMap::new();
        for entry in stream.iter() {
            let entry = entry.map_err(|_| invalid("cannot read quarantine state entry"))?;
            let name_bytes = entry.file_name().to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| invalid("invalid entry in quarantine state directory"))?;
            let Some(stem) = record_entry(name).map_err(invalid)? else {
                continue;
            };
            let file = File::from(
                openat(
                    &dir,
                    entry.file_name(),
                    OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|_| invalid("cannot open quarantine state record"))?,
            );
            let meta = fstat(&file).map_err(|_| invalid("cannot stat quarantine state record"))?;
            if !SFlag::from_bits_truncate(meta.st_mode).contains(SFlag::S_IFREG)
                || meta.st_uid != nix::unistd::geteuid().as_raw()
            {
                return Err(invalid(
                    "quarantine state record must be an owned regular file",
                ));
            }
            let (host, state) = read_record(file, stem).map_err(invalid)?;
            restored.insert(host, state);
        }
        Ok((
            Self {
                dir,
                transition: Mutex::new(()),
            },
            restored,
        ))
    }

    fn save(&self, host: &str, state: &QuarantineState) -> std::io::Result<()> {
        let _guard = self
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stem = record_stem(host);
        let final_name = std::ffi::CString::new(format!("{stem}.json"))
            .map_err(|_| std::io::Error::other("invalid cstring"))?;
        let nonce = PERSIST_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_name = std::ffi::CString::new(format!(".tmp-{stem}-{nonce}"))
            .map_err(|_| std::io::Error::other("invalid cstring"))?;
        let payload = record_payload(host, state)?;
        let mut file = File::from(
            openat(
                &self.dir,
                tmp_name.as_c_str(),
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC,
                Mode::S_IRUSR | Mode::S_IWUSR,
            )
            .map_err(std::io::Error::from)?,
        );
        if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_data()) {
            let _ = unlinkat(&self.dir, tmp_name.as_c_str(), UnlinkatFlags::NoRemoveDir);
            return Err(err);
        }
        drop(file);
        if let Err(err) = renameat(
            self.dir.as_fd(),
            tmp_name.as_c_str(),
            self.dir.as_fd(),
            final_name.as_c_str(),
        ) {
            let _ = unlinkat(&self.dir, tmp_name.as_c_str(), UnlinkatFlags::NoRemoveDir);
            return Err(std::io::Error::from(err));
        }
        // The rename is durable only once the directory entry itself is flushed.
        self.dir.sync_data()
    }

    fn remove(&self, host: &str) -> std::io::Result<()> {
        let _guard = self
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stem = record_stem(host);
        let final_name = std::ffi::CString::new(format!("{stem}.json"))
            .map_err(|_| std::io::Error::other("invalid cstring"))?;
        match unlinkat(&self.dir, final_name.as_c_str(), UnlinkatFlags::NoRemoveDir) {
            Ok(()) => self.dir.sync_data(),
            Err(Errno::ENOENT) => Ok(()),
            Err(err) => Err(std::io::Error::from(err)),
        }
    }
}

#[cfg(windows)]
impl Persistence {
    fn open(path: &Path) -> Result<(Self, BTreeMap<String, QuarantineState>), ConfigError> {
        let invalid = |reason: &'static str| ConfigError::new("quarantine.state_dir", reason);
        let dir = crate::windows_fs::PinnedDir::open(path)
            .map_err(|_| invalid("quarantine state directory must be a real directory"))?;
        let mut restored = BTreeMap::new();
        let entries = std::fs::read_dir(dir.path())
            .map_err(|_| invalid("cannot enumerate quarantine state directory"))?;
        for entry in entries {
            let entry = entry.map_err(|_| invalid("cannot read quarantine state entry"))?;
            let name_os = entry.file_name();
            let name = name_os
                .to_str()
                .ok_or_else(|| invalid("invalid entry in quarantine state directory"))?;
            let Some(stem) = record_entry(name).map_err(invalid)? else {
                continue;
            };
            let file = crate::windows_fs::open_no_follow(
                std::fs::OpenOptions::new().read(true),
                &entry.path(),
            )
            .map_err(|_| invalid("cannot open quarantine state record"))?;
            if !file
                .metadata()
                .map_err(|_| invalid("cannot stat quarantine state record"))?
                .is_file()
            {
                return Err(invalid("quarantine state record must be a regular file"));
            }
            let (host, state) = read_record(file, stem).map_err(invalid)?;
            restored.insert(host, state);
        }
        Ok((
            Self {
                dir,
                transition: Mutex::new(()),
            },
            restored,
        ))
    }

    fn save(&self, host: &str, state: &QuarantineState) -> std::io::Result<()> {
        let _guard = self
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stem = record_stem(host);
        let final_path = self.dir.path().join(format!("{stem}.json"));
        let nonce = PERSIST_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.dir.path().join(format!(".tmp-{stem}-{nonce}"));
        let payload = record_payload(host, state)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_data()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        drop(file);
        if let Err(err) = std::fs::rename(&tmp_path, &final_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        // The rename is durable only once the directory entry itself is flushed.
        self.dir.sync()
    }

    fn remove(&self, host: &str) -> std::io::Result<()> {
        let _guard = self
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stem = record_stem(host);
        let final_path = self.dir.path().join(format!("{stem}.json"));
        match std::fs::remove_file(&final_path) {
            Ok(()) => self.dir.sync(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
}

/// A quarantine record on disk, for the `estus quarantine` command.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StoredQuarantine {
    pub(crate) host: String,
    pub(crate) authority: String,
    pub(crate) executor: &'static str,
    pub(crate) cause: &'static str,
}

/// Every record in the state directory at `path`, by host. The directory and
/// each record are validated exactly as server startup validates them.
pub(crate) fn stored_quarantines(path: &Path) -> Result<Vec<StoredQuarantine>, ConfigError> {
    let (_, restored) = Persistence::open(path)?;
    Ok(restored
        .into_iter()
        .map(|(host, state)| StoredQuarantine {
            host,
            authority: state.authority,
            executor: state.executor,
            cause: state.cause.as_str(),
        })
        .collect())
}

/// Removes the record for `host` from the state directory at `path` and returns
/// it; `None` when there was none. A running server keeps its in-memory gate
/// regardless.
pub(crate) fn clear_stored_quarantine(
    path: &Path,
    host: &str,
) -> Result<Option<StoredQuarantine>, ConfigError> {
    let (persistence, mut restored) = Persistence::open(path)?;
    let Some(state) = restored.remove(host) else {
        return Ok(None);
    };
    persistence.remove(host).map_err(|_| {
        ConfigError::new(
            "quarantine.state_dir",
            "cannot remove quarantine state record",
        )
    })?;
    Ok(Some(StoredQuarantine {
        host: host.to_owned(),
        authority: state.authority,
        executor: state.executor,
        cause: state.cause.as_str(),
    }))
}

struct TargetGate {
    rw: Arc<RwLock<()>>,
    reads: Arc<Semaphore>,
    quarantine: Mutex<Option<QuarantineState>>,
    persistence: Option<Arc<Persistence>>,
}

impl Clone for TargetGate {
    fn clone(&self) -> Self {
        Self {
            rw: Arc::clone(&self.rw),
            reads: Arc::clone(&self.reads),
            quarantine: Mutex::new(
                self.quarantine
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            ),
            persistence: self.persistence.clone(),
        }
    }
}

impl TargetGate {
    fn new(persistence: Option<Arc<Persistence>>) -> Arc<Self> {
        Self::with_quarantine(None, persistence)
    }

    fn with_quarantine(
        initial: Option<QuarantineState>,
        persistence: Option<Arc<Persistence>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            rw: Arc::new(RwLock::new(())),
            reads: Arc::new(Semaphore::new(READ_SLOTS)),
            quarantine: Mutex::new(initial),
            persistence,
        })
    }

    /// Flips the in-memory gate and then writes the durable record, so the
    /// reply that reports the quarantine is never returned before the record
    /// lands. The write+fsync runs on a blocking thread; no gate lock is held
    /// across it, and the gate is already closed if the write fails.
    pub(super) async fn set_quarantine(
        &self,
        host: &str,
        authority: String,
        executor: &'static str,
        cause: QuarantineCause,
    ) {
        let state = QuarantineState {
            authority: authority.clone(),
            executor,
            cause,
            persisted: true,
            epoch: QUARANTINE_EPOCH.fetch_add(1, Ordering::Relaxed),
        };
        self.flip_quarantine(state.clone(), host, &authority, executor, cause);
        let Some(persistence) = self.persistence.clone() else {
            return;
        };
        let owned = host.to_owned();
        let saved = tokio::task::spawn_blocking(move || persistence.save(&owned, &state))
            .await
            .is_ok_and(|result| result.is_ok());
        if !saved {
            self.mark_persistence_degraded();
            audit::emit(&serde_json::json!({
                "event": "quarantine_persist_failed",
                "target": host,
            }));
        }
    }

    /// Synchronous variant for the drop path, where the runtime may be gone.
    fn set_quarantine_inline(
        &self,
        host: &str,
        authority: String,
        executor: &'static str,
        cause: QuarantineCause,
    ) {
        let state = QuarantineState {
            authority: authority.clone(),
            executor,
            cause,
            persisted: true,
            epoch: QUARANTINE_EPOCH.fetch_add(1, Ordering::Relaxed),
        };
        self.flip_quarantine(state.clone(), host, &authority, executor, cause);
        let Some(persistence) = &self.persistence else {
            return;
        };
        if persistence.save(host, &state).is_err() {
            self.mark_persistence_degraded();
            audit::emit(&serde_json::json!({
                "event": "quarantine_persist_failed",
                "target": host,
            }));
        }
    }

    /// Clears the uncertainty present when the acknowledgement arrived, and
    /// only that one. Leases record uncertainty while still holding the gate,
    /// so the exclusive guard drains admitted executions and serializes
    /// concurrent clears; one that recorded a newer uncertainty meanwhile was
    /// not covered by the acknowledgement and keeps the target quarantined.
    /// The durable record is removed before the in-memory gate opens so the
    /// cleared reply is never returned before the record is unlinked.
    pub(super) async fn clear_quarantine(
        &self,
        host: &str,
        deadline: Instant,
        ct: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Result<Option<ClearedQuarantine>, ToolError> {
        let Some(acknowledged) = self.quarantine_epoch() else {
            return Ok(None);
        };
        let _exclusive =
            wait_for(deadline, ct, shutdown, Arc::clone(&self.rw).write_owned()).await?;
        match self.quarantine_epoch() {
            None => return Ok(None),
            Some(current) if current != acknowledged => {
                return Err(ToolError::new(
                    ErrorCode::TargetQuarantined,
                    "Target recorded a new uncertain mutation while the clear waited; inspect target state again before clearing",
                    false,
                ));
            }
            Some(_) => {}
        }
        if let Some(persistence) = self.persistence.clone() {
            let host_name = host.to_owned();
            let removed = tokio::task::spawn_blocking(move || persistence.remove(&host_name)).await;
            if !removed.is_ok_and(|result| result.is_ok()) {
                return Err(ToolError::new(
                    ErrorCode::IoError,
                    "Persistent target quarantine state could not be cleared",
                    false,
                ));
            }
        }
        let previous = self
            .quarantine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        Ok(previous.map(|previous| ClearedQuarantine {
            authority: previous.authority,
            executor: previous.executor,
            cause: previous.cause.as_str(),
        }))
    }

    fn quarantine_epoch(&self) -> Option<u64> {
        self.quarantine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|state| state.epoch)
    }

    fn flip_quarantine(
        &self,
        state: QuarantineState,
        host: &str,
        authority: &str,
        executor: &'static str,
        cause: QuarantineCause,
    ) {
        {
            let mut guard = self
                .quarantine
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(state);
        }
        audit::target_quarantine(
            "quarantined",
            host,
            Some(authority),
            Some(executor),
            cause.as_str(),
        );
    }

    fn mark_persistence_degraded(&self) {
        let mut guard = self
            .quarantine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = guard.as_mut() {
            state.persisted = false;
        }
    }

    async fn check_quarantined_and_retry(&self, host: &str) -> bool {
        let retry_state = {
            let guard = self
                .quarantine
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(state) = guard.as_ref() else {
                return false;
            };
            (!state.persisted).then(|| state.clone())
        };
        if let (Some(state), Some(persistence)) = (retry_state, self.persistence.clone()) {
            let owned = host.to_owned();
            let saved = tokio::task::spawn_blocking(move || persistence.save(&owned, &state))
                .await
                .is_ok_and(|result| result.is_ok());
            if saved {
                let mut guard = self
                    .quarantine
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(current) = guard.as_mut() {
                    current.persisted = true;
                }
                drop(guard);
                audit::emit(&serde_json::json!({
                    "event": "quarantine_persist_recovered",
                    "target": host,
                }));
            }
        }
        true
    }
    fn is_quarantined(&self) -> bool {
        self.quarantine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

struct GateEntry {
    gate: Arc<TargetGate>,
    last_used: u64,
}

struct AdmissionState {
    gates: BTreeMap<String, GateEntry>,
    seq: u64,
}

pub(super) struct TargetAdmission {
    dynamic_hosts: bool,
    persistence: Option<Arc<Persistence>>,
    state: Mutex<AdmissionState>,
}

impl TargetAdmission {
    #[cfg(test)]
    pub(super) fn new<'a>(hosts: impl Iterator<Item = &'a String>, dynamic_hosts: bool) -> Self {
        Self::new_with_persistence(hosts, dynamic_hosts, None)
            .expect("in-memory target admission cannot fail")
    }

    /// Opens the durable record set when a state directory is configured; each
    /// gate then owns a share of it and writes through on its own transition.
    pub(super) fn new_with_persistence<'a>(
        hosts: impl Iterator<Item = &'a String>,
        dynamic_hosts: bool,
        state_dir: Option<&Path>,
    ) -> Result<Self, ConfigError> {
        let (persistence, mut restored) = match state_dir {
            Some(path) => {
                let (persistence, map) = Persistence::open(path)?;
                (Some(Arc::new(persistence)), map)
            }
            None => (None, BTreeMap::new()),
        };
        let mut seq = 0u64;
        let mut gates: BTreeMap<String, GateEntry> = hosts
            .map(|host| {
                seq += 1;
                let initial = restored.remove(host);
                (
                    host.clone(),
                    GateEntry {
                        gate: TargetGate::with_quarantine(initial, persistence.clone()),
                        last_used: seq,
                    },
                )
            })
            .collect();
        if dynamic_hosts {
            // Every persisted quarantine is restored: dropping one would silently
            // reopen a host nobody reconciled. Quarantined gates are never
            // evicted and do not count toward the dynamic gate capacity.
            for (host, initial) in restored {
                seq += 1;
                gates.insert(
                    host,
                    GateEntry {
                        gate: TargetGate::with_quarantine(Some(initial), persistence.clone()),
                        last_used: seq,
                    },
                );
            }
        }
        Ok(Self {
            dynamic_hosts,
            persistence,
            state: Mutex::new(AdmissionState { gates, seq }),
        })
    }
}

impl TargetAdmission {
    pub(super) fn contains(&self, host: &str) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.gates.contains_key(host)
    }

    pub(super) fn quarantine_info(&self, host: &str) -> Option<crate::config::QuarantineStatus> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let gate = state.gates.get(host)?;
        let q = gate
            .gate
            .quarantine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.as_ref().map(|item| crate::config::QuarantineStatus {
            authority: item.authority.clone(),
            executor: item.executor,
            cause: item.cause.as_str(),
            persistence_degraded: !item.persisted,
        })
    }

    pub(super) async fn acquire(
        &self,
        host: &str,
        mode: AdmissionMode,
        deadline: Instant,
        ct: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Result<TargetLease, ToolError> {
        match mode {
            AdmissionMode::SharedRead => self
                .acquire_read(host, deadline, ct, shutdown)
                .await
                .map(TargetLease::Read),
            AdmissionMode::ExclusiveProbe => self
                .acquire_probe(host, deadline, ct, shutdown)
                .await
                .map(TargetLease::Probe),
            AdmissionMode::MultiplexedExec => self
                .acquire_exec(host, deadline, ct, shutdown)
                .await
                .map(TargetLease::Exec),
            AdmissionMode::ExclusiveWrite => self
                .acquire_write(host, deadline, ct, shutdown)
                .await
                .map(TargetLease::Write),
        }
    }

    pub(super) async fn acquire_read(
        &self,
        host: &str,
        deadline: Instant,
        ct: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Result<ReadLease, ToolError> {
        let gate = self.gate(host)?;
        let permit = wait_for(
            deadline,
            ct,
            shutdown,
            Arc::clone(&gate.reads).acquire_owned(),
        )
        .await?
        .map_err(|_| {
            ToolError::new(
                ErrorCode::Cancelled,
                "Target gate closed before dispatch",
                false,
            )
        })?;
        let guard = wait_for(deadline, ct, shutdown, Arc::clone(&gate.rw).read_owned()).await?;
        Ok(ReadLease {
            _guard: guard,
            _permit: permit,
        })
    }

    async fn acquire_probe(
        &self,
        host: &str,
        deadline: Instant,
        ct: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Result<ProbeLease, ToolError> {
        let gate = self.gate(host)?;
        let guard = wait_for(deadline, ct, shutdown, Arc::clone(&gate.rw).write_owned()).await?;
        Ok(ProbeLease { _guard: guard })
    }

    async fn acquire_exec(
        &self,
        host: &str,
        deadline: Instant,
        ct: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Result<ExecLease, ToolError> {
        let gate = self.gate(host)?;
        let guard = wait_for(deadline, ct, shutdown, Arc::clone(&gate.rw).read_owned()).await?;
        if gate.check_quarantined_and_retry(host).await {
            return Err(quarantined_error());
        }
        Ok(ExecLease {
            gate,
            _guard: guard,
            dispatched: None,
        })
    }

    pub(super) async fn acquire_write(
        &self,
        host: &str,
        deadline: Instant,
        ct: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Result<WriteLease, ToolError> {
        let gate = self.gate(host)?;
        let guard = wait_for(deadline, ct, shutdown, Arc::clone(&gate.rw).write_owned()).await?;
        if gate.check_quarantined_and_retry(host).await {
            return Err(quarantined_error());
        }
        Ok(WriteLease {
            gate,
            _guard: guard,
            dispatched: None,
        })
    }

    pub(super) async fn clear_quarantine(
        &self,
        host: &str,
        deadline: Instant,
        ct: &CancellationToken,
        shutdown: &CancellationToken,
    ) -> Result<Option<ClearedQuarantine>, ToolError> {
        let Some(gate) = ({
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.gates.get(host).map(|entry| Arc::clone(&entry.gate))
        }) else {
            return Ok(None);
        };
        gate.clear_quarantine(host, deadline, ct, shutdown).await
    }

    fn gate(&self, host: &str) -> Result<Arc<TargetGate>, ToolError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.seq = state.seq.saturating_add(1);
        let seq = state.seq;
        if let Some(entry) = state.gates.get_mut(host) {
            entry.last_used = seq;
            return Ok(Arc::clone(&entry.gate));
        }
        if !self.dynamic_hosts {
            return Err(ToolError::new(
                ErrorCode::PolicyDenied,
                "Operation is not authorized",
                false,
            ));
        }
        // Quarantined gates stay until cleared, so only the others are bounded.
        let open_gates = state
            .gates
            .values()
            .filter(|entry| !entry.gate.is_quarantined())
            .count();
        if open_gates >= MAX_DYNAMIC_GATES {
            let victim = state
                .gates
                .iter()
                .filter(|(_, entry)| {
                    Arc::strong_count(&entry.gate) == 1
                        && !entry.gate.is_quarantined()
                        && entry.gate.reads.available_permits() == READ_SLOTS
                        && entry.gate.rw.try_write().is_ok()
                })
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(name, _)| name.clone());
            let Some(victim) = victim else {
                return Err(ToolError::new(
                    ErrorCode::ResourceLimit,
                    "Dynamic target gate capacity reached",
                    false,
                ));
            };
            state.gates.remove(&victim);
        }
        let gate = TargetGate::new(self.persistence.clone());
        state.gates.insert(
            host.to_owned(),
            GateEntry {
                gate: Arc::clone(&gate),
                last_used: seq,
            },
        );
        Ok(gate)
    }
}

fn quarantined_error() -> ToolError {
    ToolError::new(
        ErrorCode::TargetQuarantined,
        "Target is quarantined after an uncertain remote mutation; read-only tools still work: inspect target state (for example with inspect_processes), then run change_target_quarantine_clear after independent reconciliation",
        false,
    )
}

async fn wait_for<F>(
    deadline: Instant,
    ct: &CancellationToken,
    shutdown: &CancellationToken,
    future: F,
) -> Result<F::Output, ToolError>
where
    F: Future,
{
    if ct.is_cancelled() || shutdown.is_cancelled() {
        return Err(ToolError::new(
            ErrorCode::Cancelled,
            "Request cancelled before dispatch",
            false,
        ));
    }
    if Instant::now() >= deadline {
        return Err(ToolError::new(
            ErrorCode::Timeout,
            "Operation deadline expired waiting for target gate",
            false,
        ));
    }
    tokio::select! {
        biased;
        _ = ct.cancelled() => Err(ToolError::new(ErrorCode::Cancelled,
            "Request cancelled before dispatch",
            false,
        )),
        _ = shutdown.cancelled() => Err(ToolError::new(ErrorCode::Cancelled,
            "Server shutting down before dispatch",
            false,
        )),
        _ = sleep_until(deadline) => Err(ToolError::new(ErrorCode::Timeout,
            "Operation deadline expired waiting for target gate",
            false,
        )),
        output = future => Ok(output),
    }
}

pub(super) struct ReadLease {
    _guard: OwnedRwLockReadGuard<()>,
    _permit: OwnedSemaphorePermit,
}

pub(super) struct ProbeLease {
    _guard: OwnedRwLockWriteGuard<()>,
}

pub(super) struct ExecLease {
    gate: Arc<TargetGate>,
    _guard: OwnedRwLockReadGuard<()>,
    dispatched: Option<DispatchContext>,
}

impl ExecLease {
    fn mark_dispatched(&mut self, host: String, authority: String, executor: &'static str) {
        self.dispatched = Some(DispatchContext {
            host,
            authority,
            executor,
        });
    }

    pub(super) async fn finish(&mut self, quarantine_target: bool, cause: Option<ErrorCode>) {
        if let Some(ctx) = self.dispatched.take()
            && quarantine_target
            && let Some(cause) = cause.map(QuarantineCause::Error)
        {
            self.gate
                .set_quarantine(&ctx.host, ctx.authority, ctx.executor, cause)
                .await;
        }
    }
}

impl Drop for ExecLease {
    fn drop(&mut self) {
        if let Some(ctx) = self.dispatched.take()
            && !self.gate.is_quarantined()
        {
            self.gate.set_quarantine_inline(
                &ctx.host,
                ctx.authority,
                ctx.executor,
                QuarantineCause::WorkerLost,
            );
        }
    }
}

pub(super) struct WriteLease {
    gate: Arc<TargetGate>,
    _guard: OwnedRwLockWriteGuard<()>,
    dispatched: Option<DispatchContext>,
}

impl WriteLease {
    pub(super) fn mark_dispatched(
        &mut self,
        host: String,
        authority: String,
        executor: &'static str,
    ) {
        self.dispatched = Some(DispatchContext {
            host,
            authority,
            executor,
        });
    }

    pub(super) async fn finish(&mut self, quarantine_target: bool, cause: Option<ErrorCode>) {
        if let Some(ctx) = self.dispatched.take()
            && quarantine_target
            && let Some(cause) = cause.map(QuarantineCause::Error)
        {
            self.gate
                .set_quarantine(&ctx.host, ctx.authority, ctx.executor, cause)
                .await;
        }
    }
}

impl Drop for WriteLease {
    fn drop(&mut self) {
        if let Some(ctx) = self.dispatched.take()
            && !self.gate.is_quarantined()
        {
            self.gate.set_quarantine_inline(
                &ctx.host,
                ctx.authority,
                ctx.executor,
                QuarantineCause::WorkerLost,
            );
        }
    }
}

pub(super) enum TargetLease {
    Read(#[allow(dead_code)] ReadLease),
    Probe(#[allow(dead_code)] ProbeLease),
    Exec(ExecLease),
    Write(WriteLease),
}

impl TargetLease {
    pub(super) fn mark_dispatched(
        &mut self,
        host: String,
        authority: String,
        executor: &'static str,
    ) {
        match self {
            Self::Read(_) | Self::Probe(_) => {}
            Self::Exec(lease) => lease.mark_dispatched(host, authority, executor),
            Self::Write(lease) => lease.mark_dispatched(host, authority, executor),
        }
    }

    pub(super) async fn finish(&mut self, quarantine_target: bool, cause: Option<ErrorCode>) {
        match self {
            Self::Read(_) | Self::Probe(_) => {}
            Self::Exec(lease) => lease.finish(quarantine_target, cause).await,
            Self::Write(lease) => lease.finish(quarantine_target, cause).await,
        }
    }
}
#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use super::*;
    use crate::reply::ErrorCode;

    fn admission_with(hosts: &[&str]) -> TargetAdmission {
        let owned: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
        TargetAdmission::new(owned.iter(), false)
    }

    #[tokio::test]
    async fn four_reads_overlap_fifth_waits_and_write_serializes() {
        let admission = Arc::new(admission_with(&["alpha"]));
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        let r1 = admission
            .acquire_read("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();
        let r2 = admission
            .acquire_read("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();
        let r3 = admission
            .acquire_read("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();
        let r4 = admission
            .acquire_read("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();

        let fifth_acquired = Arc::new(AtomicUsize::new(0));
        let fifth_flag = Arc::clone(&fifth_acquired);
        let adm5 = Arc::clone(&admission);
        let ct5 = ct.clone();
        let sd5 = shutdown.clone();
        let fifth = tokio::spawn(async move {
            let _r5 = adm5
                .acquire_read("alpha", deadline, &ct5, &sd5)
                .await
                .unwrap();
            fifth_flag.store(1, Ordering::Release);
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(fifth_acquired.load(Ordering::Acquire), 0);

        drop(r1);
        fifth.await.unwrap();
        assert_eq!(fifth_acquired.load(Ordering::Acquire), 1);

        // A pending write must wait until active reads finish.
        let write_acquired = Arc::new(AtomicUsize::new(0));
        let write_flag = Arc::clone(&write_acquired);
        let adm_w = Arc::clone(&admission);
        let ct_w = ct.clone();
        let sd_w = shutdown.clone();
        let writer = tokio::spawn(async move {
            let mut w = adm_w
                .acquire_write("alpha", deadline, &ct_w, &sd_w)
                .await
                .unwrap();
            write_flag.store(1, Ordering::Release);
            w.finish(false, None).await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(write_acquired.load(Ordering::Acquire), 0);

        drop((r2, r3, r4));
        writer.await.unwrap();
        assert_eq!(write_acquired.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn cancellation_at_each_wait_point_releases_ownership() {
        let admission = Arc::new(admission_with(&["alpha"]));
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        // Saturate 4 read slots so 5th read waits at semaphore.
        let ct_ok = CancellationToken::new();
        let r1 = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
        let r2 = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
        let r3 = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
        let r4 = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();

        let ct_wait_sem = CancellationToken::new();
        let ct_wait_sem_trigger = ct_wait_sem.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            ct_wait_sem_trigger.cancel();
        });
        let err = admission
            .acquire_read("alpha", deadline, &ct_wait_sem, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(!err.remote_state_unknown);

        drop((r1, r2, r3, r4));

        // Hold exclusive write lock so both read (at rw.read_owned) and write (at rw.write_owned) wait.
        let mut w = admission
            .acquire_write("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
        let ct_wait_rw_read = CancellationToken::new();
        let ct_wait_rw_read_trigger = ct_wait_rw_read.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            ct_wait_rw_read_trigger.cancel();
        });
        let err = admission
            .acquire_read("alpha", deadline, &ct_wait_rw_read, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(!err.remote_state_unknown);

        // Partial read_permit MUST have been released when rw.read_owned cancelled.
        let ct_wait_rw_write = CancellationToken::new();
        let ct_wait_rw_write_trigger = ct_wait_rw_write.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            ct_wait_rw_write_trigger.cancel();
        });
        let err = admission
            .acquire_write("alpha", deadline, &ct_wait_rw_write, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(!err.remote_state_unknown);

        w.finish(false, None).await;
        drop(w);

        // All 4 read slots remain available after cancelled waits.
        let _a = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
        let _b = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
        let _c = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
        let _d = admission
            .acquire_read("alpha", deadline, &ct_ok, &shutdown)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn uncertain_write_and_owner_loss_quarantine_writes_while_reads_remain_open() {
        let admission = admission_with(&["alpha"]);
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        let mut w1 = admission
            .acquire_write("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();
        w1.mark_dispatched("alpha".into(), "ordinary".into(), "native_payload");
        w1.finish(true, Some(ErrorCode::Timeout)).await;
        drop(w1);

        let blocked = admission
            .acquire_write("alpha", deadline, &ct, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(blocked.code(), ErrorCode::TargetQuarantined);
        assert!(!blocked.remote_state_unknown);

        // Reads still succeed while quarantined.
        let _r = admission
            .acquire_read("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();
        drop(_r);

        // Exclusive probes also remain open while quarantined and never quarantine on failure.
        let mut p = admission
            .acquire(
                "alpha",
                AdmissionMode::ExclusiveProbe,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        p.mark_dispatched("alpha".into(), "ordinary".into(), "native_payload");
        p.finish(true, Some(ErrorCode::Timeout)).await;
        drop(p);

        // Multiplexed exec is blocked while quarantined.
        let blocked_exec = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(blocked_exec.code(), ErrorCode::TargetQuarantined);

        // Unknown or non-quarantined targets return None.
        assert!(
            admission
                .clear_quarantine("missing", deadline, &ct, &shutdown)
                .await
                .unwrap()
                .is_none()
        );
        let cleared = admission
            .clear_quarantine("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cleared.cause, "timeout");
        assert!(
            admission
                .clear_quarantine("alpha", deadline, &ct, &shutdown)
                .await
                .unwrap()
                .is_none()
        );

        // Multiplexed exec overlaps concurrently and quarantines on uncertain completion.
        let mut e1 = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        let mut e2 = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        e1.mark_dispatched("alpha".into(), "ordinary".into(), "native_shell");
        e2.mark_dispatched("alpha".into(), "ordinary".into(), "native_shell");
        e1.finish(false, None).await;
        e2.finish(true, Some(ErrorCode::Timeout)).await;
        drop((e1, e2));
        assert_eq!(
            admission
                .acquire_write("alpha", deadline, &ct, &shutdown)
                .await
                .err()
                .unwrap()
                .code(),
            ErrorCode::TargetQuarantined
        );
        let cleared = admission
            .clear_quarantine("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cleared.executor, "native_shell");
        assert_eq!(cleared.cause, "timeout");

        // Owner lost after dispatch without finish() also quarantines atomically on Drop.
        let mut w2 = admission
            .acquire_write("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();
        w2.mark_dispatched("alpha".into(), "ordinary".into(), "native_payload");
        drop(w2);

        let blocked = admission
            .acquire_write("alpha", deadline, &ct, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(blocked.code(), ErrorCode::TargetQuarantined);
        let cleared = admission
            .clear_quarantine("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cleared.cause, "worker_lost");
    }

    #[tokio::test]
    async fn dynamic_host_gates_cap_open_gates_at_256_and_never_evict_quarantine() {
        let admission = TargetAdmission::new(std::iter::empty(), true);
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        // Saturate 256 dynamic gates with active read leases.
        let mut active_reads = Vec::new();
        for idx in 0..256 {
            let host = format!("host-{idx:03}");
            active_reads.push(
                admission
                    .acquire_read(&host, deadline, &ct, &shutdown)
                    .await
                    .unwrap(),
            );
        }
        // 257th distinct host must reject with resource_limit while all 256 are active.
        let overflow = admission
            .acquire_read("host-256", deadline, &ct, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(overflow.code(), ErrorCode::ResourceLimit);

        // Quarantine host-000, drop its active lease, and verify it cannot be evicted.
        let first_read = active_reads.remove(0);
        drop(first_read);
        let mut w0 = admission
            .acquire_write("host-000", deadline, &ct, &shutdown)
            .await
            .unwrap();
        w0.mark_dispatched("host-000".into(), "ordinary".into(), "native_payload");
        w0.finish(true, Some(ErrorCode::Timeout)).await;

        // A quarantined gate no longer counts toward the cap: host-256 gets a gate
        // without evicting anything, and host-000 keeps its quarantine.
        let r256 = admission
            .acquire_read("host-256", deadline, &ct, &shutdown)
            .await
            .unwrap();
        assert!(admission.contains("host-000"));
        assert!(admission.contains("host-001"));

        // 256 open gates are active again: the next host is refused.
        let blocked = admission
            .acquire_read("host-257", deadline, &ct, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(blocked.code(), ErrorCode::ResourceLimit);

        // Drop idle non-quarantined host-001: host-257 evicts it, never host-000.
        let second_read = active_reads.remove(0);
        drop(second_read);
        let r257 = admission
            .acquire_read("host-257", deadline, &ct, &shutdown)
            .await
            .unwrap();
        assert!(!admission.contains("host-001"));
        assert!(admission.contains("host-000"));
        assert!(
            admission
                .acquire_write("host-000", deadline, &ct, &shutdown)
                .await
                .is_err()
        );
        drop((r256, r257));
        drop(active_reads);
    }

    #[tokio::test]
    async fn persistent_quarantine_survives_restart_and_rejects_unsafe_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("quarantine");
        std::fs::create_dir(&state_dir).unwrap();
        let hosts = ["alpha".to_owned()];

        // World/group-accessible directory fails closed. Windows checks no ACLs.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&state_dir))
                    .is_err()
            );
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // A private directory loads, persists across restarts, and unlinks on clear.
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        {
            let adm1 = TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&state_dir))
                .unwrap();
            let mut w = adm1
                .acquire_write("alpha", deadline, &ct, &shutdown)
                .await
                .unwrap();
            w.mark_dispatched("alpha".into(), "ordinary".into(), "native_sftp");
            w.finish(true, Some(ErrorCode::Timeout)).await;
        }
        // An interrupted write leaves a temporary file behind; restarts ignore it.
        std::fs::write(state_dir.join(".tmp-interrupted-0"), b"{").unwrap();
        let adm2 =
            TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&state_dir)).unwrap();
        assert_eq!(
            adm2.quarantine_info("alpha"),
            Some(crate::config::QuarantineStatus {
                authority: "ordinary".into(),
                executor: "native_sftp",
                cause: "timeout",
                persistence_degraded: false,
            })
        );
        let blocked = adm2
            .acquire_write("alpha", deadline, &ct, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(blocked.code(), ErrorCode::TargetQuarantined);
        let cleared = adm2
            .clear_quarantine("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cleared.executor, "native_sftp");
        assert_eq!(cleared.cause, "timeout");
        drop(adm2);

        let adm3 =
            TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&state_dir)).unwrap();
        assert!(adm3.quarantine_info("alpha").is_none());
    }

    /// A quarantine state directory with the private mode persistence requires.
    fn private_state_dir(parent: &tempfile::TempDir) -> std::path::PathBuf {
        let dir = parent.path().join("quarantine");
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[tokio::test]
    async fn clear_drains_admitted_execs_and_keeps_uncertainty_recorded_meanwhile() {
        let parent = tempfile::tempdir().unwrap();
        let dir = private_state_dir(&parent);
        let hosts = ["alpha".to_owned()];
        let restart =
            || TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&dir)).unwrap();
        let admission = restart();
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut first = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        let mut second = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        first.mark_dispatched("alpha".into(), "ordinary".into(), "native_shell");
        second.mark_dispatched("alpha".into(), "ordinary".into(), "native_argv");
        first.finish(true, Some(ErrorCode::Timeout)).await;
        drop(first);

        // The acknowledgement covers the first uncertainty only; the clear
        // waits for the execution that is still admitted.
        let clear = admission.clear_quarantine("alpha", deadline, &ct, &shutdown);
        tokio::pin!(clear);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut clear)
                .await
                .is_err()
        );
        second.finish(true, Some(ErrorCode::Timeout)).await;
        drop(second);
        assert_eq!(
            clear.await.err().unwrap().code(),
            ErrorCode::TargetQuarantined
        );

        // Neither the live gate nor the durable record lost the newer uncertainty.
        assert_eq!(
            admission
                .acquire_write("alpha", deadline, &ct, &shutdown)
                .await
                .err()
                .unwrap()
                .code(),
            ErrorCode::TargetQuarantined
        );
        assert_eq!(
            restart()
                .quarantine_info("alpha")
                .map(|state| state.executor),
            Some("native_argv")
        );

        // A fresh acknowledgement covers it.
        let cleared = admission
            .clear_quarantine("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cleared.executor, "native_argv");
        assert!(restart().quarantine_info("alpha").is_none());
    }

    #[tokio::test]
    async fn concurrent_clears_settle_once_without_panicking() {
        let parent = tempfile::tempdir().unwrap();
        let dir = private_state_dir(&parent);
        let hosts = ["alpha".to_owned()];
        let admission =
            TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&dir)).unwrap();
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut write = admission
            .acquire_write("alpha", deadline, &ct, &shutdown)
            .await
            .unwrap();
        write.mark_dispatched("alpha".into(), "ordinary".into(), "native_sftp");
        write.finish(true, Some(ErrorCode::Timeout)).await;
        drop(write);

        let (left, right) = tokio::join!(
            admission.clear_quarantine("alpha", deadline, &ct, &shutdown),
            admission.clear_quarantine("alpha", deadline, &ct, &shutdown),
        );
        let cleared = [left.unwrap(), right.unwrap()];
        assert_eq!(cleared.iter().flatten().count(), 1);
        assert!(
            admission
                .acquire_write("alpha", deadline, &ct, &shutdown)
                .await
                .is_ok()
        );
    }

    #[test]
    fn persisted_records_reject_foreign_names_and_tampered_contents() {
        let stem = record_stem("alpha");
        assert_eq!(record_entry(".tmp-interrupted-0"), Ok(None));
        assert_eq!(
            record_entry(&format!("{stem}.json")),
            Ok(Some(stem.as_str()))
        );
        for name in [
            "notes.txt".to_owned(),
            format!("{stem}.json.bak"),
            "abc.json".to_owned(),
            format!("{}.json", "g".repeat(64)),
        ] {
            assert!(record_entry(&name).is_err(), "{name}");
        }

        let state = QuarantineState {
            authority: "ordinary".into(),
            executor: "native_sftp",
            cause: QuarantineCause::WorkerLost,
            persisted: false,
            epoch: 7,
        };
        let valid = record_payload("alpha", &state).unwrap();
        let (host, restored) = read_record(valid.as_slice(), &stem).unwrap();
        assert_eq!(host, "alpha");
        assert_eq!(restored.authority, "ordinary");
        assert_eq!(restored.executor, "native_sftp");
        assert_eq!(restored.cause, QuarantineCause::WorkerLost);
        assert!(restored.persisted);

        // A record renamed to another host's file must not quarantine that host.
        assert_eq!(
            read_record(valid.as_slice(), &record_stem("beta")).err(),
            Some("invalid quarantine state record identity")
        );
        let tampered = |field: &str, value: &str| {
            let mut record: serde_json::Value = serde_json::from_slice(&valid).unwrap();
            record[field] = value.into();
            serde_json::to_vec(&record).unwrap()
        };
        for (bytes, reason) in [
            (
                vec![b' '; MAX_PERSISTED_RECORD_BYTES + 1],
                "quarantine state record exceeds size bound",
            ),
            (b"{".to_vec(), "malformed quarantine state record"),
            (
                tampered("executor", "local_shell"),
                "unknown executor in quarantine state record",
            ),
            (
                tampered("cause", "operator_note"),
                "unknown cause in quarantine state record",
            ),
            (
                tampered("authority", ""),
                "invalid quarantine state record identity",
            ),
        ] {
            assert_eq!(read_record(bytes.as_slice(), &stem).err(), Some(reason));
        }
    }

    #[tokio::test]
    async fn multiplexed_exec_excludes_write_and_probe_while_overlapping_exec() {
        let hosts = ["alpha".to_owned()];
        let admission = TargetAdmission::new(hosts.iter(), false);
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let short = || Instant::now() + Duration::from_millis(60);

        let e1 = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        let e2 = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();

        let write_blocked = admission
            .acquire(
                "alpha",
                AdmissionMode::ExclusiveWrite,
                short(),
                &ct,
                &shutdown,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(write_blocked.code(), ErrorCode::Timeout);
        let probe_blocked = admission
            .acquire(
                "alpha",
                AdmissionMode::ExclusiveProbe,
                short(),
                &ct,
                &shutdown,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(probe_blocked.code(), ErrorCode::Timeout);
        drop((e1, e2));

        let w = admission
            .acquire(
                "alpha",
                AdmissionMode::ExclusiveWrite,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        let exec_blocked = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                short(),
                &ct,
                &shutdown,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(exec_blocked.code(), ErrorCode::Timeout);
        drop(w);

        let p = admission
            .acquire(
                "alpha",
                AdmissionMode::ExclusiveProbe,
                deadline,
                &ct,
                &shutdown,
            )
            .await
            .unwrap();
        let exec_blocked_by_probe = admission
            .acquire(
                "alpha",
                AdmissionMode::MultiplexedExec,
                short(),
                &ct,
                &shutdown,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(exec_blocked_by_probe.code(), ErrorCode::Timeout);
        drop(p);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn quarantine_persistence_failure_marks_degraded_and_retries_on_write() {
        use std::os::unix::fs::PermissionsExt;
        // Root ignores the 0500 mode below, so the write this test needs to fail succeeds.
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("quarantine");
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let hosts = ["alpha".to_owned()];
        let adm =
            TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&state_dir)).unwrap();
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        {
            let mut w = adm
                .acquire_write("alpha", deadline, &ct, &shutdown)
                .await
                .unwrap();
            w.mark_dispatched("alpha".into(), "ordinary".into(), "native_sftp");
            w.finish(true, Some(ErrorCode::Timeout)).await;
        }
        let info = adm.quarantine_info("alpha").unwrap();
        assert!(info.persistence_degraded);

        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let blocked = adm
            .acquire_write("alpha", deadline, &ct, &shutdown)
            .await
            .err()
            .unwrap();
        assert_eq!(blocked.code(), ErrorCode::TargetQuarantined);
        let info = adm.quarantine_info("alpha").unwrap();
        assert!(!info.persistence_degraded);

        drop(adm);
        let adm2 =
            TargetAdmission::new_with_persistence(hosts.iter(), false, Some(&state_dir)).unwrap();
        assert_eq!(
            adm2.quarantine_info("alpha"),
            Some(crate::config::QuarantineStatus {
                authority: "ordinary".into(),
                executor: "native_sftp",
                cause: "timeout",
                persistence_degraded: false,
            })
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn every_persisted_quarantine_survives_restart_and_new_hosts_still_get_gates() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("quarantine");
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ct = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let count = MAX_DYNAMIC_GATES + 20;
        let hosts: Vec<String> = (0..count).map(|i| format!("host-{i}")).collect();
        let none: [String; 0] = [];
        {
            let adm =
                TargetAdmission::new_with_persistence(none.iter(), true, Some(&state_dir)).unwrap();
            for host in &hosts {
                let mut w = adm
                    .acquire_write(host, deadline, &ct, &shutdown)
                    .await
                    .unwrap();
                w.mark_dispatched(host.clone(), "ordinary".into(), "native_sftp");
                w.finish(true, Some(ErrorCode::Timeout)).await;
            }
        }
        let adm =
            TargetAdmission::new_with_persistence(none.iter(), true, Some(&state_dir)).unwrap();
        for host in &hosts {
            assert!(
                adm.quarantine_info(host).is_some(),
                "{host} lost its quarantine"
            );
        }
        // Quarantined gates don't use up the dynamic capacity.
        let fresh = adm
            .acquire_write("fresh-host", deadline, &ct, &shutdown)
            .await;
        assert!(fresh.is_ok());
    }
}
