//! Per-invocation OpenSSH subprocess transport for Windows.
//!
//! Windows OpenSSH does not support `ControlMaster` Unix domain sockets or
//! `SCM_RIGHTS` FD passing, so each command or SFTP subsystem spawns `ssh.exe`
//! directly while preserving Estus's OpenSSH delegation, hardening options,
//! concurrency bounds, and cancellation semantics.
use crate::{
    config::IdentityRole,
    reply::{ErrorCode, SshConnectReason, ToolError},
};
use shell_escape::unix::escape as posix_escape;
use std::{
    borrow::Cow,
    collections::HashMap,
    ffi::OsString,
    io,
    marker::PhantomData,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tempfile::TempDir;
use thiserror::Error;
use tokio::{
    io::AsyncReadExt,
    process::{Child as TokioChild, ChildStderr, ChildStdin, ChildStdout, Command as TokioCommand},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

const CHANNELS: usize = 4;
const LOG_FILE: &str = "ssh.log";
/// OpenSSH logs this at `VERBOSE` once user authentication succeeds, before it
/// opens the session channel that carries the remote command.
const AUTHENTICATED: &[u8] = b"Authenticated to ";
/// The marker follows a handful of key-exchange lines; a longer log without it
/// is treated as authenticated rather than as proof that nothing started.
const LOG_SCAN_LIMIT: u64 = 64 * 1024;

type Key = (String, String, IdentityRole);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    Native,
    Headless,
    Diagnostic,
}

impl Policy {
    fn hardening(self) -> &'static [&'static str] {
        match self {
            Self::Native => &[],
            Self::Headless | Self::Diagnostic => &[
                "StrictHostKeyChecking=yes",
                "UpdateHostKeys=no",
                "AddKeysToAgent=no",
            ],
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum SshError {
    #[error("remote command error: {0}")]
    #[allow(dead_code)]
    Remote(#[source] io::Error),
    #[error("child I/O error: {0}")]
    ChildIo(#[source] io::Error),
    #[error("ssh connection error: {0}")]
    #[allow(dead_code)]
    Connect(#[source] io::Error),
    #[error("ssh master error: {0}")]
    #[allow(dead_code)]
    Master(#[source] io::Error),
    #[error("ssh mux error: {0}")]
    #[allow(dead_code)]
    SshMux(#[source] io::Error),
    #[error("ssh session disconnected")]
    Disconnected,
    #[error("remote process terminated")]
    RemoteProcessTerminated,
    /// `ssh.exe` could not be started, so nothing reached the target.
    #[error("failed to start ssh: {0}")]
    Launch(#[source] io::Error),
    /// `ssh.exe` failed before user authentication, so no command was sent.
    #[error("ssh connection failed before authentication")]
    Unauthenticated(SshConnectReason),
}

/// Transport failure proving that no remote command started.
#[derive(Clone, Copy, Debug)]
pub(crate) enum NotDispatched {
    Spawn,
    Connect(SshConnectReason),
}

impl NotDispatched {
    pub(crate) fn code(self) -> ErrorCode {
        match self {
            Self::Spawn => ErrorCode::SshSpawnFailed,
            Self::Connect(_) => ErrorCode::SshConnectFailed,
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Spawn => super::SPAWN_FAILED_MESSAGE,
            Self::Connect(reason) => reason.message(),
        }
    }

    pub(crate) fn connect_reason(self) -> Option<SshConnectReason> {
        match self {
            Self::Spawn => None,
            Self::Connect(reason) => Some(reason),
        }
    }
}

pub(crate) fn not_dispatched(error: &SshError) -> Option<NotDispatched> {
    match error {
        SshError::Launch(_) => Some(NotDispatched::Spawn),
        SshError::Unauthenticated(reason) => Some(NotDispatched::Connect(*reason)),
        _ => None,
    }
}

pub(crate) struct Session {
    executable: PathBuf,
    ssh_config: Option<PathBuf>,
    destination: String,
    hardening: &'static [&'static str],
    connect_timeout: Duration,
    agent: Option<Option<OsString>>,
}

impl Session {
    pub(crate) fn command(&self, program: impl AsRef<str>) -> Command<'_> {
        let mut cmd = Command::new(self, false);
        cmd.arg(program);
        cmd
    }

    pub(crate) fn subsystem(&self, name: impl AsRef<str>) -> Command<'_> {
        let mut cmd = Command::new(self, true);
        cmd.raw_arg(name);
        cmd
    }
}

pub(crate) struct Command<'s> {
    session: &'s Session,
    subsystem: bool,
    remote_parts: Vec<String>,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
}

impl<'s> Command<'s> {
    fn new(session: &'s Session, subsystem: bool) -> Self {
        Self {
            session,
            subsystem,
            remote_parts: Vec::new(),
            stdin: Stdio::null(),
            stdout: Stdio::null(),
            stderr: Stdio::null(),
        }
    }

    pub(crate) fn arg(&mut self, arg: impl AsRef<str>) -> &mut Self {
        self.remote_parts
            .push(posix_escape(Cow::Borrowed(arg.as_ref())).into_owned());
        self
    }

    pub(crate) fn raw_arg(&mut self, arg: impl AsRef<str>) -> &mut Self {
        self.remote_parts.push(arg.as_ref().to_owned());
        self
    }

    pub(crate) fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for arg in args {
            self.arg(arg);
        }
        self
    }

    pub(crate) fn stdin(&mut self, cfg: Stdio) -> &mut Self {
        self.stdin = cfg;
        self
    }

    pub(crate) fn stdout(&mut self, cfg: Stdio) -> &mut Self {
        self.stdout = cfg;
        self
    }

    pub(crate) fn stderr(&mut self, cfg: Stdio) -> &mut Self {
        self.stderr = cfg;
        self
    }

    pub(crate) async fn spawn(&mut self) -> Result<Child<'s>, SshError> {
        // ssh.exe's own diagnostics go to a private log rather than the command's
        // stderr; `wait` reads it to tell a failed connection from a remote 255.
        let log = tempfile::Builder::new()
            .prefix("estus-ssh-")
            .tempdir()
            .map_err(SshError::Launch)?;
        let mut cmd = self.ssh_command(&log.path().join(LOG_FILE));
        let stdin = std::mem::replace(&mut self.stdin, Stdio::null());
        let stdout = std::mem::replace(&mut self.stdout, Stdio::null());
        let stderr = std::mem::replace(&mut self.stderr, Stdio::null());
        cmd.stdin(stdin)
            .stdout(stdout)
            .stderr(stderr)
            .kill_on_drop(true);
        let inner = cmd.spawn().map_err(SshError::Launch)?;
        Ok(Child {
            inner,
            log,
            _session: PhantomData,
        })
    }

    fn ssh_command(&self, log: &Path) -> TokioCommand {
        let mut cmd = TokioCommand::new(&self.session.executable);
        cmd.arg("-E")
            .arg(log)
            .arg("-o")
            .arg("LogLevel=VERBOSE")
            // Stands in for the Unix master's readiness deadline. It overrides a
            // configured ConnectTimeout and covers only reaching the server.
            .arg("-o")
            .arg(format!(
                "ConnectTimeout={}",
                self.session.connect_timeout.as_secs().max(1)
            ))
            .arg("-o")
            .arg("ControlMaster=no")
            .arg("-o")
            .arg("ControlPath=none");
        // Each invocation is its own connection, so it pins what the Unix master pins.
        for option in super::SESSION_OPTIONS.iter().chain(self.session.hardening) {
            cmd.arg("-o").arg(option);
        }
        if let Some(config) = &self.session.ssh_config {
            cmd.arg("-F").arg(config);
        }
        if let Some(agent) = &self.session.agent {
            match agent {
                Some(sock) => {
                    cmd.env("SSH_AUTH_SOCK", sock);
                }
                None => {
                    cmd.env_remove("SSH_AUTH_SOCK");
                }
            }
        }
        if self.subsystem {
            cmd.arg("-s");
        }
        cmd.arg("--").arg(&self.session.destination);
        let remote = self.remote_parts.join(" ");
        if !remote.is_empty() {
            cmd.arg(remote);
        }
        cmd
    }
}

pub(crate) struct Child<'s> {
    inner: TokioChild,
    log: TempDir,
    _session: PhantomData<&'s Session>,
}

impl Child<'_> {
    pub(crate) fn stdin(&mut self) -> &mut Option<ChildStdin> {
        &mut self.inner.stdin
    }

    pub(crate) fn stdout(&mut self) -> &mut Option<ChildStdout> {
        &mut self.inner.stdout
    }

    pub(crate) fn stderr(&mut self) -> &mut Option<ChildStderr> {
        &mut self.inner.stderr
    }

    pub(crate) async fn wait(mut self) -> Result<ExitStatus, SshError> {
        let status = self.inner.wait().await.map_err(SshError::ChildIo)?;
        // ssh exits 255 on its own failures, which a remote command can also do.
        if status.code() == Some(255) {
            let log = self.log.path().join(LOG_FILE);
            return Err(if authenticated(&log).await {
                SshError::Disconnected
            } else {
                SshError::Unauthenticated(failure_reason(&log).await)
            });
        }
        Ok(status)
    }

    pub(crate) async fn disconnect(mut self) -> Result<(), SshError> {
        let _ = self.inner.kill().await;
        let _ = self.inner.wait().await;
        Ok(())
    }
}

/// Whether the exited ssh.exe got far enough that the remote command may have run.
///
/// Only a readable log without the marker proves it did not. ssh writes each log
/// line before acting on it, and creates no log when it fails while parsing
/// options, so a missing log also means nothing was sent.
async fn authenticated(log: &Path) -> bool {
    let file = match tokio::fs::File::open(log).await {
        Ok(file) => file,
        Err(error) => return error.kind() != io::ErrorKind::NotFound,
    };
    let mut bytes = Vec::new();
    if file
        .take(LOG_SCAN_LIMIT + 1)
        .read_to_end(&mut bytes)
        .await
        .is_err()
    {
        return true;
    }
    bytes.len() as u64 > LOG_SCAN_LIMIT
        || bytes
            .windows(AUTHENTICATED.len())
            .any(|window| window == AUTHENTICATED)
}

/// Why an `ssh.exe` that never authenticated failed, from the end of its log.
async fn failure_reason(log: &Path) -> SshConnectReason {
    let Ok(file) = tokio::fs::File::open(log).await else {
        return SshConnectReason::Unknown;
    };
    let mut bytes = Vec::new();
    if file
        .take(LOG_SCAN_LIMIT)
        .read_to_end(&mut bytes)
        .await
        .is_err()
    {
        return SshConnectReason::Unknown;
    }
    super::classify_connect_failure(
        &bytes[bytes.len().saturating_sub(super::DIAGNOSTIC_TAIL_BYTES)..],
    )
}

/// Master availability is independent of whether a remote operation completed.
pub(crate) enum MasterHealth {
    Available,
    #[allow(dead_code)]
    Lost,
    #[allow(dead_code)]
    Unknown,
}

pub(crate) struct Lease {
    session: Arc<Session>,
    _permit: OwnedSemaphorePermit,
}

impl Lease {
    pub(crate) fn session(&self) -> &Session {
        &self.session
    }

    pub(crate) async fn check_health(&self) -> MasterHealth {
        MasterHealth::Available
    }

    pub(crate) fn invalidate(&self) {}
}

pub(crate) struct Pool {
    channels: Mutex<HashMap<Key, Arc<Semaphore>>>,
    executable: PathBuf,
    agent: Option<Option<OsString>>,
    ssh_config: Option<PathBuf>,
    policy: Policy,
    connect_timeout: Duration,
    shutdown: CancellationToken,
    stopping: CancellationToken,
}

impl Pool {
    pub(crate) fn automation(
        executable: PathBuf,
        ssh_config: Option<PathBuf>,
        connect_timeout: Duration,
        shutdown: CancellationToken,
        agent: Option<OsString>,
        headless: bool,
    ) -> Arc<Self> {
        let mut pool = Self::with_policy(
            executable,
            ssh_config,
            connect_timeout,
            shutdown,
            if headless {
                Policy::Headless
            } else {
                Policy::Native
            },
        );
        if let Some(inner) = Arc::get_mut(&mut pool) {
            inner.agent = Some(agent);
        }
        pool
    }

    pub(crate) fn new(
        executable: PathBuf,
        ssh_config: Option<PathBuf>,
        connect_timeout: Duration,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Self::with_policy(
            executable,
            ssh_config,
            connect_timeout,
            shutdown,
            Policy::Native,
        )
    }

    pub(crate) fn headless(
        executable: PathBuf,
        ssh_config: Option<PathBuf>,
        connect_timeout: Duration,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Self::with_policy(
            executable,
            ssh_config,
            connect_timeout,
            shutdown,
            Policy::Headless,
        )
    }

    pub(crate) fn diagnostic(
        executable: PathBuf,
        ssh_config: Option<PathBuf>,
        connect_timeout: Duration,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Self::with_policy(
            executable,
            ssh_config,
            connect_timeout,
            shutdown,
            Policy::Diagnostic,
        )
    }

    pub(crate) fn matches_native_transport(
        &self,
        executable: &Path,
        ssh_config: Option<&Path>,
    ) -> bool {
        matches!(self.policy, Policy::Native | Policy::Headless)
            && self.agent.is_none()
            && self.executable == executable
            && self.ssh_config.as_deref() == ssh_config
    }

    fn with_policy(
        executable: PathBuf,
        ssh_config: Option<PathBuf>,
        connect_timeout: Duration,
        shutdown: CancellationToken,
        policy: Policy,
    ) -> Arc<Self> {
        Arc::new(Self {
            channels: Mutex::new(HashMap::new()),
            executable,
            agent: None,
            ssh_config,
            policy,
            connect_timeout,
            shutdown,
            stopping: CancellationToken::new(),
        })
    }

    pub(crate) async fn acquire(
        self: &Arc<Self>,
        target: &str,
        destination: &str,
        role: IdentityRole,
        deadline: Instant,
        ct: &CancellationToken,
    ) -> Result<Lease, ToolError> {
        if ct.is_cancelled() || self.shutdown.is_cancelled() || self.stopping.is_cancelled() {
            return Err(ToolError::new(
                ErrorCode::Cancelled,
                "SSH connection cancelled",
                false,
            ));
        }
        if Instant::now() >= deadline {
            return Err(ToolError::new(
                ErrorCode::Timeout,
                "SSH connection deadline expired",
                false,
            ));
        }
        let key = (target.to_owned(), destination.to_owned(), role);
        let semaphore = {
            let mut map = self
                .channels
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(Semaphore::new(CHANNELS))),
            )
        };
        let permit = tokio::select! {
            biased;
            () = ct.cancelled() => {
                return Err(ToolError::new(
                    ErrorCode::Cancelled,
                    "SSH connection cancelled",
                    false,
                ));
            }
            () = self.shutdown.cancelled() => {
                return Err(ToolError::new(
                    ErrorCode::Cancelled,
                    "SSH connection cancelled",
                    false,
                ));
            }
            () = self.stopping.cancelled() => {
                return Err(ToolError::new(
                    ErrorCode::Cancelled,
                    "SSH connection cancelled",
                    false,
                ));
            }
            result = timeout_at(deadline, semaphore.acquire_owned()) => match result {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    return Err(ToolError::new(
                        ErrorCode::ConnectionLost,
                        "SSH connection is unavailable",
                        false,
                    ));
                }
                Err(_) => {
                    return Err(ToolError::new(
                        ErrorCode::Timeout,
                        "SSH connection deadline expired",
                        false,
                    ));
                }
            }
        };
        let session = Arc::new(Session {
            executable: self.executable.clone(),
            ssh_config: self.ssh_config.clone(),
            destination: destination.to_owned(),
            hardening: self.policy.hardening(),
            connect_timeout: self.connect_timeout,
            agent: self.agent.clone(),
        });
        Ok(Lease {
            session,
            _permit: permit,
        })
    }

    pub(crate) async fn shutdown(&self) {
        self.stopping.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn session(hardening: &'static [&'static str]) -> Session {
        Session {
            executable: PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe"),
            ssh_config: Some(PathBuf::from(r"C:\estus\ssh_config")),
            destination: "-oProxyCommand=calc".to_owned(),
            hardening,
            connect_timeout: Duration::from_millis(1500),
            agent: None,
        }
    }

    fn argv(command: &Command<'_>) -> Vec<String> {
        command
            .ssh_command(Path::new(r"C:\tmp\ssh.log"))
            .as_std()
            .get_args()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect()
    }

    fn options(argv: &[String]) -> Vec<&str> {
        argv.windows(2)
            .filter(|pair| pair[0] == "-o")
            .map(|pair| pair[1].as_str())
            .collect()
    }

    #[test]
    fn remote_arguments_are_one_posix_quoted_string_after_the_destination() {
        let session = session(Policy::Headless.hardening());
        let mut command = session.command("printf");
        command
            .args(["%s\n", "it's", "a b", "$(id)", "\"x\" \\y", ""])
            .raw_arg("&& true");
        let argv = argv(&command);
        let separator = argv.iter().position(|arg| arg == "--").unwrap();
        // A destination that looks like an option is still only the destination.
        assert_eq!(argv[separator + 1], "-oProxyCommand=calc");
        assert_eq!(
            argv[separator + 2..],
            [r#"printf '%s
' 'it'\''s' 'a b' '$(id)' '"x" \y' '' && true"#]
        );
        assert!(!argv[..separator].contains(&"-s".to_owned()));
    }

    #[test]
    fn every_invocation_pins_session_and_trust_options() {
        let session = session(Policy::Headless.hardening());
        let argv = argv(&session.subsystem("sftp"));
        let options = options(&argv);
        for option in super::super::SESSION_OPTIONS
            .iter()
            .chain(Policy::Headless.hardening())
            .chain(&[
                "LogLevel=VERBOSE",
                "ConnectTimeout=1",
                "ControlMaster=no",
                "ControlPath=none",
            ])
        {
            assert!(options.contains(option), "{option} missing from {argv:?}");
        }
        let separator = argv.iter().position(|arg| arg == "--").unwrap();
        assert!(argv[..separator].contains(&"-s".to_owned()));
        assert_eq!(argv[separator + 2..], ["sftp"]);
    }

    #[test]
    fn selected_agent_replaces_or_clears_the_inherited_socket() {
        let mut session = session(&[]);
        session.agent = Some(Some(OsString::from(r"\\.\pipe\estus-agent")));
        let command = session.command("true");
        let ssh = command.ssh_command(Path::new("log"));
        let envs: Vec<_> = ssh.as_std().get_envs().collect();
        assert_eq!(
            envs,
            [(
                OsStr::new("SSH_AUTH_SOCK"),
                Some(OsStr::new(r"\\.\pipe\estus-agent"))
            )]
        );
        session.agent = Some(None);
        let command = session.command("true");
        let ssh = command.ssh_command(Path::new("log"));
        let envs: Vec<_> = ssh.as_std().get_envs().collect();
        assert_eq!(envs, [(OsStr::new("SSH_AUTH_SOCK"), None)]);
    }

    #[tokio::test]
    async fn only_a_readable_log_without_the_auth_marker_proves_nothing_ran() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join(LOG_FILE);
        // ssh failed while parsing options, before opening its log.
        assert!(!authenticated(&log).await);
        std::fs::write(
            &log,
            "ssh: Could not resolve hostname host: No such host is known.\r\n",
        )
        .unwrap();
        assert!(!authenticated(&log).await);
        std::fs::write(
            &log,
            "Authenticated to host ([192.0.2.1]:22) using \"publickey\".\r\nTransferred: sent 1, received 2 bytes\r\n",
        )
        .unwrap();
        assert!(authenticated(&log).await);
        // A log too long to scan does not prove that authentication never happened.
        std::fs::write(&log, vec![b'x'; LOG_SCAN_LIMIT as usize + 1]).unwrap();
        assert!(authenticated(&log).await);
        // An unreadable log is not evidence either.
        std::fs::remove_file(&log).unwrap();
        std::fs::create_dir(&log).unwrap();
        assert!(authenticated(&log).await);
    }
}

#[cfg(test)]
mod reason_tests {
    use super::*;

    #[tokio::test]
    async fn an_unauthenticated_failure_is_classified_from_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join(LOG_FILE);
        // No log at all: nothing to classify.
        assert_eq!(failure_reason(&log).await, SshConnectReason::Unknown);
        std::fs::write(
            &log,
            "ssh: Could not resolve hostname host: No such host is known.\r\n",
        )
        .unwrap();
        assert_eq!(
            failure_reason(&log).await,
            SshConnectReason::NameResolutionFailed
        );
        std::fs::write(&log, "user@host: Permission denied (publickey).\r\n").unwrap();
        assert_eq!(
            failure_reason(&log).await,
            SshConnectReason::AuthenticationFailed
        );
    }
}
