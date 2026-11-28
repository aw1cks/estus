#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Options every Estus SSH connection pins, whatever the trust policy.
///
/// Command-line `-o` values precede config parsing, so no host stanza can turn
/// on forwarding, local or remote commands, or a TTY. The newest option here is
/// `SetEnv` (OpenSSH 7.8), which keeps Windows' bundled `ssh.exe` usable; the
/// Unix master adds `ForkAfterAuthentication=no` and `SessionType=none` (8.7).
const SESSION_OPTIONS: &[&str] = &[
    "BatchMode=yes",
    "RequestTTY=no",
    "ForwardAgent=no",
    "ForwardX11=no",
    "ClearAllForwardings=yes",
    "PermitLocalCommand=no",
    "RemoteCommand=none",
    // SetEnv uses the first active list: replace operator-configured values.
    "SetEnv=ESTUS=1",
];

const SPAWN_FAILED_MESSAGE: &str =
    "Local SSH process failed to start; run `estus doctor --target <host>` for diagnostics";

impl NotDispatched {
    /// No remote command started, so remote state is known to be unchanged.
    pub(crate) fn error(self) -> crate::reply::ToolError {
        crate::reply::ToolError::new(self.code(), self.message(), false)
    }
}

#[cfg(unix)]
pub(crate) use openssh::{
    Child as OpensshChild, ChildStdin, Command, Error as SshError, Session, Stdio,
};
#[cfg(unix)]
pub(crate) type Child<'s> = OpensshChild<&'s Session>;
#[cfg(unix)]
pub(crate) use unix::{Lease, MasterHealth, NotDispatched, Pool, not_dispatched};

#[cfg(windows)]
pub(crate) use std::process::Stdio;
#[cfg(windows)]
pub(crate) use tokio::process::ChildStdin;
#[cfg(windows)]
pub(crate) use windows::{
    Child, Command, Lease, MasterHealth, NotDispatched, Pool, Session, SshError, not_dispatched,
};
