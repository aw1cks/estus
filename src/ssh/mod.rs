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

/// Bytes of OpenSSH diagnostics kept to classify a failed connection.
const DIAGNOSTIC_TAIL_BYTES: usize = 4096;

/// Maps OpenSSH's diagnostics for a failed connection onto a closed reason.
///
/// Only the reason leaves this function: ssh's own text carries host names,
/// addresses and paths, and reaches the client through replies and audit. Each
/// line is matched against OpenSSH's literal messages; anything unrecognised is
/// `Unknown`. A line that shows how far the attempt got outranks one that shows
/// where it stalled, and among equals the last line wins: with several
/// addresses, ssh reports the final attempt last.
pub(crate) fn classify_connect_failure(diagnostics: &[u8]) -> crate::reply::SshConnectReason {
    use crate::reply::SshConnectReason as Reason;
    fn classify_line(line: &str) -> Option<(u8, Reason)> {
        let has = |needle: &str| line.contains(needle);
        // A proxy hop's own failure looks like a direct one (its ssh prints the
        // same text) but is followed by these: `-W` gives up, and the outer ssh
        // sees a peer without an address (`UNKNOWN port 65535`).
        if has("stdio forwarding failed") || has("UNKNOWN port 65535") {
            Some((6, Reason::ProxyFailed))
        } else if has("REMOTE HOST IDENTIFICATION HAS CHANGED")
            || has("has changed and you have requested strict checking")
        {
            Some((5, Reason::HostKeyChanged))
        } else if has("Host key verification failed") {
            Some((4, Reason::HostKeyVerificationFailed))
        } else if has("Permission denied (")
            || has("Permission denied, please try again")
            || has("Too many authentication failures")
            || has("No more authentication methods to try")
        {
            Some((3, Reason::AuthenticationFailed))
        } else if has("Connection refused") {
            Some((2, Reason::ConnectionRefused))
        } else if has("Connection timed out") || has("Operation timed out") {
            Some((2, Reason::ConnectionTimedOut))
        } else if has("Could not resolve hostname") || has("No such host is known") {
            Some((2, Reason::NameResolutionFailed))
        } else if has("No route to host") || has("Network is unreachable") {
            Some((2, Reason::NetworkUnreachable))
        } else {
            None
        }
    }
    String::from_utf8_lossy(diagnostics)
        .lines()
        .filter_map(classify_line)
        .max_by_key(|&(rank, _)| rank)
        .map_or(Reason::Unknown, |(_, reason)| reason)
}

impl NotDispatched {
    /// No remote command started, so remote state is known to be unchanged.
    pub(crate) fn error(self) -> crate::reply::ToolError {
        let mut error = crate::reply::ToolError::new(self.code(), self.message(), false);
        error.connect_reason = self.connect_reason();
        error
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply::SshConnectReason as Reason;

    fn classify(text: &str) -> Reason {
        classify_connect_failure(text.as_bytes())
    }

    #[test]
    fn classifies_real_openssh_messages() {
        for (text, expected) in [
            (
                "Host key verification failed.\r\n",
                Reason::HostKeyVerificationFailed,
            ),
            (
                "No ED25519 host key is known for h.example and you have requested strict checking.\nHost key verification failed.\n",
                Reason::HostKeyVerificationFailed,
            ),
            (
                "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
                 @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n\
                 @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
                 IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n\
                 Offending ED25519 key in /home/u/.ssh/known_hosts:3\n\
                 Host key for h.example has changed and you have requested strict checking.\n\
                 Host key verification failed.\n",
                Reason::HostKeyChanged,
            ),
            (
                "u@h.example: Permission denied (publickey,password).\n",
                Reason::AuthenticationFailed,
            ),
            (
                "u@h.example: Permission denied (publickey).\n",
                Reason::AuthenticationFailed,
            ),
            (
                "Permission denied, please try again.\nu@h.example: Permission denied (password).\n",
                Reason::AuthenticationFailed,
            ),
            (
                "Received disconnect from 192.0.2.1 port 22:2: Too many authentication failures\n",
                Reason::AuthenticationFailed,
            ),
            (
                "ssh: connect to host h.example port 22: Connection refused\n",
                Reason::ConnectionRefused,
            ),
            (
                "ssh: connect to host h.example port 22: Connection timed out\n",
                Reason::ConnectionTimedOut,
            ),
            (
                "ssh: connect to host h.example port 22: Operation timed out\n",
                Reason::ConnectionTimedOut,
            ),
            (
                "ssh: Could not resolve hostname h.example: Name or service not known\n",
                Reason::NameResolutionFailed,
            ),
            (
                "ssh: Could not resolve hostname h.example: nodename nor servname provided, or not known\n",
                Reason::NameResolutionFailed,
            ),
            (
                "ssh: Could not resolve hostname h.example: No such host is known.\r\n",
                Reason::NameResolutionFailed,
            ),
            (
                "ssh: connect to host h.example port 22: No route to host\n",
                Reason::NetworkUnreachable,
            ),
            (
                "ssh: connect to host h.example port 22: Network is unreachable\n",
                Reason::NetworkUnreachable,
            ),
            (
                "channel 0: open failed: connect failed: Connection refused\nstdio forwarding failed\nkex_exchange_identification: Connection closed by remote host\nConnection closed by UNKNOWN port 65535\n",
                Reason::ProxyFailed,
            ),
            (
                // A jump host that cannot be reached looks like a direct failure
                // until the outer ssh reports the peer without an address.
                "ssh: connect to host jump.example port 22: Connection refused\nkex_exchange_identification: Connection closed by remote host\nConnection closed by UNKNOWN port 65535\n",
                Reason::ProxyFailed,
            ),
        ] {
            assert_eq!(classify(text), expected, "{text:?}");
        }
    }

    #[test]
    fn unrecognized_or_empty_diagnostics_are_unknown() {
        for text in [
            "",
            "\n\n",
            "kex_exchange_identification: Connection closed by remote host\n",
            "ssh_exchange_identification: read: Connection reset by peer\n",
            "Bad owner or permissions on /home/u/.ssh/config\n",
            "Could not create directory '/home/u/.ssh' (Permission denied).\n",
            "Load key \"/home/u/.ssh/id\": Permission denied\n",
            "Warning: Permanently added 'h.example' (ED25519) to the list of known hosts.\n",
            "ssh: Bad configuration option: foo\n",
        ] {
            assert_eq!(classify(text), Reason::Unknown, "{text:?}");
        }
        // Not UTF-8: replacement characters must not panic or match.
        assert_eq!(
            classify_connect_failure(&[0xff, 0xfe, b'\n', 0x80]),
            Reason::Unknown
        );
    }

    #[test]
    fn multi_line_tails_prefer_how_far_the_attempt_got_then_the_last_line() {
        // Several addresses: the final attempt is the one that decides.
        assert_eq!(
            classify(
                "ssh: connect to host h port 22: Connection timed out\nssh: connect to host h port 22: Network is unreachable\n"
            ),
            Reason::NetworkUnreachable
        );
        // The first address refused, the second answered and rejected the login.
        assert_eq!(
            classify(
                "ssh: connect to host h port 22: Connection refused\nu@h: Permission denied (publickey).\n"
            ),
            Reason::AuthenticationFailed
        );
        // Noise before and after the deciding message does not hide it.
        assert_eq!(
            classify(
                "Warning: Permanently added 'h' (ED25519) to the list of known hosts.\nu@h: Permission denied (publickey).\nssh: something unrelated\n"
            ),
            Reason::AuthenticationFailed
        );
    }
}
