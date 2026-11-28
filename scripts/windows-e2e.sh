#!/usr/bin/env bash
# Provide a Linux SSH target in WSL2 for the Windows end-to-end suite, then run
# a command against it, usually that suite:
#   bash scripts/windows-e2e.sh cargo test --locked --test windows_e2e -- --ignored
#
# Run from Git Bash on a Windows host whose default WSL2 distribution has
# openssh-server and python3 installed. The command sees ESTUS_E2E_SSH_CONFIG,
# an OpenSSH config for Windows' own ssh.exe with two hosts: `estus-target`
# (user `estus`, pinned host key) and `estus-refused` (nothing listening).
# sshd runs in the foreground of a wsl.exe session this script owns, so the
# target stops when the script exits.
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

openssh=C:/Windows/System32/OpenSSH
work=$(cygpath -m "$USERPROFILE")/.estus-e2e
port=2222

rm -rf "$work"
mkdir -p "$work"
"$openssh/ssh.exe" -V

# The client key and every file ssh.exe reads must be private to this user, or
# Windows OpenSSH refuses them.
"$openssh/ssh-keygen.exe" -q -t ed25519 -N '' -C estus-e2e -f "$work/id_ed25519"
icacls "$(cygpath -w "$work")" /inheritance:r /grant:r "$USERNAME:(OI)(CI)F" /T >/dev/null

# The target: an unprivileged account and a private sshd on the WSL side.
wsl.exe -u root -- sh -euc '
  id estus >/dev/null 2>&1 || useradd -m -s /bin/sh estus
  # useradd leaves the password locked ("!"), and sshd without PAM refuses
  # locked accounts even for key logins. "*" matches no password.
  usermod -p "*" estus
  # sshd reads authorized_keys as the user, so its directory must be searchable.
  install -d -m 755 /srv/estus
  install -d -m 700 /run/sshd
  rm -f /srv/estus/host_key /srv/estus/host_key.pub
  ssh-keygen -q -t ed25519 -N "" -f /srv/estus/host_key
  cat > /srv/estus/sshd_config <<EOF
Port '"$port"'
ListenAddress 0.0.0.0
HostKey /srv/estus/host_key
AuthorizedKeysFile /srv/estus/authorized_keys
AuthenticationMethods publickey
PermitRootLogin no
Subsystem sftp internal-sftp
PidFile none
LogLevel VERBOSE
# Deliberate failures (bad option, refused port) must not lock out 127.0.0.1.
PerSourcePenalties no
EOF
'
# Strip any CR, whatever line endings ssh-keygen.exe used.
tr -d '\r' < "$work/id_ed25519.pub" \
  | wsl.exe -u root -- sh -euc 'cat > /srv/estus/authorized_keys && chmod 644 /srv/estus/authorized_keys'
printf '[127.0.0.1]:%s %s\n' "$port" "$(wsl.exe -u root -- cat /srv/estus/host_key.pub)" \
  | tr -d '\r' > "$work/known_hosts"
for host in "estus-target $port" "estus-refused 1"; do
  read -r name host_port <<< "$host"
  cat >> "$work/ssh_config" <<EOF
Host $name
  HostName 127.0.0.1
  Port $host_port
  User estus
  IdentityFile $work/id_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile $work/known_hosts
  GlobalKnownHostsFile NUL
  StrictHostKeyChecking yes
  ConnectTimeout 5

EOF
done

wsl.exe -u root -- /usr/sbin/sshd -D -e -f /srv/estus/sshd_config > "$work/sshd.log" 2>&1 &
sshd_session=$!
trap 'kill "$sshd_session" 2>/dev/null || true; echo "--- sshd log"; cat "$work/sshd.log"' EXIT
# Wait for the listener without attempting authentication. Look for the host
# key itself: ssh-keyscan.exe's status stayed non-zero on the runner.
for _ in $(seq 1 30); do
  "$openssh/ssh-keyscan.exe" -t ed25519 -p "$port" 127.0.0.1 2>/dev/null | grep -q ssh-ed25519 && break
  sleep 1
done

ESTUS_E2E_SSH_CONFIG="$work/ssh_config" "$@"
