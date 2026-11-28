#!/usr/bin/env bash
# Windows end-to-end spike: Windows' own ssh.exe and estus.exe against a Linux
# target running in WSL2 on the same machine.
#
# Run from Git Bash on a Windows host with a WSL2 distribution that has
# openssh-server and python3 installed and is the default distribution:
#   bash scripts/windows-e2e.sh path/to/estus.exe
# Everything stays in one process tree: sshd runs in the foreground of a
# wsl.exe session that this script owns, and it stops when the script exits.
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

estus=$(cygpath -m "$(realpath "$1")")
openssh=C:/Windows/System32/OpenSSH
ssh="$openssh/ssh.exe"
work=$(cygpath -m "$USERPROFILE")/.estus-e2e
port=2222
failures=0

check() {
  if "$@"; then echo "PASS: $description"; else echo "FAIL: $description"; failures=$((failures + 1)); fi
}

rm -rf "$work"
mkdir -p "$work"
"$ssh" -V

# Client key and the files ssh.exe reads must be private to this user, or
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
cat > "$work/ssh_config" <<EOF
Host estus-target
  HostName 127.0.0.1
  Port $port
  User estus
  IdentityFile $work/id_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile $work/known_hosts
  GlobalKnownHostsFile NUL
  StrictHostKeyChecking yes
  ConnectTimeout 5

Host estus-refused
  HostName 127.0.0.1
  Port 1
  User estus
  IdentityFile $work/id_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile $work/known_hosts
  GlobalKnownHostsFile NUL
  StrictHostKeyChecking yes
  ConnectTimeout 5
EOF

wsl.exe -u root -- /usr/sbin/sshd -D -e -f /srv/estus/sshd_config > "$work/sshd.log" 2>&1 &
sshd_session=$!
trap 'kill "$sshd_session" 2>/dev/null || true
  for log in "$work"/*.log; do echo "--- $(basename "$log")"; cat "$log"; done' EXIT
# Wait for the listener without attempting authentication. Look for the host
# key itself: ssh-keyscan.exe's status stayed non-zero on the runner.
for _ in $(seq 1 30); do
  "$openssh/ssh-keyscan.exe" -t ed25519 -p "$port" 127.0.0.1 2>/dev/null | grep -q ssh-ed25519 && break
  sleep 1
done

# Plain ssh.exe, run the way Estus runs it: -E log at VERBOSE.
run() {
  local log=$1
  shift
  set +e
  "$ssh" -E "$log" -o LogLevel=VERBOSE -o BatchMode=yes -F "$work/ssh_config" "$@"
  rc=$?
  set -e
}

run "$work/ok.log" estus-target 'printf ok' > "$work/ok.out"
description="command output and exit 0 over localhost:$port"
check test "$rc" = 0 -a "$(cat "$work/ok.out")" = ok
description="-E log records 'Authenticated to' after a successful login"
check grep -q 'Authenticated to ' "$work/ok.log"

run "$work/remote255.log" estus-target 'exit 255'
description="a remote exit 255 reaches the caller as 255"
check test "$rc" = 255
description="... and its log has the authentication marker"
check grep -q 'Authenticated to ' "$work/remote255.log"

run "$work/refused.log" -o Port=1 estus-target true
description="a refused connection exits 255"
check test "$rc" = 255
description="... and its log, if any, has no authentication marker"
check sh -c "! grep -q 'Authenticated to ' '$work/refused.log' 2>/dev/null"

run "$work/badopt.log" -o NoSuchOption=1 estus-target true
description="an unknown option exits 255 before writing a log"
check test "$rc" = 255 -a ! -s "$work/badopt.log"

# Estus hands ssh.exe the whole remote command as one POSIX-quoted argument.
run "$work/quote.log" estus-target "printf '%s|' 'it'\\''s' 'a b' '\$(id)' '\"x\" \\y'" > "$work/quote.out"
description="one quoted argument survives argv parsing and the remote shell"
check test "$(cat "$work/quote.out")" = "it's|a b|\$(id)|\"x\" \\y|"

printf 'payload\n' > "$work/upload.txt"
printf 'put %s up.txt\nget up.txt %s\n' "$work/upload.txt" "$work/download.txt" > "$work/sftp.batch"
set +e
"$openssh/sftp.exe" -F "$work/ssh_config" -o BatchMode=yes -b "$work/sftp.batch" estus-target
rc=$?
set -e
description="SFTP subsystem round trip"
check test "$rc" = 0 -a "$(cat "$work/download.txt" 2>/dev/null)" = payload

# Estus itself, through Windows ssh.exe.
cat > "$work/estus.toml" <<EOF
[ssh]
executable = "$ssh"
config_file = "$work/ssh_config"

[targets.wsl]
ssh_host = "estus-target"

[targets.refused]
ssh_host = "estus-refused"
EOF
set +e
"$estus" --config "$work/estus.toml" doctor --target wsl
rc=$?
set -e
description="estus doctor reaches the target over ssh and sftp"
check test "$rc" = 0

set +e
"$estus" --config "$work/estus.toml" doctor --target refused > "$work/doctor-refused.json"
rc=$?
set -e
cat "$work/doctor-refused.json"
description="estus doctor reports the SSH check failed for an unreachable target"
check grep -q '"ssh":{"status":"failed","error_code":"ssh_connect_failed"' "$work/doctor-refused.json"

echo "$failures failure(s)"
test "$failures" = 0
