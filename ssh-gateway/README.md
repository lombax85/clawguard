# OpenSSH gateway sidecar (experimental)

This directory contains the Linux/OpenSSH sidecar for ClawGuard's experimental
SSH access gateway. It deliberately does not implement SSH in Node.js:

- inbound authentication and channel handling use stock `sshd`;
- a root-owned global `ForceCommand` wrapper requests ClawGuard approval;
- outbound transport and host verification use stock `ssh`;
- ClawGuard alone resolves the upstream key and exposes a short-lived
  per-session `ssh-agent` socket after approval.

## Trust and credential boundaries

The inbound client key and the upstream key are different credentials.

- `./data/ssh-gateway/authorized_keys` contains **public keys only** and grants
  access to the restricted `gateway` account in this sidecar.
- The upstream private key belongs in ClawGuard's secret configuration/backend,
  under the `ssh-agent-key` plugin. It is fed to `ssh-add` through stdin and is
  never mounted into this sidecar or returned to the client.
- `/run/clawguard-ssh` is a private named volume shared by only the ClawGuard
  and sidecar containers. It carries a Unix broker socket and ephemeral agent
  sockets, not a private-key file.
- `/data` is a separate named volume that persists the sidecar's inbound
  Ed25519 host key across recreation.

The `gateway` session account is fixed at UID/GID `10001`. The `sshd` master
starts as root, as normal for OpenSSH, then drops privileges for the session.
ClawGuard keeps ownership of the runtime directories and sockets and grants the
sidecar access only through group `10001`; the sidecar cannot list or replace
other lease paths. The numeric gateway UID remains fixed at `10001` as well.
The experimental ClawGuard container itself must run as root: it creates each
agent as UID/GID `10001`, then root loads the key (which OpenSSH explicitly
permits) and retains cleanup control over the non-listable parent directory.

Anyone with root or Docker control on the trusted host can use an active agent
socket. Keep Docker and the host outside the untrusted agent's control.

## Configure

### 1. Inbound public keys

Create the host-side public-key file:

```bash
mkdir -p ./data/ssh-gateway
cp ~/.ssh/id_ed25519.pub ./data/ssh-gateway/authorized_keys
chmod 600 ./data/ssh-gateway/authorized_keys
```

The file may contain more than one OpenSSH public-key line. It must not contain
an upstream private key. Compose mounts the containing directory read-only and
the entrypoint copies the file into the unprivileged account's home with strict
ownership and mode. If the file is absent or empty, the complete stack still
starts but the sidecar installs an empty key list and denies every inbound
login. Recreate `clawguard-ssh` after adding or changing the file.

### 2. Broker and service

Set `sshBroker.enabled: true` in `clawguard.yaml`; the remaining values below
match the image and Compose defaults:

```yaml
sshBroker:
  enabled: true
  runtimeDir: /run/clawguard-ssh
  socketPath: /run/clawguard-ssh/broker.sock
  gatewayUid: 10001
  gatewayGid: 10001
  approvalTimeoutMs: 90000
  credentialTimeoutMs: 30000
  leaseTtlSeconds: 120
  maxSessionSeconds: 3600
  sshAgentPath: /usr/bin/ssh-agent
  sshAddPath: /usr/bin/ssh-add
  sshKeyscanPath: /usr/bin/ssh-keyscan
  maxConcurrentLeases: 10
```

Add an SSH service in YAML (the strict-mode default). With
`admin.strictMode: false`, the dashboard provides a dedicated SSH host wizard.
ClawGuard can scan the validated target for its public host identity, display
the SHA-256 fingerprint for confirmation, and persist the selected identity.
Private keys already attached to SSH services appear as saved backend
credentials, grouped when several services use the same key. Selecting one
does not return private material to the browser. The wizard can also generate
an Ed25519 key server-side; manual imports and the complete JSON editor remain
available as advanced paths. For YAML, resolve the key from a protected secret
backend; this example uses the existing Vault reference syntax:

```yaml
services:
  production-ssh:
    protocol: ssh
    upstream: ssh://ssh.example.com:22
    auth:
      type: plugin
      pluginPath: ssh-agent-key
      pluginConfig:
        username: deploy
        privateKey: "vault:secret/data/ssh/production#privateKey"
    policy:
      default: require_approval
    ssh:
      # Syntactically complete example only: replace it with the verified key.
      knownHostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
      allowPrivateTarget: false

security:
  allowedUpstreams:
    - ssh.example.com
```

`upstream` must be exactly `ssh://host:port`: no username, path, query or
fragment. The upstream username comes only from the credential plugin. A
private, loopback or link-local target requires `allowPrivateTarget: true`;
leave it `false` for public targets.

Service aliases are intentionally restricted to 1-64 letters, digits,
hyphens or underscores because the same alias crosses YAML, broker JSON and
the forced-command parser.

Choose one server identity mode:

- `knownHostKey`: the complete, single-line OpenSSH public host key
  (`key-type base64`), not its fingerprint. Verify it through a trusted channel.
- `trustOnFirstUse: true`: omit `knownHostKey`. During the first approved
  connection, ClawGuard scans the validated target IP and saves its public key
  in SQLite. The first observed identity is trusted without independent
  verification. Later connections use that saved key with strict OpenSSH
  checking. A mismatch terminates the connection; it never replaces the key.

The saved identity is bound to the service alias and upstream URL. It survives
restarts. The SSH wizard and proposal review offer both modes. To accept a
verified server key rotation, use the wizard's **Detect and review it now** or
manual mode and save the new pinned key. Do not delete the saved identity to
bypass a mismatch.

Telegram must be configured and paired. Unlike development HTTP behavior, SSH
never auto-approves when Telegram is absent: no approver, bot error, denial or
timeout all fail closed, and cached HTTP approvals are not reused. An explicit
Telegram `/allow <service> <duration>` grant permits new sessions until its
expiry, with mandatory silent logs. `/revoke <service>` ends it early. These
commands do not terminate sessions that are already open.

If you customize `sshBroker.socketPath`, set the sidecar environment variable
`CLAWGUARD_SSH_BROKER_SOCKET` to the same path and mount its parent at the same
location in both containers. Keep
`CLAWGUARD_SSH_BROKER_TIMEOUT_SECONDS` greater than the configured approval
and credential-retrieval timeouts plus setup margin; the Compose default is
135 seconds versus 90 + 30 seconds in the broker defaults.

## Start and enroll the client

The SSH and FTP sidecars are part of the normal Compose lifecycle, so plain
`up` and `down` always manage the complete stack. Start it with:

```bash
docker compose up -d --build
docker compose logs clawguard-ssh
```

The published gateway ports bind to loopback by default. To accept clients on
a LAN interface without editing the versioned Compose file, set
`CLAWGUARD_GATEWAY_BIND_IP` to that interface's IP in the ignored `.env`.

The sidecar generates an Ed25519 **inbound gateway** host key on first start and
prints its SHA-256 fingerprint. The key persists in the
`clawguard-ssh-host-keys` volume. Verify this fingerprint before accepting the
gateway host key on a client.

Do not remove the host-key volume casually: doing so changes the gateway's
identity and should trigger a client warning. An intentional rotation requires
independent verification and an explicit client `known_hosts` update.

## Client usage

The first forced-command argument is always the configured ClawGuard service
alias.

Single command (the second `--` separates the human-readable approval reason
from the upstream command):

```bash
ssh gateway@CLAWGUARD_HOST -p 2222 -- \
  production-ssh --reason "Check the remote kernel version" -- uname -a
```

Interactive shell (TTY required). **Disabled by default**: set
`ssh.allowShell: true` on the service to allow it. A shell approval covers
the session, not the commands typed afterwards, so prefer single commands.

```bash
ssh -t gateway@CLAWGUARD_HOST -p 2222 -- \
  production-ssh --reason "Investigate deployment failure"
```

After inbound public-key authentication, the wrapper submits the service
alias, inbound client IP, action type (`shell` or `exec`), approval reason and,
for `exec`, the exact remote command to the broker. The reason is bounded to
500 characters, refuses control, invisible and bidi formatting characters,
and appears in Telegram; it is never forwarded to the
upstream SSH server.

### What the approver sees

For `exec`, Telegram shows the exact command that will run, verbatim inside a
code block (HTML parse mode: only `&`, `<`, `>` are entity-escaped; nothing is
stripped or truncated), plus the secret names it uses. The command comes from
sshd's `SSH_ORIGINAL_COMMAND` in the sidecar: it is the same string that is
executed, so the agent cannot show one command and run another.

- Commands are limited to 2048 **printable ASCII** characters. Control,
  invisible, bidi and other non-ASCII characters are refused, so nothing in
  the message can hide or disguise part of the command.
- If command and reason cannot be shown in full in one Telegram message, the
  request is refused rather than shortened.
- After the decision (or when the request expires), the message is edited:
  the command is replaced by its SHA-256 prefix, which is also stored in the
  audit together with the command. Commands admitted by a temporary `/allow`
  grant produce an info-only notice (only in chats with `/showlog on`) that
  keeps the full command.
- Seeing a command is not the same as understanding it (`bash script.sh`,
  `echo … | base64 -d | sh`). Deny what you cannot read, and keep the upstream
  account unprivileged (no sudo) and, in production, restricted on the server
  (for example a forced command with an allowlist).

### Secrets in commands: `{{secret:NAME}}`

Never put passwords or tokens in a command: the agent should not know them,
and they would end up in Telegram and in the audit. Commands that appear to
contain a literal secret (`mysql -pXXX`, `PASSWORD=…`, `--token …`,
`Authorization: Bearer …`, `user:pass@` URLs, well-known token formats,
private keys) are refused before approval and are not recorded. Detection is
best-effort.

Instead, store the value in ClawGuard and reference it by name:

```yaml
services:
  production-ssh:
    auth:
      type: plugin
      pluginPath: ssh-agent-key
      pluginConfig:
        username: deploy
        privateKey: "vault:secret/data/ssh/production#privateKey"
        commandSecrets:
          db_prod: "vault:secret/data/ssh/production#dbPassword"
```

```bash
ssh gateway@CLAWGUARD_HOST -p 2222 -- \
  production-ssh --reason "Count orders" -- \
  'mysql -u app -p{{secret:db_prod}} -e "select count(*) from orders"'
```

Telegram shows `mysql -u app -p{{secret:db_prod}} …` and the line
`Secrets injected after approval: db_prod`. Only after approval does the
broker send the sidecar a command where the value is assigned once,
single-quoted, to a shell variable with a random per-request name, and the
placeholder becomes a reference to it (`"${_cg_<random>_1}"`). The value is
therefore never parsed as shell syntax, whatever characters it contains.

Rules and limits:

- Names are `[A-Za-z0-9_-]{1,64}` and are bound to the service: a command can
  use only the secrets of the service it targets. Unknown names are refused
  before approval. Values must be single-line (up to 4096 bytes).
- Use placeholders unquoted or inside double quotes. Inside single quotes they
  would never be expanded, so such commands are refused.
- A temporary `/allow <service>` grant never covers a command that contains
  `{{secret:…}}`: such a command could print the value back to the agent, so
  each one still needs its own Telegram decision. Commands without
  placeholders keep using the grant.
- `commandSecrets` values are credentials: they are redacted in the dashboard,
  and agents cannot set them through service proposals.
- The upstream account's login shell must be POSIX-compatible (sh, bash,
  dash, zsh). Expanded values appear in the remote process arguments while the
  command runs (visible to `ps` on that server) and in its output if the
  command prints them. Approve what the command does with the secret: you see
  every place it is used.
- For the most sensitive credentials, prefer files on the server
  (`~/.my.cnf`, `~/.pgpass`) that the command reads by itself. Legacy invocations
without `--reason` receive a generic action-specific reason. The client cannot
choose an upstream host, port, username, known-hosts line or agent socket. On
approval, the broker returns the fixed target metadata and one ephemeral
agent-socket path. After validating that response and the socket, the wrapper
acknowledges activation before starting stock `ssh`. An unacknowledged handoff
expires promptly and releases both the agent and its capacity slot, so a lost
wrapper response cannot strand a session until its maximum duration. Wrapper
exit reports only the exit status and requests lease cleanup; the TTL and
ClawGuard shutdown cleanup are additional backstops.

`leaseTtlSeconds` limits how long the private key can sign authentication
requests; expiring it does not terminate a connection that OpenSSH has already
authenticated. `maxSessionSeconds` is the absolute session limit enforced by
the wrapper. The broker keeps the capacity slot until completion and applies a
short cleanup grace, so a lost completion callback cannot saturate the gateway
forever. For backward-compatible naming, `maxConcurrentLeases` currently caps
pending approvals and live SSH sessions as well as active agent leases.

## Hardening and unsupported features

The bundled `sshd_config` enforces public-key-only authentication, the global
forced command, one session channel, bounded timeouts, and disables root login,
user environment/rc files, agent forwarding, TCP/Unix-socket forwarding, X11,
tunnels and gateway ports. The outbound client also disables all local escape
characters and is wrapped in the broker-provided absolute session timeout.

This MVP supports only one exec command and, when `ssh.allowShell: true`, an
interactive shell. It does not
support:

- SCP or SFTP;
- `ProxyJump` or using this endpoint as a generic `ProxyCommand` transport;
- local, remote, dynamic or Unix-socket forwarding;
- inbound agent forwarding, X11 or multiple channels.

The sidecar necessarily sees plaintext terminal traffic while relaying it.
ClawGuard's SSH audit stores session metadata and, for `exec`, the approved
command (with placeholders, never secret values) and its SHA-256. It does not
store terminal streams or command output.

### Residual lease risk

The upstream private key never reaches the client, but the agent socket is a
short-lived signing capability. A sidecar compromised during an approved lease
could use that socket against another reachable server that accepts the same
key. Use narrowly scoped upstream accounts/keys, keep `leaseTtlSeconds` short,
restrict sidecar egress to configured targets, and isolate the Docker host.
Destination constraints (`ssh-add -h`) are a production-hardening backlog item
for this experimental feature.

## Troubleshooting

- **Warning that `authorized_keys` is missing or empty** — this is a safe
  fail-closed state. Add public keys at
  `./data/ssh-gateway/authorized_keys`, then run
  `docker compose up -d --force-recreate clawguard-ssh`.
- **`Permission denied (publickey)`** — the inbound client public key is not in
  that file, or the client selected a different private key. This happens
  before ClawGuard approval.
- **`broker unavailable`** — confirm `sshBroker.enabled: true`, both containers
  are running, and both mount `clawguard-ssh-runtime` at
  `/run/clawguard-ssh`.
- **Approval denied or timed out** — inspect Telegram pairing/bot health and
  make a new attempt only after resolving it; the denied session receives no
  lease.
- **SSH setup failed after approval** — inspect the error code in the client
  response or `docker compose logs clawguard`. The broker logs the service,
  session ID and a fixed code even when payload logging is disabled. It does
  not log plugin error text, key material or raw tool output.
  `ssh_host_identity_scan_failed` identifies a failed first-use host-key scan;
  check the host, port and reachability from ClawGuard.
  `ssh_key_rejected` means `ssh-add` rejected the managed private key; use a
  complete unencrypted private key. Pasted CRLF and missing final newlines are
  normalized at use time, without changing the saved credential.
  `ssh_credential_retrieval_failed` or `ssh_credential_timeout` identifies the
  credential plugin. `ssh_agent_start_failed`, `ssh_agent_exited`,
  `ssh_agent_timeout` and `ssh_agent_lease_failed` identify local agent setup.
- **Host-key verification failed** — do not bypass the check. Confirm whether
  the upstream host key was intentionally rotated, verify it independently,
  then update `knownHostKey`.
- **SCP/SFTP/forwarding fails** — those paths are intentionally unsupported in
  this experimental gateway.
