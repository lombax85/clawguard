# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **SSH command approval**: the gateway sends the exact exec command to the
  broker. Telegram shows it verbatim (HTML `<pre>`, never sanitized or
  truncated) with its SHA-256; after the decision, or on timeout, the message
  is edited so only the hash remains in the chat. Info-only `/showlog`
  notices for commands admitted by a temporary `/allow` grant keep the full
  command. Commands are limited to 2048 printable ASCII characters. The audit
  stores the command and its hash. SSH approval reasons refuse invisible and
  bidi formatting characters.
- **SSH command secrets**: `auth.pluginConfig.commandSecrets` maps names to
  values (secret-provider references supported). A command references them as
  `{{secret:NAME}}`; the approver sees the placeholder and the broker binds the
  value after approval to a randomly named, single-quoted shell variable, so a
  value is never parsed as shell syntax. Commands that appear to contain a
  literal secret are refused before approval and are not recorded.
  Commands with placeholders always need an explicit Telegram decision, even
  while a temporary `/allow` grant is active for the service.

- **Telegram approval buttons**: `/allow` opens a paginated service picker;
  `/allow <service>` opens that service directly. Duration buttons offer 15m,
  30m, 1h, 4h, 8h and 24h. FTP/FTPS requires an access-mode choice. Confirmation
  messages include a Revoke now button. Menus bind choices to the initiating
  account, chat, message and reviewed service configuration, with expiry and
  single-use callbacks. Existing text commands and mandatory silent logs remain.
- **SSH first-use server identity**: owner-selected `ssh.trustOnFirstUse`
  records the first approved connection's host public key in SQLite. Later
  sessions use that key with strict OpenSSH verification. Proposal review
  supports existing pending host-key placeholders and the SSH wizard shows
  learned fingerprints. Explicit verified keys remain supported.
- **Telegram command help and temporary service approvals**: `/help` and the
  bot command menu list supported commands. `/allow <service> <duration>`
  permits a service for 1 minute to 24 hours, with mandatory silent showlog
  messages. FTP/FTPS requires an explicit access mode. `/revoke <service>`
  ends approvals early. Grants persist with their original expiry, respect
  configured approvers and are invalidated by service configuration changes.
- **Agent service proposals**: agent-key-authenticated submission and status
  endpoints for HTTP, SSH and FTP/FTPS configurations with explicit credential
  placeholders. Proposals are validated and persisted without activating a
  service, loading a plugin, resolving secrets or contacting an upstream.
  The PIN/IP-protected dashboard provides review, rejection, credential entry
  and server-side selection of existing managed credentials. New upstream
  domains require explicit administrator consent and persist alongside the
  approved service. Strict mode blocks activation. Plugin initialization or
  persistence failures leave the proposal pending; repeated approvals cannot
  activate it twice. Agent status and proposal history never contain supplied
  credentials.
- **HTTP method allowlists**: optional `http.allowedMethods` rejects unlisted
  methods with HTTP 405 before approval and credential injection in direct,
  host-based and HTTPS MITM proxy modes.

### Experimental SSH gateway loop

- **2026-08-02 18:09 CEST — iteration 0 (`bcf5099`)**: created `experimental-ssh-gateway`, persisted the terminate-and-reoriginate SSH architecture, security boundaries, acceptance criteria and execution backlog in `LOOP_PLAN.md` / `LOOP_TODO.md`. Gate: `git diff --check`. Next: protocol-aware configuration and isolated SSH auth-plugin support.
- **2026-08-02 18:33 CEST — iteration 1 (`3a1d3f9`)**: resumed after an interrupted iteration, removed the uncommitted `ssh2` transport prototype and pivoted to a stock OpenSSH sidecar. ClawGuard now owns only one-time approval, target policy, audit and short-lived `ssh-agent` credential leases. Gate: `git diff --check`. Next: implement protocol-aware configuration and credential plugins.
- **2026-08-02 19:52 CEST — iteration 2 (`6a30cf2`)**: delivered the disabled-by-default OpenSSH access-gateway MVP: hardened `sshd` sidecar, root-owned `ForceCommand`, one-time fail-closed Telegram approval, fixed/pinned upstream targets, isolated SSH credential plugins, per-session `ssh-agent` leases, bounded shutdown/session lifecycle and metadata-only audit. Gates: 149/149 repository tests; real two-leg Docker/OpenSSH E2E including exec, shell/TTY, TTL, capacity, host-key mismatch, forwarding and local-escape denial; dependency audit with 0 vulnerabilities; Compose/default-profile and shell checks; two independent final reviews with zero active blockers. Stop condition met. Pre-production backlog remains destination-constrained keys, egress policy, dedicated upstream keys and richer audit identity.

### Experimental FTP/FTPS gateway

- **2026-08-11**: added a disabled-by-default FTP/explicit-FTPS access gateway. ClawGuard performs one-time fail-closed Telegram approval, fixed-target/DNS validation, isolated credential-plugin retrieval, metadata-only audit, and hard lease lifecycle; a Linux sidecar runs one minimal rclone process per approved lease and exposes only random ephemeral gateway credentials. Each Telegram decision now chooses enforced **Read only** or **Read/write** access. Outbound control and passive data connections are pinned to the validated upstream IP set. The Docker E2E verifies read/write and read-only behavior through plain FTP and explicit FTPS without returning the upstream password.

### Fixed
- **Pasted SSH keys and setup diagnostics**: normalize CRLF and a missing final
  newline before passing private keys to OpenSSH, including credentials already
  saved on ClawGuard. The SSH wizard uses the same normalization. Broker errors
  now distinguish host identity discovery/storage, credential retrieval,
  ssh-agent startup and ssh-add rejection. Responses, audit and container logs
  contain fixed error codes, never plugin messages or subprocess output.
- **Admin endpoint stalls and Telegram HTTP timeouts**: added covering SQLite indexes for every synchronous dashboard aggregation. Opening the dashboard no longer leaves lightweight endpoints such as `admin-config` queued behind repeated full-table scans of the audit log. Transient Telegram long-poll timeouts are now logged compactly as automatic retries, escalating to an error only after three consecutive failures while remaining visible in health diagnostics.
- **Read-only FTPS upload rejection**: eagerly completes the passive data-channel TLS handshake and closes failed `STOR`/`APPE` sockets, so clients receive the FTP denial immediately instead of timing out; the real Docker E2E now verifies both commands over FTP and explicit FTPS and confirms that no file is created.
- **Telegram 409 polling restart loop**: removed the scheduled/raw-`getUpdates` lock-reclaim path that could create two long-poll chains inside one ClawGuard process. Poll ownership recovery now performs a graceful serialized stop, waits 15 seconds, retries once without replacing a live poll, and opens a fail-closed circuit after a second conflict so a genuinely duplicated deployment cannot create an infinite request/log storm. Pending and new approvals are denied immediately while the circuit is open. Polling transport and shutdown are bounded, recovery timers cannot survive teardown, and the dashboard exposes conflict/retry/circuit state.
- **Telegram polling dependency**: upgraded `node-telegram-bot-api` from 0.66 to 1.2 and removed the obsolete DefinitelyTyped package. Lockfile dependency updates resolve the audit findings present in the previous tree.

### Changed

- **SSH interactive shells are disabled by default**. Set
  `ssh.allowShell: true` on a service to re-enable them; a shell approval
  covers every command typed in the session. `allowShell` is owner-only:
  agent service proposals cannot set it.

### Security
- **VMware ESXi credential and session isolation**: added a built-in SOAP auth
  plugin that injects `Login` credentials only after request classification,
  retains the real VMware session cookie in gateway memory, exposes only an
  opaque cookie to clients, redacts SOAP payloads from audit storage, and
  blocks VMware ticket/session-export methods. Mutating, destructive, and
  unknown SOAP calls are fail-closed one-request approvals that never reuse or
  persist an approval. Private HTTP targets and per-service TLS verification
  exceptions remain explicit per-service opt-ins. Dashboard changes require
  `admin.strictMode: false`; strict mode keeps YAML authoritative.
- **FTP data-plane hardening**: active-mode `PORT`/`EPRT`/`LPRT` commands are removed, passive data connections must come from the authenticated control peer, and unauthenticated control connections plus command-line memory are bounded. Exact dependency-level tests run while building the pinned rclone/goftp image.
- **FTP lease lifecycle and ownership**: ambiguous sidecar activation failures now trigger compensating cleanup, and the audit endpoint redacts lease IDs so one shared agent-key holder cannot enumerate and revoke another task's lease.
- **SSH handoff lifecycle**: the forced-command wrapper must acknowledge a validated broker response before the session is considered active; a lost handoff promptly releases the short-lived agent and its capacity slot.
- **Pairing commands restricted to the configured chat**: `/pair`, `/unpair`, `/status` and `/showlog` are now honored only when sent from the chat configured in `chatId`; messages from any other chat are silently ignored (and logged). This closes three issues with publicly reachable bots: (1) a stray `/unpair` from any chat could previously flip a global flag and disable all approvals (DoS) — pairing state is now derived per-chat from the database, not a mutable flag; (2) the pairing secret could be brute-forced from any chat — now only the configured chat can attempt, and attempts are additionally rate-limited (`PairThrottle`); (3) `/showlog` could be enabled from a guessed-paired foreign chat to siphon API-activity metadata.

### Added
- **Human-friendly SSH host wizard**: editable admin mode now detects a server's host key through the backend, shows its SHA-256 fingerprint for confirmation, and remembers it with the service, so operators do not need to run `ssh-keyscan` or paste `known_hosts` data. Existing private keys are presented as backend credentials grouped by the services that use them and are selected by opaque service reference; private material never reaches the browser. Pasting/importing a key, generating a new Ed25519 key and the complete JSON editor remain available as advanced paths.
- **Complete service edit and duplicate flow**: editable admin mode can now add, edit, duplicate, and delete HTTP, SSH, FTP, and FTPS services. The browser edits the complete service document, including protocol-specific fields and policy rules. Existing credentials are represented only by server-resolved keep-secret markers; duplication copies tokens, passwords, and private keys inside ClawGuard without returning them to the browser. Protocol targets and credential plugins are validated and activated before a change becomes live, and overrides survive restart through SQLite.
- **Action-aware plugin approval contract and VMware ESXi SOAP plugin**:
  plugins can describe the authoritative logical path, friendly action, risk,
  target and bounded safe details before credential injection. Response-header
  rewriting allows credential plugins to broker upstream session cookies
  without buffering response bodies. The ESXi plugin identifies managed-object
  references and common safe operation parameters for Telegram/webhook
  approvals.
- **Request provenance for multi-user instances**: clients (e.g. OpenClaw) can attach two optional headers to any request — `X-ClawGuard-User` (who triggered it) and `X-ClawGuard-Reason` (what it does). They are surfaced in the **Telegram approval message**, persisted to the **audit log** (`request_user` / `request_reason` columns) and shown in the dashboard request history, and included in the outbound-webhook payload. Both headers are stripped before the request is forwarded upstream, so they never leak to the real API. Accepting them is optional (a missing header is not rejected); the OpenClaw install guide instructs agents to always send them.
- **Telegram group approvals**: `notifications.telegram.chatId` may be a group/supergroup id, so approval requests can be posted to a shared room instead of only a 1:1 chat (pair the group with `/pair <secret>` inside it). New optional `messageThreadId` posts approvals into a specific forum topic, and `allowedApprovers` (list of @usernames / numeric user ids) restricts who may tap Approve/Deny in a shared group — empty/unset preserves the previous "anyone paired can approve" behavior.
- **Telegram polling health diagnostics**: admin/API status now exposes Telegram health (`polling`, `restartingPolling`, pending callbacks, last update/callback, last polling error, restart timestamps) so callback stalls can be diagnosed without relying only on process logs.
- **Admin service configuration strict mode**: `admin.strictMode` defaults to `true`, making YAML the authoritative source for service/token configuration. When set to `false`, the dashboard can persist service overrides in SQLite.
- **Dashboard service token management**: when admin edit mode is enabled, the Services UI can add, edit, rotate, and remove service credentials without exposing existing secret values.
- **Grouped approvals dashboard**: active approvals and approval history are grouped by service with collapsible sections and service-level revoke controls.
- **Admin API strict-mode tests** covering blocked writes in strict mode and persisted service overrides in editable mode.
- **Outbound webhook side channel**: fire-and-forget notification to a user-defined URL whenever an approval is requested, and (optionally) when it's resolved. Generic by design — any external alerting or automation system that can ingest a JSON POST is supported. Does not participate in the approval decision; Telegram is still the decider. Configure via `notifications.webhook` in `clawguard.yaml` (URL, method, headers, timeout, `cancelOnResolve`).
  - **Escalation delay** (`escalateAfterSeconds`, default 0): when set, the `approval_required` event is deferred by N seconds and only fires if the request is still pending. If the user approves/denies within the window, neither `approval_required` nor `approval_resolved` is sent. Useful to keep the webhook (and any urgent alerts it triggers) reserved for cases where Telegram was missed.
- **Admin HTTPS listener**: optional second listener (`admin.https.enabled`, default port 9443) that serves the dashboard over TLS using a leaf cert auto-issued by the existing MITM CA. Cert SAN includes `localhost` + `127.0.0.1` plus any user-configured hostnames/IPs. Files persisted under `data/ca/admin.{crt,key,json}`; cert is regenerated when the SAN list changes.

### Removed
- **Web Push notification channel**: removed in favor of the more flexible outbound-webhook channel. Browser-side Web Push had too many platform caveats on Safari/macOS (no action buttons, push only delivered while the browser process is running, secure-context requirements). The webhook channel keeps the same goal — wake the human via a second path — but delegates delivery to whatever notification system the operator already trusts.
- **Path-scoped approvals**: new Telegram buttons `15m-path`, `24h-path`, `forever-path` grant approval only for the exact request path (including querystring). Non-matching paths on the same service+method still trigger a fresh approval request. Persisted across restarts via new `approvals.path` column.
- **`1month` approval duration** (30 days) added to the standard TTL set.
- **`/showlog on|off` Telegram command**: when enabled, the paired chat receives info-only notifications for every auto-approved call (policy-based or via existing approval), with the reason surfaced. State persisted per chat (`telegram_paired_users.showlog`).
- Admin dashboard: active approvals table now shows the scope (method-wide vs path-scoped) and the path; revoke action honors the specific scope. Recent approval history shows the method and path.
- **Vault secrets provider**: credentials can now be fetched from HashiCorp Vault at startup, with support for both `token` and `kubernetes` auth methods. Secrets are resolved per-service via `secrets.provider: vault` configuration.
- **Static secrets provider**: explicit `secrets.provider: static` for inline credentials (existing behavior, now formalized).
- **Secrets provider abstraction** (`src/secrets/provider.ts`): pluggable interface for credential backends, making it easy to add new providers.
- **E2E tests for Vault integration**: full Kubernetes E2E tests covering both Vault token auth and Vault Kubernetes auth, with dedicated Skaffold manifests.
- **Auth plugin system**: extensible plugin architecture for complex authentication flows (e.g. OAuth2). Plugins are loaded before the server starts (fail-closed). Includes path traversal protection, SSRF re-validation, and audit logging.
- **OAuth2 Authorization Code plugin** (`oauth2-authcode`): built-in plugin supporting token persistence, automatic refresh, PKCE, and custom token types.
- **`clawguard auth` CLI**: interactive command to perform OAuth2 Authorization Code Flow — opens browser, handles redirect, exchanges code for tokens, and saves them for the plugin.
- **`auth.type: body_json`**: new auth type that injects credentials into JSON request bodies (useful for APIs like Bluesky/AT Protocol).
- **Transparent proxy mode**: L7 transparent proxy for Kubernetes sidecar deployments using iptables redirection. HTTPS interception via SNI-based dynamic certificate forging with cert-manager CAs.
- **Dummy token validation**: `dummyToken` field for services — validates the agent sends the expected placeholder before injecting the real credential.
- **Git HTTPS clone/pull/push support**: ClawGuard now handles the HTTP 407 authentication retry flow required by git clients, which send credentials only after receiving a `407 Proxy Authentication Required` challenge.
- `auth.type: url` for services that require credentials embedded in the URL (`https://user:pass@host`) instead of an Authorization header — needed for Bitbucket git operations.
- `auth.type: basic` for services that accept standard HTTP Basic Authentication (`Authorization: Basic <base64>`).
- Debug logging for auth injection (`🔑 Auth injected` / `⚠️ Auth NOT injected`) to help troubleshoot credential issues.
- Discovery policy control for unknown hosts in HTTPS proxy mode: `proxy.discoveryPolicy` with values `block` (default) and `silent_allow` (explicit opt-in).
- Runtime SSRF validation in discovery MITM forwarding path (allowlist/protocol validation + DNS private-IP check).
- Discovery `silent_allow` requests now generate audit entries (status + path/method/client IP) like other proxy paths.
- Discovery host tracking now uses memory cap with eviction to prevent unbounded growth under hostile traffic.
- Tests for discovery host tracking cap/eviction and same-host aggregation (`tests/mitm-proxy.test.js`).
- README section explaining functional differences between Mode C (`HTTPS_PROXY`) and `/etc/hosts` + forwarder setup.
- Hardening guidance for proxy mode (agent key strength, network/IP restrictions, private IP blocking, conservative discovery defaults).
- Admin deny response now includes `clientIp` + hint when access is blocked by `admin.allowedIPs`, to speed up network/debug setup.

### Changed
- **Telegram polling restart is now cancel-first and bounded**: scheduled/watchdog restarts cancel the current long-poll instead of waiting for it forever, preventing the known state where approval messages still send but button callbacks are no longer consumed.
- **Telegram 409 conflicts now trigger recovery** instead of being ignored indefinitely. Repeated polling errors are counted and surfaced through health diagnostics.
- **Service overrides are ignored in strict mode** so stale SQLite admin overrides cannot shadow `clawguard.yaml` unless `admin.strictMode: false` is explicitly configured.
- **Multi-token usage is documented as service-name based**: use separate services such as `coolify-logotel` and `coolify-lombax`; a single service entry still has one credential set.
- **Telegram approval buttons reorganized**: removed `8h`, moved `Forever` out of the method-wide row (use `forever-path` for path-only approvals). New layout: row 1 `Once / 15m / 1h`, row 2 `24h / 1w / 1month`, row 3 `15m-path / 24h-path / forever-path`, row 4 `Deny`.
- **Approval lookup order**: exact path match first, then method-wide approval, before requesting a new approval.
- **Telegram notifications are now optional**: when unconfigured, approvals are auto-approved instead of failing.
- **CI/CD restructured**: E2E workflows consolidated using a reusable composite action (`.github/actions/e2e-setup/`), duplicate workflow removed, GitHub Actions upgraded to v5 (Node.js 24).
- CI workflow renamed to "CI: Unit Tests" for clarity; all workflows support manual trigger via `workflow_dispatch`.
- MITM proxy now keeps the TCP connection open after sending 407, waits for client retry with `Proxy-Authorization`, and validates credentials from the retry request before establishing the TLS tunnel.
- Unknown/unconfigured hosts are now default-deny in discovery flows unless `proxy.discoveryPolicy: silent_allow` is explicitly set.

## [0.2.1] - 2026-03-05

### Added
- Minimal CI pipeline via GitHub Actions (`.github/workflows/ci.yml`) to run build + tests on push to `main` and on pull requests.
- Baseline automated tests for `security.ts` helpers (`tests/security.test.js`).

### Changed
- Approval scope is now more granular: approvals are separated by **service + HTTP method** (not only by service).
- README roadmap updated to reflect the new per-method approval behavior.
- Restored Docker bridge IP note in README for admin dashboard `allowedIPs` when running in Docker.

## [0.2.0] - 2026-02-28

### Added
- Initial public release of ClawGuard.
- Telegram approval flow with time-limited approvals.
- Audit trail and admin dashboard.
- Forwarder mode for hardcoded SDK URLs.
- Security checks (allowlist, SSRF blocking, runtime URL validation).
