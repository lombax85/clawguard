# ClawGuard for OpenClaw Agents

## Keep the access policy available

Keep a reference to this guide in your workspace instructions. Follow the operator's current access policy. Do not copy this entire guide into every memory file: copied instructions can become stale.

ClawGuard protects credentials for configured services. It injects managed credentials from a separate trusted machine and applies the configured approval policy. It is not a general web proxy.

## Choose the access path

1. Use ClawGuard when the requested access uses an existing managed service and account.
2. Use direct access for anonymous requests. This includes public websites, documentation, public package registries, public npm audit endpoints, and anonymous production or staging checks. Do not create a service proposal for these requests.
3. Use a key that the user has already supplied for this task directly with the intended service, within the requested scope. Do not require migration to ClawGuard or replace that key with a dummy value. Do not print the key or put it in source files, shared files, logs, or command arguments.
4. Propose a new managed service only when the user asks to add it to ClawGuard or entrust its credentials to ClawGuard. A missing alias, an unknown host, or an authentication error alone does not authorize a proposal. If authenticated access is required and no authorized access path is available, report what is missing without asking for a secret.

Select the path for the request and account, not for every URL used by the task. A public website deployed through Coolify does not need its own ClawGuard service. A configured domain can also have anonymous endpoints.

For direct access, do not send ClawGuard headers or dummy credentials. Keep normal TLS verification. If a proxy or local route intercepts the request, use a per-request direct route without changing shared settings. Do not use direct access to bypass an explicit denial, an approval timeout, or another access restriction.

## What is ClawGuard?

ClawGuard is a security gateway that sits between YOU (the OpenClaw agent) and external APIs like Todoist, GitHub, OpenAI, Slack, etc. It runs on a **separate, trusted machine** controlled by the human operator.

**Tokens managed by ClawGuard stay on the trusted machine.** This does not prohibit using a key that the user has already supplied for the task.

Calls that use managed service credentials go through ClawGuard, which:
1. Applies the configured policy and, when required, asks the human operator
   for approval via Telegram
2. Injects the real API token (which only ClawGuard knows)
3. Forwards the request to the real API
4. Returns the response to you

## Proposing a new service

When the operator asks you to add a service, you can submit its complete
credential-free configuration to `POST /__proposals/services` with the
ClawGuard agent key and user/reason headers. Use
`{"$clawguard":"credential"}` for required credentials. HTTP, SSH, FTP and
FTPS are supported; SSH can request an owner-supplied public host key with
`{"$clawguard":"input"}` at `ssh.knownHostKey`.

HTTP 202 means **pending review**, not usable access. Only the administrator
can approve it in the **Service proposals** dashboard, supply credentials or
select managed credentials, and allow new upstream domains. Read the decision
from `GET /__proposals/services/:id`. Never request real credentials, use the
admin PIN, auto-retry a rejection, or treat submission as authorization.
For an existing service that needs a configuration change, use the same POST
with a partial `config`. Fields you omit stay unchanged; lists replace the
previous list. HTTP 200 with `status: "unchanged"` needs no approval. HTTP 202
still requires owner review. Read `stale` as a conflict with a newer service
revision; do not automatically resubmit. Current credentials can be retained
in the dashboard without exposing them to the agent.
See [API details and complete examples](../docs/agent-service-proposals.md).

## CRITICAL RULES

### Do not retrieve managed credentials from the trusted machine

- Do NOT read files like `~/.secrets/`, `~/.openclaw/workspace/.secrets/`, or any token files
- Do NOT ask the user to provide API keys, tokens, or passwords
- Do NOT copy managed credentials to the agent machine or its environment
- For a call through ClawGuard, use `"dummy"` or `"clawguard-managed"` only for a credential that the gateway injects. Do not substitute these values for a key supplied for direct access.

### DO NOT install the full ClawGuard project

ClawGuard runs on a different machine. You only need the **forwarder** on your machine.
To install the forwarder, follow: [forwarder/INSTALL.md](../forwarder/INSTALL.md)

### DO NOT run `npm install` on the ClawGuard project

The forwarder is a standalone Node.js script with zero dependencies. No npm install needed.

## ALWAYS identify your requests (multi-user)

When ClawGuard serves a multi-user OpenClaw instance, the human operator needs to
know **who** triggered each call and **why**. You MUST attach these two headers to
**every** API request you make through ClawGuard, in **all** modes (A, B, and C):

| Header | Value |
|--------|-------|
| `X-ClawGuard-User` | The name or email of the end-user on whose behalf you are acting (e.g. `alice@logotel.it`). If you are acting autonomously, use your agent name. |
| `X-ClawGuard-Reason` | A short, human-readable description of what this specific request does (e.g. `Create task "ship release" in Todoist`). |

These headers are **optional for ClawGuard** (it will not reject a request that
omits them), but you should treat them as **mandatory**: always fill them in. They:

- appear in the **Telegram approval message**, so the operator can decide with full context;
- are written to the **audit log** and shown in the dashboard request history.

They are stripped by ClawGuard before the request reaches the real API — they never
leak upstream, and they carry no credentials, so it is always safe to send them.

```bash
# Example — every call carries who + why
curl http://CLAWGUARD-IP:9090/todoist/rest/v2/tasks \
  -H "X-ClawGuard-Key: the-agent-key" \
  -H "X-ClawGuard-User: alice@logotel.it" \
  -H "X-ClawGuard-Reason: Create task 'ship release' in Todoist" \
  -d '{"content":"ship release"}'
```

In Mode C (HTTPS_PROXY) you set them as normal request headers on the real API call;
ClawGuard reads them inside the MITM tunnel and strips them before forwarding.

## How to make API calls

There are three modes. Ask the human operator which one is configured.

**In every mode, remember to add the `X-ClawGuard-User` and `X-ClawGuard-Reason`
headers described above to each request.**

### Mode A: Custom base URL

If the SDK supports changing the base URL, point it to ClawGuard:

```
Base URL: http://CLAWGUARD-IP:9090/SERVICE_NAME
Headers:  X-ClawGuard-Key: THE-AGENT-KEY
API Key:  "dummy" (ignored — ClawGuard injects the real one)
```

Example — calling Todoist via ClawGuard (note the provenance headers):
```bash
curl http://CLAWGUARD-IP:9090/todoist/rest/v2/tasks \
  -H "X-ClawGuard-Key: the-agent-key" \
  -H "X-ClawGuard-User: alice@logotel.it" \
  -H "X-ClawGuard-Reason: List today's tasks"
```

Example — calling GitHub via ClawGuard:
```bash
curl http://CLAWGUARD-IP:9090/github/user \
  -H "X-ClawGuard-Key: the-agent-key" \
  -H "X-ClawGuard-User: alice@logotel.it" \
  -H "X-ClawGuard-Reason: Inspect my GitHub profile"
```

The real API token is injected by ClawGuard after the human approves.

### Mode B: Forwarder installed (transparent)

If the forwarder is running on your machine, keep the normal API URLs. The
forwarder supplies the privately provisioned agent key, while the caller still
adds request provenance:

```bash
curl -k https://api.todoist.com/rest/v2/tasks \
  -H "X-ClawGuard-User: alice@logotel.it" \
  -H "X-ClawGuard-Reason: List today's tasks"
curl -k https://api.github.com/user \
  -H "X-ClawGuard-User: alice@logotel.it" \
  -H "X-ClawGuard-Reason: Inspect my GitHub profile"
```

The forwarder intercepts these calls via `/etc/hosts`, adds the
`X-ClawGuard-Key` header, and routes them to ClawGuard. It cannot infer who
requested an operation or why, so applications must still send the two
provenance headers. Use `curl -k` only while the forwarder's CA is not trusted.

To check if the forwarder is running:
```bash
# Check if the forwarder process is active
ps aux | grep forwarder.js

# Check if /etc/hosts has the redirects
grep -E "api\.(github|todoist|openweathermap)" /etc/hosts
```

### Mode C: HTTPS_PROXY (MITM transparent proxy)

Use this for a managed service when the client supports proxies but cannot easily add custom headers like `X-ClawGuard-Key`. Limit proxy settings to that process. Do not export them for all task traffic.

Set environment variables:
```bash
export HTTPS_PROXY="http://THE-AGENT-KEY:x@CLAWGUARD-IP:9090"
export NO_PROXY="localhost,127.0.0.1,::1"
```

Important:
- Authentication happens via `Proxy-Authorization` generated from the proxy URL.
- You still call normal HTTPS endpoints (e.g., `https://api.github.com/user`).
- ClawGuard must run in proxy mode (`proxy.enabled: true`).

#### Trusting ClawGuard CA on Linux (required for MITM)

ClawGuard generates a CA cert at `<caDir>/ca.crt` (for example `./data/ca/ca.crt`).
You must trust this CA on the client host:

**Debian/Ubuntu:**
```bash
sudo cp ./data/ca/ca.crt /usr/local/share/ca-certificates/clawguard.crt
sudo update-ca-certificates
```

**RHEL/CentOS/Fedora:**
```bash
sudo cp ./data/ca/ca.crt /etc/pki/ca-trust/source/anchors/clawguard.crt
sudo update-ca-trust extract
```

If system trust is not possible, set per-runtime CA env vars:
```bash
export NODE_EXTRA_CA_CERTS="/path/to/ca.crt"
export REQUESTS_CA_BUNDLE="/path/to/ca.crt"
export CURL_CA_BUNDLE="/path/to/ca.crt"
```

#### Triggering service discovery

Only when the operator requests service onboarding, and ClawGuard has `proxy.enabled: true` and `proxy.discovery: true`, you can trigger discovery by making requests through the proxy to the intended unconfigured host:

```bash
# Set proxy environment
export HTTPS_PROXY="http://THE-AGENT-KEY:x@CLAWGUARD-IP:9090"
export NO_PROXY="localhost,127.0.0.1,::1"

# Make a request to the new service (use -k if CA cert not yet trusted)
curl -k https://bsky.social/xrpc/com.atproto.server.createSession \
  -H "Content-Type: application/json" \
  -d '{"identifier":"user.bsky.social","password":"dummy"}'
```

ClawGuard will track the request and show it in the **Discovered** tab of the admin dashboard. The operator can then click **YAML** to get a ready-to-use config snippet.

**Important:** Discovery only works via Mode C (HTTPS_PROXY). It does NOT work via Mode A (direct URL) or Mode B (forwarder) — those modes require the service to already be configured.

#### Discovery policy defaults (security)

For unknown/unconfigured hosts in MITM mode:
- `proxy.discoveryPolicy: block` (recommended default)
- `proxy.discoveryPolicy: silent_allow` only if explicitly needed

Never leave unknown services silently allowed by default in production.

## Auth types (how ClawGuard injects credentials)

ClawGuard supports multiple auth injection methods. **You don't need to know which one is configured** — just make normal API calls and ClawGuard handles the rest. This section is for reference.

| Type | How it works | Example use case |
|------|-------------|-----------------|
| `bearer` | Injects `Authorization: Bearer <token>` header | GitHub, OpenAI, Todoist |
| `header` | Injects a custom header (e.g. `X-API-Key`) | APIs with non-standard auth headers |
| `query` | Appends token as URL query parameter | OpenWeatherMap (`?appid=...`) |
| `basic` | Injects `Authorization: Basic base64(user:pass)` | Legacy APIs |
| `url` | Injects `user:pass` into the upstream URL | Bitbucket git operations |
| `oauth2_client_credentials` | Rewrites `client_id`/`client_secret` in POST body | OAuth2 token endpoints |
| `body_json` | Injects/overwrites fields in JSON request body | Bluesky/AT Protocol, any API with body-based auth |
| `plugin` | Delegates request rewriting/signing to a built-in or custom plugin | OAuth2 auth-code, AWS SigV4 / CloudTrail |

### `body_json` — for APIs with credentials in the request body

Some APIs (like Bluesky/AT Protocol) don't use headers for authentication — instead, they expect credentials as fields in the JSON POST body (e.g. `{"identifier": "user", "password": "app-password"}`).

With `body_json`, ClawGuard intercepts the JSON body and injects the configured fields. The agent sends dummy values; ClawGuard replaces them with the real credentials.

Example ClawGuard config:
```yaml
bluesky:
  upstream: https://bsky.social
  auth:
    type: body_json
    token: "unused"
    fields:
      password: "real-app-password-here"
  policy:
    default: require_approval
```

The agent calls:
```bash
curl http://CLAWGUARD-IP:9090/bluesky/xrpc/com.atproto.server.createSession \
  -H "Content-Type: application/json" \
  -H "X-ClawGuard-Key: your-agent-key" \
  -d '{"identifier": "user.bsky.social", "password": "dummy"}'
```

ClawGuard replaces `"password": "dummy"` with `"password": "real-app-password-here"` before forwarding to Bluesky.

## What to expect

### Requests may take a few seconds

When you make an API call, ClawGuard sends a Telegram notification to the human operator. The request **blocks until the human approves or denies** (timeout: 2 minutes).

- If approved: you get the normal API response
- If denied: you get HTTP 403 `{"error": "Approval denied or timed out"}`
- If already covered by policy or a valid approval scope: the request may pass
  without a new prompt (duration and path/method scope depend on the operator's
  previous choice)

### Handle 403 gracefully

If you receive a 403 with `"Approval denied or timed out"`, do NOT retry in a loop. Tell the user that the request was blocked by ClawGuard and they need to approve it via Telegram.

## Prerequisites — what to ask the human

Before making API calls through ClawGuard, you need to know:

1. **Is the forwarder running?** (Mode B) — if yes, just call normal URLs
2. **ClawGuard IP and port** (Mode A) — e.g. `192.168.1.100:9090`
3. **Whether the agent key has been provisioned privately** in the forwarder
   or proxy configuration — never ask the human to paste or reveal its value
4. **Which services are configured** — e.g. `todoist`, `github`, `weather`

If you don't have this information, ask the user.

## Installing the forwarder

If the human asks you to install the forwarder, follow the dedicated guide:

**[forwarder/INSTALL.md](../forwarder/INSTALL.md)**

Key points:
- Clone the repo, copy ONLY the `forwarder/` directory, delete the rest
- Generate certs, trust the CA, set env vars
- Configure `forwarder.json` with the ClawGuard IP and routes
- Set up as a persistent service (systemd/launchd)
- **DO NOT install the full project, DO NOT run npm install**

## SSH and FTP/FTPS protocol gateways

ClawGuard can also expose experimental, separately configured protocol
gateways. These do not turn the HTTP forwarder into an SSH or FTP proxy:

- SSH single-command sessions (and, if enabled, shells) enter a restricted stock-OpenSSH
  sidecar. A forced command requests Telegram approval, and ClawGuard supplies
  the configured upstream private key through a short-lived agent socket.
- FTP and explicit FTPS use a short-lived, approved sidecar lease. The client
  receives only an ephemeral gateway login, never the upstream password. The
  Telegram operator chooses **Read only** or **Read/write** for every lease and
  the returned `accessMode` records the enforced choice.
- SFTP, SCP, SSH port/agent forwarding, active FTP, and implicit FTPS inbound
  are not supported by the current experiment.

The human operator must provide only the gateway endpoint, inbound SSH user,
service alias, and verified gateway fingerprint. Never ask for or search for
the upstream SSH private key or FTP password.

SSH command shape:

```bash
ssh -p GATEWAY_PORT GATEWAY_USER@CLAWGUARD_HOST -- \
  SERVICE_ALIAS --reason "why you need it" -- command args
```

The Telegram approver sees your reason **and the exact command**. Keep each
command short, readable and limited to what the task needs; one command per
request. Commands must be printable ASCII (max 2048 characters). Interactive
shells are disabled unless the operator enabled them for that service.

Never write a password, token or key in a command: such commands are refused.
If the operator configured a command secret for the service, reference it by
name as `{{secret:NAME}}` (unquoted or inside double quotes, never inside
single quotes), for example
`mysql -u app -p{{secret:db_prod}} -e "select 1"`. You never see the value; do
not try to print, copy or send it anywhere. Ask the operator for the secret
name; never ask for its value.

For FTP/FTPS listings, prefer the forwarder helper. It reads the privately
provisioned agent key internally and automatically revokes the lease:

```bash
CLAWGUARD_USER="alice via OpenClaw" \
CLAWGUARD_REASON="List release directory" \
  ~/clawguard-forwarder/clawguard-ftp.js \
  list SERVICE_ALIAS /releases --insecure
```

Every SSH session and FTP/FTPS lease requires a fresh Telegram decision. A
denial or timeout is terminal; do not retry it automatically. See
[ssh-gateway/README.md](../ssh-gateway/README.md) and
[ftp-gateway/README.md](../ftp-gateway/README.md) for server-side setup.
If an FTP lease is `read_only`, do not attempt uploads, deletes, renames or
directory changes. Ask for a new lease only when the user actually needs write
access, so Telegram can show a fresh read/write decision.

## Git operations (push, pull requests)

**For Git repository authentication, DO NOT use direct SSH keys or local Git
credentials** — they bypass ClawGuard entirely. This rule does not prohibit
the separately approved ClawGuard SSH access gateway described above.

All Git operations on GitHub repositories should go through the **GitHub API**,
which is routed through ClawGuard like any other API call. Mutations are then
subject to the service's configured policy and produce a Telegram decision
whenever that policy requires approval.

### Push a commit via API

```bash
# These examples assume the local HTTPS forwarder. It injects the agent key;
# every request still carries provenance. Keep -k only until its CA is trusted.
CG_USER='release-agent'
CG_REASON='Publish reviewed ClawGuard changes'

# 1. Create a blob for each modified file
CONTENT=$(base64 -i path/to/file.ext)
BLOB_SHA=$(curl -sk -X POST 'https://api.github.com/repos/OWNER/REPO/git/blobs' \
  -H "X-ClawGuard-User: $CG_USER" \
  -H "X-ClawGuard-Reason: $CG_REASON" \
  -H "Content-Type: application/json" \
  -d "{\"content\":\"$CONTENT\",\"encoding\":\"base64\"}" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['sha'])")

# 2. Get the current main branch SHA and its tree
MAIN_SHA=$(curl -sk 'https://api.github.com/repos/OWNER/REPO/git/refs/heads/main' \
  -H "X-ClawGuard-User: $CG_USER" \
  -H "X-ClawGuard-Reason: Verify the current main ref before publishing" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['object']['sha'])")
BASE_TREE=$(curl -sk "https://api.github.com/repos/OWNER/REPO/git/commits/$MAIN_SHA" \
  -H "X-ClawGuard-User: $CG_USER" \
  -H "X-ClawGuard-Reason: Read the base tree for the reviewed commit" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['tree']['sha'])")

# 3. Create a new tree with the changed file(s)
TREE_SHA=$(curl -sk -X POST 'https://api.github.com/repos/OWNER/REPO/git/trees' \
  -H "X-ClawGuard-User: $CG_USER" \
  -H "X-ClawGuard-Reason: $CG_REASON" \
  -H "Content-Type: application/json" \
  -d "{\"base_tree\":\"$BASE_TREE\",\"tree\":[{\"path\":\"path/to/file.ext\",\"mode\":\"100644\",\"type\":\"blob\",\"sha\":\"$BLOB_SHA\"}]}" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['sha'])")

# 4. Create a commit
COMMIT_SHA=$(curl -sk -X POST 'https://api.github.com/repos/OWNER/REPO/git/commits' \
  -H "X-ClawGuard-User: $CG_USER" \
  -H "X-ClawGuard-Reason: $CG_REASON" \
  -H "Content-Type: application/json" \
  -d "{\"message\":\"your commit message\",\"tree\":\"$TREE_SHA\",\"parents\":[\"$MAIN_SHA\"]}" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['sha'])")

# 5. Create a branch
curl -sk -X POST 'https://api.github.com/repos/OWNER/REPO/git/refs' \
  -H "X-ClawGuard-User: $CG_USER" \
  -H "X-ClawGuard-Reason: $CG_REASON" \
  -H "Content-Type: application/json" \
  -d "{\"ref\":\"refs/heads/my-branch\",\"sha\":\"$COMMIT_SHA\"}"

# 6. Create a Pull Request
curl -sk -X POST 'https://api.github.com/repos/OWNER/REPO/pulls' \
  -H "X-ClawGuard-User: $CG_USER" \
  -H "X-ClawGuard-Reason: Open the reviewed pull request" \
  -H "Content-Type: application/json" \
  -d '{"title":"PR title","body":"PR description","head":"my-branch","base":"main"}'
```

Every API call goes through ClawGuard. Whether it needs a new Telegram decision
depends on the configured service policy and any valid approval scope; do not
claim that every individual Git Database request necessarily prompts.

### Native Git clone/pull/push via HTTPS proxy (Mode C)

For repositories where API-based push is impractical (many files, large repos), you can use native `git` commands through ClawGuard's HTTPS proxy mode:

```bash
# Set up proxy (use agent key as username, 'x' as password)
export HTTPS_PROXY="http://THE-AGENT-KEY:x@CLAWGUARD-IP:9090"
export GIT_SSL_NO_VERIFY=1  # or trust the CA cert

# Clone, pull, push work normally
git clone https://github.com/owner/repo.git
git clone https://bitbucket.org/workspace/repo.git
cd repo
git pull
git push
```

**Important for Bitbucket:** Git operations on `bitbucket.org` require `auth.type: url` in the ClawGuard service config (not `basic` or `bearer`). This injects credentials into the upstream URL (`https://user:pass@bitbucket.org`), which is what Bitbucket expects.

Example ClawGuard config for Bitbucket git:
```yaml
services:
  bitbucket-web:
    upstream: https://bitbucket.org
    auth:
      type: url           # NOT basic or bearer!
      username: your-username
      password: app-password
      token: "dummy"      # required field, ignored for type: url
    policy:
      default: auto_approve
    hostnames:
      - bitbucket.org
```

**Note:** Git clients send `CONNECT` without credentials first, then retry with `Proxy-Authorization` after receiving 407. ClawGuard handles this flow automatically since version 0.2.2.

### Why not direct SSH for Git?

Direct Git SSH keys authenticate with GitHub without entering the ClawGuard
SSH access gateway. If a prompt injection tricks the agent into running
`git push` via direct SSH, the code reaches GitHub with **zero human
oversight**. Use ClawGuard-routed HTTPS or the provider API for Git operations.

## Troubleshooting

### "Approval denied or timed out"
The human didn't approve in time or denied the request. Ask them to check Telegram.

### "Unknown service: xyz"
Check the access path, service alias, route and account. Anonymous requests and keys supplied for the task do not need a ClawGuard service. Use a service proposal only when the operator requests ClawGuard onboarding.

### "Invalid or missing X-ClawGuard-Key"
The configured key is missing or does not match. Ask the human to verify and
re-provision it privately; never ask them to paste the value and never print an
existing configured key.

### Connection refused / timeout
ClawGuard is not running or not reachable. Ask the human to check the ClawGuard server.

### `security add-trusted-cert` hangs on macOS
When installing the forwarder on macOS, the command `sudo security add-trusted-cert ...` opens a **GUI authorization popup** (username/password dialog) on the desktop. If this command appears stuck or takes a long time, **tell the human operator to look at their screen and approve the macOS popup**. The command is NOT frozen — it is waiting for the user to click "Allow" in the dialog box. This is a macOS security feature and cannot be bypassed from the terminal.

### Commands that need human interaction
Some installation steps require the human to physically interact with the machine (approve GUI popups, enter passwords in dialogs). If a command hangs unexpectedly, always consider that it may be waiting for a GUI prompt. Ask the human to check their screen.
