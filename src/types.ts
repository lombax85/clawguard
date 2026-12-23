// ─── Policy & Service ────────────────────────────────────────

export interface PolicyRule {
  match: {
    method?: string;
    path?: string;
  };
  action: 'auto_approve' | 'require_approval';
}

export type ServiceProtocol = 'http' | 'ssh' | 'ftp' | 'ftps';

export interface SshServiceConfig {
  // Complete OpenSSH public host key (`keytype base64`).
  knownHostKey?: string;
  // Owner opt-in: remember the key during the first approved connection.
  trustOnFirstUse?: boolean;
  // Private/link-local/loopback literals and DNS answers require this explicit opt-in.
  allowPrivateTarget: boolean;
  // Interactive shells are disabled by default: an approval would cover only
  // opening the session, not the commands typed afterwards.
  allowShell?: boolean;
}

export interface TemporaryServiceApproval {
  service: string;
  configHash: string;
  protocol: ServiceProtocol;
  approvedAt: number;
  expiresAt: number;
  approvedBy: string;
  chatId: string;
  accessMode?: FtpAccessMode;
}

export type FtpTlsMode = 'explicit' | 'implicit';

export interface HttpServiceConfig {
  // When present, reject other HTTP methods before approval/auth injection.
  allowedMethods?: string[];
  // Private/link-local/loopback literals require this explicit per-service opt-in.
  allowPrivateTarget?: boolean;
  // Explicit upstream-only escape hatch for private/self-signed HTTPS services.
  noCheckCertificate?: boolean;
}

export interface FtpServiceConfig {
  // Private/link-local/loopback literals and DNS answers require this explicit opt-in.
  allowPrivateTarget: boolean;
  // FTPS upstream mode. Required for protocol: ftps and forbidden for plain FTP.
  tlsMode?: FtpTlsMode;
  // Fixed directory exposed as the session root; clients cannot override it.
  root?: string;
  // Explicit, per-service escape hatch for private/self-signed upstream FTPS.
  noCheckCertificate?: boolean;
}

export interface ServiceConfig {
  // Optional in input for backward compatibility; loadConfig normalizes it to `http`.
  protocol?: ServiceProtocol;
  upstream: string;
  auth: {
    type: 'bearer' | 'header' | 'query' | 'basic' | 'url' | 'oauth2_client_credentials' | 'oauth2_authorization_code' | 'body_json' | 'plugin';
    token: string;
    dummyToken?: string;   // if set, client must send this dummy value; clawguard validates it before injecting the real token
    headerName?: string;   // for type: 'header'
    paramName?: string;    // for type: 'query' (e.g. 'appid' for OpenWeatherMap)
    username?: string;     // for type: 'basic'
    password?: string;     // for type: 'basic'
    // for type: 'oauth2_client_credentials'
    tokenPath?: string;    // e.g. '/token' — the path where client sends credentials
    clientId?: string;
    clientSecret?: string;
    // for type: 'oauth2_authorization_code'
    authorizeUrl?: string;   // e.g. 'https://login.microsoftonline.com/.../authorize'
    tokenUrl?: string;       // e.g. 'https://login.microsoftonline.com/.../token'
    redirectUri?: string;    // e.g. 'http://localhost:9999/callback'
    scopes?: string[];       // e.g. ['openid', 'profile', 'User.Read']
    usePkce?: boolean;       // enable PKCE for public clients (no clientSecret)
    // for type: 'body_json' — inject/overwrite fields in the JSON request body
    fields?: Record<string, string>;
    // for type: 'plugin' — delegate auth to a custom plugin
    pluginPath?: string;   // built-in name (e.g. 'echo') or path to plugin module
    pluginConfig?: Record<string, unknown>; // arbitrary config passed to the plugin
  };
  policy: {
    default: 'auto_approve' | 'require_approval';
    rules?: PolicyRule[];
  };
  hostnames?: string[]; // for host-based routing (forward proxy / /etc/hosts mode)
  http?: HttpServiceConfig;
  ssh?: SshServiceConfig;
  ftp?: FtpServiceConfig;
}

export interface ServiceProposal {
  id: string;
  name: string;
  config: Record<string, unknown>;
  operation?: 'create' | 'update';
  baseRevision?: string;
  before?: Record<string, unknown>;
  changes?: Array<{ path: string; before?: unknown; after?: unknown }>;
  reuseCredentials?: string[];
  credentialContextChanged?: boolean;
  status: 'pending' | 'approving' | 'approved' | 'rejected' | 'stale';
  createdAt: string;
  decidedAt: string | null;
  requestUser?: string;
  requestReason?: string;
  clientIp: string;
}

// ─── Security ────────────────────────────────────────────────

export interface SecurityConfig {
  allowedUpstreams: string[];
  blockPrivateIPs: boolean;
  followRedirects: boolean;
  maxPayloadLogSize: number; // bytes, 0 = no limit
}

// ─── Admin ───────────────────────────────────────────────────

export interface AdminHttpsConfig {
  enabled: boolean;
  port: number;
  // DNS names + IPs to embed as SAN in the leaf cert. localhost/127.0.0.1 are
  // always added so SSH-tunnel access keeps working.
  hostnames?: string[];
}

export interface AdminConfig {
  enabled: boolean;
  pin: string;
  allowedIPs: string[];
  // true = YAML is authoritative and dashboard service/token edits are disabled.
  // false = dashboard can persist service overrides in SQLite.
  strictMode: boolean;
  https?: AdminHttpsConfig;
}

// ─── Telegram ────────────────────────────────────────────────

export interface TelegramConfig {
  botToken: string;
  // 1:1 chat id OR a group/supergroup id (negative number, as a string).
  // Approval requests are posted here; in a group, /pair <secret> pairs the group.
  chatId: string;
  // Optional forum-topic thread id, for posting approvals into a specific
  // topic of a supergroup that has topics enabled.
  messageThreadId?: number;
  // Optional allowlist of approvers (Telegram @usernames or numeric user ids).
  // When set and non-empty, only these users may tap Approve/Deny — useful in a
  // shared approval group. Empty/unset = anyone in the paired chat can approve.
  allowedApprovers?: string[];
  pairing: {
    enabled: boolean;
    secret: string; // user must send /pair <secret> to the bot
  };
}

// ─── Request provenance (optional, multi-user) ───────────────

// Optional, human-readable context a client attaches to a request via the
// X-ClawGuard-User / X-ClawGuard-Reason headers. Surfaced in audit logs and
// the Telegram approval message; never forwarded upstream.
export interface RequestMeta {
  user?: string;    // who triggered the request (name/email)
  reason?: string;  // short description of what the request does
}

// Optional, plugin-derived and already sanitized context for a human approval.
// `approvalPath` is a logical scope used for policy/cache matching; `path`
// remains the real upstream path used for forwarding and audit.
export interface RequestApprovalInfo {
  approvalPath?: string;
  action?: string;
  risk?: 'read' | 'session' | 'write' | 'destructive' | 'unknown';
  target?: string;
  details?: Array<{ label: string; value: string }>;
  // Force a fresh, non-persisted decision for exactly the waiting request.
  oneTime?: boolean;
}

// ─── Outbound webhook (fire-and-forget side notification) ──

export interface WebhookActiveHours {
  start: string;                        // inclusive HH:mm, 24-hour clock
  end: string;                          // exclusive HH:mm; earlier than start crosses midnight
  timezone: string;                     // named time zone, e.g. Europe/Rome
}

export interface WebhookConfig {
  enabled: boolean;
  url: string;                          // POST target (any URL the operator controls)
  method?: 'POST' | 'PUT';              // default 'POST'
  headers?: Record<string, string>;     // optional custom headers
  timeoutMs?: number;                   // default 5000
  cancelOnResolve?: boolean;            // also POST a follow-up event when the approval resolves; default true
  dashboardUrl?: string;                // optional, included in the payload so the receiver can deep-link
  // Delay (seconds) before firing approval_required. Useful as an escalation:
  // Telegram fires immediately, the webhook only fires if the user hasn't approved
  // within this window. If the approval resolves first, neither event is sent.
  // Default 0 = fire immediately (parallel to Telegram).
  escalateAfterSeconds?: number;
  // Daily window for new alerts, evaluated after the escalation delay.
  // Omit for all-day delivery. Resolution events can still clear sent alerts.
  activeHours?: WebhookActiveHours;
}

// ─── Audit ───────────────────────────────────────────────────

export interface AuditConfig {
  type: 'sqlite';
  path: string;
  logPayload: boolean;
}

// ─── Secrets ─────────────────────────────────────────────────

export interface VaultAuthConfig {
  method: 'token' | 'kubernetes';
  token?: string;           // for method: 'token'
  role?: string;            // for method: 'kubernetes'
  mountPath?: string;       // default: 'auth/kubernetes'
}

export interface VaultSecretsConfig {
  address: string;          // e.g. https://vault.example.com
  namespace?: string;       // Vault Enterprise namespace
  auth: VaultAuthConfig;
  tlsSkipVerify?: boolean;  // default: false
  cacheTTL?: number;        // seconds, default: 300
}

export interface SecretsConfig {
  vault?: VaultSecretsConfig;
  // future: aws?, gcp?, azure?
}

// ─── Proxy (HTTPS_PROXY MITM mode) ─────────────────────────

export interface ProxyConfig {
  enabled: boolean;
  caDir: string; // directory for CA cert/key
  discovery: boolean; // enable discovery flow for unknown hosts
  // behavior for unknown hosts in discovery mode:
  // - block (default): deny unknown services and only log suggestions
  // - silent_allow: transparently forward unknown services while tracking
  discoveryPolicy: 'block' | 'silent_allow';
}

// ─── Transparent Proxy (L7 proxy for sidecars) ───────────────

export interface TransparentProxyConfig {
  enabled: boolean;
  httpPort: number;
  httpsPort: number;
}

// ─── SSH credential broker (experimental) ──────────────────

export interface SshBrokerConfig {
  enabled: boolean;
  socketPath: string;
  runtimeDir: string;
  gatewayUid: number;
  gatewayGid: number;
  approvalTimeoutMs: number;
  credentialTimeoutMs: number;
  leaseTtlSeconds: number;
  maxSessionSeconds: number;
  sshAgentPath: string;
  sshAddPath: string;
  sshKeyscanPath: string;
  maxConcurrentLeases: number;
}

// ─── FTP/FTPS lease gateway (experimental) ─────────────────

export type FtpAccessMode = 'read_only' | 'read_write';

export interface FtpGatewayConfig {
  enabled: boolean;
  socketPath: string;
  publicHost: string;
  allowInsecureHttpApi: boolean;
  approvalTimeoutMs: number;
  credentialTimeoutMs: number;
  gatewayTimeoutMs: number;
  sessionTtlSeconds: number;
  maxConcurrentSessions: number;
  controlPortStart: number;
  controlPortEnd: number;
  passivePortStart: number;
  passivePortsPerSession: number;
}

// ─── Config (root) ──────────────────────────────────────────

export interface Config {
  server: {
    port: number;
    agentKey: string;
  };
  services: Record<string, ServiceConfig>;
  notifications?: {
    telegram?: TelegramConfig;
    webhook?: WebhookConfig;
  };
  audit: AuditConfig;
  security: SecurityConfig;
  admin: AdminConfig;
  proxy: ProxyConfig;
  transparentProxy: TransparentProxyConfig;
  sshBroker: SshBrokerConfig;
  ftpGateway: FtpGatewayConfig;
  secrets?: SecretsConfig;
}

// ─── Runtime types ──────────────────────────────────────────

export interface Approval {
  service: string;
  method: string;
  // null/undefined = method-wide; non-empty string = path-scoped (exact match incl. querystring)
  path?: string | null;
  approvedAt: number;
  expiresAt: number;
  approvedBy: string;
}

export interface HttpApprovalScope {
  path: string;
  includeSubpaths: boolean;
  methods: string[];
  query: { mode: 'exact' | 'ignore' | 'selected'; params: [string, string][] };
}

export interface ScopedApproval {
  id: string;
  service: string;
  configHash: string;
  scope: HttpApprovalScope;
  approvedAt: number;
  // null means the owner selected Forever; revocation and config checks still apply.
  expiresAt: number | null;
  approvedBy: string;
}

export interface PendingRequest {
  id: string;
  service: string;
  method: string;
  path: string;
  resolve: (approved: boolean) => void;
  timeout: NodeJS.Timeout;
}

export interface AuditEntry {
  timestamp: string;
  service: string;
  method: string;
  path: string;
  approved: boolean;
  responseStatus: number | null;
  agentIp: string;
  requestBody?: string | null;
  responseBody?: string | null;
  requestUser?: string | null;    // X-ClawGuard-User (optional provenance)
  requestReason?: string | null;  // X-ClawGuard-Reason (optional provenance)
}

// ─── Dashboard ──────────────────────────────────────────────

export interface DashboardStats {
  totalRequestsToday: number;
  totalRequestsWeek: number;
  activeApprovals: number;
  configuredServices: number;
  requestsByService: { service: string; count: number }[];
  requestsByHour: { hour: number; count: number }[];
  approvalStats: { approved: number; denied: number; timeout: number };
  methodBreakdown: { method: string; count: number }[];
  availableServices?: string[];
}
