import TelegramBot, {
  type InlineKeyboardMarkup,
  type Message,
  type SendMessageParams,
  type User,
} from 'node-telegram-bot-api';
import { TelegramConfig, RequestMeta, RequestApprovalInfo, FtpAccessMode, HttpApprovalScope } from './types';
import { AuditLogger } from './audit';
import { PairThrottle } from './pair-throttle';
import { TemporaryApprovalController, temporaryApprovalDuration } from './temporary-approval';
import { ServiceConfig } from './types';
import { TelegramServiceMenu } from './telegram-service-menu';
import { TelegramScopeMenu } from './telegram-scope-menu';
import type { WebhookNotifier } from './webhook';
import type { SshCommandSummary } from './ssh-command';
import { escapeTelegramHtml, TELEGRAM_MAX_MESSAGE_LENGTH } from './telegram-html';
import {
  TelegramPollingRecovery,
  TelegramPollingRecoveryOptions,
} from './telegram-polling-recovery';

export type ApprovalCallback = (
  approved: boolean,
  ttlSeconds: number,
  approvedBy: string,
  pathScoped: boolean,
  ftpAccessMode?: FtpAccessMode,
  scope?: HttpApprovalScope
) => void;
type SendMessageOptions = Omit<SendMessageParams, 'chat_id' | 'text'>;

/**
 * Strips characters that would break Telegram's legacy Markdown parser
 * (which has no reliable escaping) out of free-text, client-supplied values
 * so a malformed user/reason can never make the approval message fail to send.
 */
function sanitizeForTelegram(value: string): string {
  return value.replace(/[`*_[\]]/g, '').replace(/\s+/g, ' ').trim();
}

/**
 * The SSH approval keyboard intentionally has no TTL or reusable-scope
 * choices: an approval is valid only for the session currently waiting.
 */
export function buildSshSessionApprovalKeyboard(requestId: string): InlineKeyboardMarkup {
  return {
    inline_keyboard: [
      [
        { text: '✅ Approve this session', callback_data: `approve_ssh_session:${requestId}` },
        { text: '❌ Deny', callback_data: `deny:${requestId}` },
      ],
    ],
  };
}

/** FTP/FTPS approvals authorize one bounded gateway lease, never a reusable HTTP scope. */
export function buildFtpSessionApprovalKeyboard(requestId: string): InlineKeyboardMarkup {
  return {
    inline_keyboard: [
      [
        { text: '👁 Read only', callback_data: `approve_ftp_read_only:${requestId}` },
        { text: '✍️ Read/write', callback_data: `approve_ftp_read_write:${requestId}` },
      ],
      [
        { text: '❌ Deny', callback_data: `deny:${requestId}` },
      ],
    ],
  };
}

/** Renders optional provenance (who/why) as Markdown lines, or [] if absent. */
function metaLines(meta?: RequestMeta): string[] {
  if (!meta) return [];
  const lines: string[] = [];
  if (meta.user) lines.push(`👤 User: *${sanitizeForTelegram(meta.user)}*`);
  if (meta.reason) lines.push(`📝 Reason: _${sanitizeForTelegram(meta.reason)}_`);
  return lines;
}

export function approvalInfoLines(info?: RequestApprovalInfo): string[] {
  if (!info) return [];
  const lines: string[] = [];
  if (info.action) lines.push(`⚙️ Action: *${sanitizeForTelegram(info.action).slice(0, 160)}*`);
  if (info.risk) {
    const riskIcon = info.risk === 'read' ? '👁'
      : info.risk === 'session' ? '🔐'
        : info.risk === 'destructive' ? '🧨'
          : info.risk === 'write' ? '✍️' : '❓';
    lines.push(`${riskIcon} Risk: *${sanitizeForTelegram(info.risk)}*`);
  }
  if (info.target) lines.push(`🎯 Target: *${sanitizeForTelegram(info.target).slice(0, 240)}*`);
  for (const item of (info.details || []).slice(0, 10)) {
    const label = sanitizeForTelegram(item.label).slice(0, 50);
    const value = sanitizeForTelegram(item.value).slice(0, 220);
    if (label && value) lines.push(`▫️ ${label}: ${value}`);
  }
  if (info.oneTime) lines.push('⏱ Scope: *this request only*');
  return lines;
}

/** HTML variant of metaLines for messages that use parse_mode HTML. */
function htmlMetaLines(meta?: RequestMeta): string[] {
  if (!meta) return [];
  const lines: string[] = [];
  if (meta.user) lines.push(`👤 User: <b>${escapeTelegramHtml(meta.user)}</b>`);
  if (meta.reason) lines.push(`📝 Reason: <i>${escapeTelegramHtml(meta.reason)}</i>`);
  return lines;
}

export interface SshApprovalMessage {
  /** Shown while the decision is pending: includes the exact command. */
  readonly pending: string;
  /** Kept in the chat after the decision: the command is replaced by its hash. */
  readonly decided: string;
}

/**
 * Build the SSH approval message (parse_mode HTML). The command is rendered
 * verbatim inside <pre> (only &, < and > are entity-escaped), never
 * sanitized or truncated: what the approver reads is what will run.
 */
export function buildSshApprovalMessage(params: {
  requestId: string;
  service: string;
  path: string;
  agentIp: string;
  meta?: RequestMeta;
  command?: SshCommandSummary;
  time?: Date;
}): SshApprovalMessage {
  const { command } = params;
  const time = (params.time ?? new Date()).toLocaleString('it-IT', { timeZone: 'Europe/Rome' });
  const head = [
    command
      ? `🛡️ <b>ClawGuard — SSH Command Approval</b>`
      : `🛡️ <b>ClawGuard — SSH Interactive Shell Approval</b>`,
    ``,
    `🔹 Service: <b>${escapeTelegramHtml(params.service)}</b>`,
    `🔹 Session: <code>${escapeTelegramHtml(params.path)}</code>`,
    ...htmlMetaLines(params.meta),
  ];
  const secrets = command && command.secretNames.length > 0
    ? [
      `🔑 Secrets injected after approval: ${command.secretNames.map((name) => `<code>${escapeTelegramHtml(name)}</code>`).join(', ')}`,
      `⚠️ The whole command can read these secrets; temporary /allow grants do not apply to it.`,
    ]
    : [];
  const tail = [
    `🔹 Agent IP: <code>${escapeTelegramHtml(params.agentIp)}</code>`,
    `🔹 Time: ${escapeTelegramHtml(time)}`,
    `🔹 Request ID: <code>${escapeTelegramHtml(params.requestId)}</code>`,
    ``,
    command
      ? `This approval is valid for this command only.`
      : `⚠️ An interactive shell approval covers every command typed in the session.`,
  ];
  const pendingCommand = command
    ? [`💻 Command:`, `<pre>${escapeTelegramHtml(command.command)}</pre>`]
    : [];
  const decidedCommand = command
    ? [`💻 Command: <i>hidden after the decision</i> (SHA-256 <code>${command.sha256.slice(0, 16)}</code>)`]
    : [];
  return {
    pending: [...head, ...pendingCommand, ...secrets, ...tail].join('\n'),
    decided: [...head, ...decidedCommand, ...secrets, ...tail].join('\n'),
  };
}

export interface TelegramHealth {
  paired: boolean;
  polling: boolean;
  restartingPolling: boolean;
  pendingCallbacks: number;
  consecutivePollingErrors: number;
  lastUpdateAt: string | null;
  lastCallbackAt: string | null;
  lastPollingErrorAt: string | null;
  lastPollingError: string | null;
  lastPollingRestartAt: string | null;
  lastPollingRestartOkAt: string | null;
  lastPollingRestartErrorAt: string | null;
  pollingConflict: boolean;
  pollingCircuitOpen: boolean;
  nextPollingRetryAt: string | null;
}

export interface TelegramNotifierDependencies {
  /** Test seam; production always constructs the real Telegram client. */
  bot?: TelegramBot;
  pollingRecoveryOptions?: TelegramPollingRecoveryOptions;
}

export class TelegramNotifier {
  private bot: TelegramBot;
  private config: TelegramConfig;
  private audit: AuditLogger;
  private pendingCallbacks: Map<string, ApprovalCallback> = new Map();
  private pendingTexts: Map<string, string> = new Map(); // requestId → original message text
  // Per-chat `/pair` brute-force throttle.
  private pairThrottle = new PairThrottle();
  private pollingRecovery: TelegramPollingRecovery;
  private consecutivePollingErrors = 0;
  private lastPollingErrorAt: number | null = null;
  private lastPollingError: string | null = null;
  private lastUpdateAt: number | null = null;
  private lastCallbackAt: number | null = null;
  private serviceCommands?: { services: () => Record<string, ServiceConfig>; controller: TemporaryApprovalController };
  private serviceMenu: TelegramServiceMenu;
  private scopeMenu: TelegramScopeMenu;
  private httpMessages = new Map<string, { messageId: number; actions: Set<string> }>();
  // Requests whose message uses parse_mode HTML (SSH approvals).
  private htmlRequests = new Set<string>();
  // Sent SSH approval messages not yet edited by a decision. If the request
  // ends any other way (timeout, shutdown), the command is still removed.
  private sshMessages = new Map<string, { messageId: number; decidedText: string }>();
  private webhookAlerts?: WebhookNotifier;

  constructor(
    config: TelegramConfig,
    audit: AuditLogger,
    dependencies: TelegramNotifierDependencies = {}
  ) {
    this.config = config;
    this.audit = audit;
    this.bot = dependencies.bot ?? new TelegramBot(config.botToken, {
      polling: {
        autoStart: true,
        interval: 1000,
        params: { timeout: 5 },
      },
      // node-telegram-bot-api 1.2 does not currently wire stopPolling's
      // cancellation signal into getUpdates. Keep the request below Docker's
      // usual 10-second shutdown grace while allowing the 5-second long poll.
      request: { timeoutMs: 8_000 },
    });
    const recoveryOptions = dependencies.pollingRecoveryOptions ?? {};
    this.pollingRecovery = new TelegramPollingRecovery(this.bot, {
      ...recoveryOptions,
      log: (level, message) => {
        recoveryOptions.log?.(level, message);
        if (level === 'error') console.error(`❌ ${message}`);
        else if (level === 'warn') console.warn(`⚠️ ${message}`);
        else console.log(`✅ ${message}`);
      },
      onStable: () => {
        this.consecutivePollingErrors = 0;
        recoveryOptions.onStable?.();
      },
      onCircuitOpen: () => {
        this.failPendingApprovals('telegram_polling_unavailable');
        recoveryOptions.onCircuitOpen?.();
      },
    });
    this.serviceMenu = new TelegramServiceMenu({
      chatId: config.chatId,
      services: () => this.serviceCommands?.services() ?? {},
      controller: () => this.serviceCommands?.controller,
      allowed: (chatId, user) => !user.is_bot && this.canUseTemporaryApproval(chatId) && this.isAllowedApprover(user),
      send: (text, keyboard) => this.safeSendMessage(config.chatId, text,
        this.sendOptions({ parse_mode: undefined, reply_markup: keyboard })),
      edit: (messageId, text, keyboard) => this.bot.editMessageText(text, {
        chat_id: config.chatId, message_id: messageId, parse_mode: undefined, reply_markup: keyboard,
      }),
      answer: (queryId, text) => this.bot.answerCallbackQuery(queryId, { text }),
    });
    this.scopeMenu = new TelegramScopeMenu({
      chatId: config.chatId,
      allowed: user => !user.is_bot && this.canUseTemporaryApproval(config.chatId) && this.isAllowedApprover(user),
      pending: id => this.pendingCallbacks.has(id),
      resolve: (id, scope, seconds, user, approved) => {
        const callback = this.pendingCallbacks.get(id);
        if (!callback) return false;
        this.clearPendingRequest(id);
        callback(approved, seconds, user.username || user.first_name || String(user.id), false, undefined, scope);
        return true;
      },
      edit: (messageId, text, keyboard) => this.bot.editMessageText(text, {
        chat_id: config.chatId, message_id: messageId, parse_mode: undefined, reply_markup: keyboard,
      }),
      answer: (id, text) => this.bot.answerCallbackQuery(id, { text }),
    });
    this.setupPollingDiagnostics();
    this.setupCallbackHandler();
    this.setupPairingHandler();
    this.setupServiceCommands();
    if (typeof this.bot.setMyCommands === 'function') {
      void this.bot.setMyCommands([
        { command: 'help', description: 'List ClawGuard commands' },
        { command: 'status', description: 'Show pairing, enhanced alerts and temporary approvals' },
        { command: 'alerts', description: 'Home Assistant/webhook alerts: on, off or status' },
        { command: 'allow', description: 'Choose a service and duration with buttons' },
        { command: 'revoke', description: 'Choose an active temporary approval to revoke' },
        { command: 'showlog', description: 'Show or change automatic-call logs: on or off' },
        { command: 'pair', description: 'Pair this chat with ClawGuard' },
        { command: 'unpair', description: 'Remove this chat pairing' },
      ]).catch(() => console.warn('⚠️ Could not register the Telegram command menu'));
    }

    // Pairing status is derived live from the DB (per-chat), not a mutable flag.
    if (config.pairing.enabled) {
      if (this.isConfiguredChatPaired()) {
        console.log('📱 Telegram notifier started (paired)');
      } else {
        console.log('📱 Telegram notifier started — ⚠️  NOT PAIRED');
        console.log(`   Send /pair <secret> from the configured chat (chatId=${config.chatId})`);
      }
    } else {
      console.log('📱 Telegram notifier started (pairing disabled)');
    }
  }

  // ─── Pairing helpers ──────────────────────────────────────

  /** True only for the chat configured to receive approvals (1:1 or group). */
  private isConfiguredChat(chatId: string): boolean {
    return chatId === this.config.chatId;
  }

  /**
   * Whether approvals can be requested: the configured chat must be paired
   * (or pairing is disabled). Derived from the DB so it can't be flipped by
   * a stray command from another chat.
   */
  private isConfiguredChatPaired(): boolean {
    if (!this.config.pairing.enabled) return true;
    return this.audit.isPairedUser(this.config.chatId);
  }

  configureServiceCommands(services: () => Record<string, ServiceConfig>, controller: TemporaryApprovalController): void {
    this.serviceCommands = { services, controller };
  }

  configureWebhookAlerts(webhook: WebhookNotifier): void {
    this.webhookAlerts = webhook;
  }

  private webhookAlertStatus(): string {
    if (!this.webhookAlerts) return 'not configured (notifications.webhook.enabled must be true)';
    const enabled = this.webhookAlerts.isAlertsEnabled();
    const status = enabled ? 'ON' : 'OFF';
    const hours = this.webhookAlerts.getActiveHoursDescription();
    if (!hours) return status;
    const muted = enabled && !this.webhookAlerts.isWithinActiveHours() ? '; outside active hours — new alerts muted' : '';
    return `${status}; active hours: ${hours}${muted}`;
  }

  canUseTemporaryApproval(chatId: string): boolean {
    return this.isConfiguredChat(chatId) && this.isConfiguredChatPaired()
      && !this.pollingRecovery.getState().circuitOpen;
  }

  private setupServiceCommands(): void {
    this.bot.onText(/^\/help(?:@\w+)?\s*$/i, async (msg) => {
      if (!this.isConfiguredChat(String(msg.chat.id))) return;
      await this.safeSendMessage(String(msg.chat.id), [
        'ClawGuard commands', '',
        '/help — List commands.',
        '/pair <secret> — Pair this chat.',
        '/unpair — Remove pairing and cancel temporary approvals.',
        '/status — Show pairing, enhanced alerts, showlog and temporary approvals.',
        '/alerts [on|off|status] — Control Home Assistant/webhook alerts. Telegram approvals stay active.',
        '/showlog [on|off] — Show or change automatic-call logs.',
        '/allow — Choose a service and duration with buttons.',
        '/allow <service> — Open the approval buttons for that service.',
        '/allow <service> <duration> — Allow HTTP or SSH requests for one service.',
        '/allow <service> <duration> read_only|read_write — Allow FTP/FTPS leases.',
        '/revoke — Choose an active temporary approval to revoke.',
        '/revoke <service> — Revoke all approvals for that service.', '',
        'Example: /allow lombax-coolify-1 1h',
        'Duration: 1m to 24h. Temporary approvals enable silent showlog messages.',
        'An /allow replaces earlier approvals for that service. Use /showlog off to mute its logs.',
        'Quick buttons: 15m, 30m, 1h, 4h, 8h, 24h. Use Revoke now to end the grant.',
        'They cover all requests for the named service, including requests that normally need a new decision.',
        'Expiry or revocation blocks new sessions under this grant. Existing sessions keep their normal lifetime.',
      ].join('\n'), this.sendOptions({ parse_mode: undefined }));
    });
    this.bot.onText(/^\/alerts(?:@\w+)?(?:\s+([^\n]*))?\s*$/i, async (msg, match) => {
      const chatId = String(msg.chat.id);
      if (!this.isConfiguredChat(chatId)) return;
      if (!this.isConfiguredChatPaired() || !msg.from || msg.from.is_bot || msg.sender_chat
        || !this.isAllowedApprover(msg.from)) {
        await this.safeSendMessage(chatId, 'Access denied. Pair this chat and use an allowed approver account.',
          this.sendOptions({ parse_mode: undefined }));
        return;
      }
      const action = (match?.[1] || 'status').trim().toLowerCase();
      if (!['on', 'off', 'status'].includes(action)) {
        await this.safeSendMessage(chatId, 'Usage: /alerts on, /alerts off or /alerts status.',
          this.sendOptions({ parse_mode: undefined }));
        return;
      }
      if (this.webhookAlerts && action !== 'status') {
        try {
          this.webhookAlerts.setAlertsEnabled(action === 'on');
        } catch {
          await this.safeSendMessage(chatId, 'Could not save the alert setting. The previous setting remains active.',
            this.sendOptions({ parse_mode: undefined }));
          return;
        }
      }
      await this.safeSendMessage(chatId, [
        `Home Assistant / webhook alerts: ${this.webhookAlertStatus()}.`,
        'Telegram approval requests remain active.',
        ...(this.webhookAlerts ? [
          'This setting survives restarts. Use /alerts on or /alerts off to change it.',
          ...(this.webhookAlerts.getActiveHoursDescription()
            ? ['Active hours come from configuration. /alerts on does not override them.'] : []),
          ...(!this.webhookAlerts.isAlertsEnabled() ? ['Queued alerts are cancelled. Re-enabling does not replay them.'] : []),
        ] : []),
      ].join('\n'), this.sendOptions({ parse_mode: undefined }));
    });
    this.bot.onText(/^\/(allow|revoke)(?:@\w+)?(?:\s+([^\n]*))?\s*$/i, async (msg, match) => {
      const chatId = String(msg.chat.id);
      if (!this.isConfiguredChat(chatId)) return;
      if (!this.isConfiguredChatPaired() || !msg.from || msg.from.is_bot || msg.sender_chat
        || !this.isAllowedApprover(msg.from)) {
        await this.safeSendMessage(chatId, 'Access denied. Pair this chat and use an allowed approver account.');
        return;
      }
      if (!this.serviceCommands) {
        await this.safeSendMessage(chatId, 'Service commands are not ready. Try again after startup.');
        return;
      }
      const action = match![1].toLowerCase();
      const args = (match?.[2] || '').trim().split(/\s+/).filter(Boolean);
      const [name, duration, mode] = args;
      const { services, controller } = this.serviceCommands;
      try {
        if (action === 'revoke') {
          if (args.length === 0) {
            await this.serviceMenu.openRevoke(msg.from);
            return;
          }
          if (args.length !== 1) throw new Error('Usage: /revoke <service>');
          const revoked = controller.revokeApproval(name);
          await this.safeSendMessage(chatId, revoked ? `Approvals revoked for ${name}.` : `No active approval for ${name}.`, this.sendOptions({ parse_mode: undefined }));
          return;
        }
        if (args.length <= 1) {
          await this.serviceMenu.open(msg.from, name);
          return;
        }
        if (args.length < 2 || args.length > 3) throw new Error('Usage: /allow <service> <duration> [read_only|read_write]. Example: /allow lombax-coolify-1 1h');
        if (!Object.hasOwn(services(), name)) throw new Error(`Unknown service: ${name}`);
        const service = services()[name];
        const ftp = service.protocol === 'ftp' || service.protocol === 'ftps';
        if (ftp && mode !== 'read_only' && mode !== 'read_write') throw new Error('For FTP/FTPS, specify read_only or read_write.');
        if (!ftp && mode !== undefined) throw new Error('The access mode applies only to FTP/FTPS.');
        const seconds = temporaryApprovalDuration(duration);
        const approvedBy = `${msg.from.username || msg.from.first_name || 'Telegram user'} (${msg.from.id})`;
        const approval = controller.grantTemporaryServiceApproval(name, service, seconds, approvedBy, chatId,
          mode as 'read_only' | 'read_write' | undefined);
        await this.serviceMenu.showGranted(approval, service, msg.from);
      } catch (error) {
        await this.safeSendMessage(chatId, error instanceof Error ? error.message : 'Command failed.', this.sendOptions({ parse_mode: undefined }));
      }
    });
  }

  // ─── Polling diagnostics & watchdog ──────────────────────

  private setupPollingDiagnostics(): void {
    this.bot.on('message', () => {
      this.lastUpdateAt = Date.now();
      this.consecutivePollingErrors = 0;
      this.pollingRecovery.noteHealthy();
    });
    this.bot.on('polling_error', (err) => {
      const summary = err instanceof Error ? err.message : String(err);
      const detail = err instanceof Error ? err.stack || err.message : String(err);
      this.lastPollingErrorAt = Date.now();
      this.lastPollingError = summary;
      this.consecutivePollingErrors++;
      if (this.isPollingConflict(err)) {
        if (this.pollingRecovery.handleConflict()) {
          console.error('❌ Telegram polling conflict (409): another getUpdates request is active');
        }
      } else {
        this.pollingRecovery.notePollingError();
        if (this.isPollingTimeout(err)) {
          const message = `Telegram long-poll timed out (${this.consecutivePollingErrors} consecutive); the client will retry automatically`;
          if (this.consecutivePollingErrors >= 3) console.error(`❌ ${message}`);
          else console.warn(`⚠️ ${message}`);
        } else {
          console.error('❌ Telegram polling_error:', detail);
        }
      }
    });
    this.bot.on('error', (err) => {
      console.error('❌ Telegram error:', err instanceof Error ? err.stack || err.message : err);
    });
    this.bot.on('webhook_error', (err) => {
      console.error('❌ Telegram webhook_error:', err instanceof Error ? err.stack || err.message : err);
    });
  }

  private iso(timestamp: number | null): string | null {
    return timestamp ? new Date(timestamp).toISOString() : null;
  }

  private isPollingConflict(err: unknown): boolean {
    const message = err instanceof Error ? err.message : String(err);
    const response = (err as {
      response?: { status?: number; statusCode?: number };
    } | null)?.response;
    return response?.status === 409
      || response?.statusCode === 409
      || message.includes('409 Conflict');
  }

  private isPollingTimeout(err: unknown): boolean {
    const error = err as {
      message?: string;
      code?: string;
      cause?: { code?: string; message?: string };
    } | null;
    const message = `${error?.message || ''} ${error?.cause?.message || ''}`;
    const code = error?.code || error?.cause?.code || '';
    return /\bHTTP timeout\b/i.test(message)
      || /^UND_ERR_.*TIMEOUT$/.test(code)
      || code === 'ETIMEDOUT';
  }

  clearPendingRequest(requestId: string): void {
    this.pendingCallbacks.delete(requestId);
    this.pendingTexts.delete(requestId);
    this.httpMessages.delete(requestId);
    this.htmlRequests.delete(requestId);
    this.scopeMenu.clear(requestId);
    this.closeSshMessage(requestId);
  }

  /** Replace an undecided SSH approval message with its command-free version. */
  private closeSshMessage(requestId: string): void {
    const message = this.sshMessages.get(requestId);
    if (!message) return;
    this.sshMessages.delete(requestId);
    const text = `${message.decidedText}\n\n⏰ <b>Not approved</b> (expired or cancelled)`;
    void this.bot.editMessageText(text, {
      chat_id: this.config.chatId,
      message_id: message.messageId,
      parse_mode: 'HTML',
    }).catch((err: unknown) => {
      console.error(`❌ Telegram SSH message cleanup error: ${err instanceof Error ? err.message : err}`);
    });
  }

  private failPendingApprovals(approvedBy: string): void {
    const pending = [...this.pendingCallbacks.values()];
    this.pendingCallbacks.clear();
    this.pendingTexts.clear();
    this.httpMessages.clear();
    this.htmlRequests.clear();
    this.scopeMenu.clear();
    for (const requestId of [...this.sshMessages.keys()]) this.closeSshMessage(requestId);
    for (const callback of pending) {
      try {
        callback(false, 0, approvedBy, false);
      } catch (err) {
        console.error(`❌ Telegram pending approval reject error: ${err instanceof Error ? err.stack || err.message : err}`);
      }
    }
    if (pending.length > 0) {
      console.error(`❌ Denied ${pending.length} pending approval(s): Telegram polling is unavailable`);
    }
  }

  getHealth(): TelegramHealth {
    const recovery = this.pollingRecovery.getState();
    return {
      paired: this.isConfiguredChatPaired(),
      polling: this.bot.isPolling(),
      restartingPolling: recovery.recovering,
      pendingCallbacks: this.pendingCallbacks.size,
      consecutivePollingErrors: this.consecutivePollingErrors,
      lastUpdateAt: this.iso(this.lastUpdateAt),
      lastCallbackAt: this.iso(this.lastCallbackAt),
      lastPollingErrorAt: this.iso(this.lastPollingErrorAt),
      lastPollingError: this.lastPollingError,
      lastPollingRestartAt: this.iso(recovery.lastRecoveryAt),
      lastPollingRestartOkAt: this.iso(recovery.lastRecoveryOkAt),
      lastPollingRestartErrorAt: this.iso(recovery.lastRecoveryErrorAt),
      pollingConflict: recovery.conflictCount > 0,
      pollingCircuitOpen: recovery.circuitOpen,
      nextPollingRetryAt: this.iso(recovery.nextRetryAt),
    };
  }

  private formatCallbackError(err: unknown): string {
    const msg = err instanceof Error ? err.message : String(err);
    // Treat stale callback errors as benign (expected after restart or timeout)
    if (msg.includes('query is too old') || msg.includes('query ID is invalid')) {
      return `(stale callback, safe to ignore) ${msg}`;
    }
    return err instanceof Error ? err.stack || err.message : msg;
  }

  // ─── Pairing system ───────────────────────────────────────

  private setupPairingHandler(): void {
    this.bot.onText(/\/pair\s+(.+)/, async (msg, match) => {
      const chatId = msg.chat.id.toString();

      // Only the configured chat may pair. Silently ignore everyone else so the
      // bot is not a brute-force / identity oracle for arbitrary chats.
      if (!this.isConfiguredChat(chatId)) {
        console.log(`🚫 Ignoring /pair from non-configured chat ${chatId}`);
        return;
      }

      if (!this.config.pairing.enabled) {
        await this.safeSendMessage(chatId, '⚠️ Pairing is disabled in configuration.');
        return;
      }

      // Throttle repeated wrong attempts from the configured chat.
      if (this.pairThrottle.isThrottled(chatId)) {
        console.log(`⛔ /pair throttled for chat ${chatId} (too many failed attempts)`);
        return;
      }

      const providedSecret = match?.[1]?.trim();
      const userName = msg.from?.first_name || msg.from?.username || 'unknown';

      if (providedSecret === this.config.pairing.secret) {
        this.pairThrottle.reset(chatId);
        this.audit.pairUser(chatId, userName);
        console.log(`✅ Telegram paired with user: ${userName} (chat: ${chatId})`);
        await this.safeSendMessage(chatId,
          `✅ *Paired successfully!*\n\nHi ${userName}, this chat is now authorized to approve/deny ClawGuard requests.`,
          { parse_mode: 'Markdown' }
        );
      } else {
        this.pairThrottle.registerFailure(chatId);
        console.log(`❌ Failed pairing attempt from chat ${chatId} (wrong secret)`);
        await this.safeSendMessage(chatId, '❌ Wrong pairing secret. Check your clawguard.yaml config.');
      }
    });

    this.bot.onText(/\/unpair/, async (msg) => {
      const chatId = msg.chat.id.toString();
      // Only the configured chat can unpair itself; ignore stray commands so a
      // third party can't disrupt the approval flow.
      if (!this.isConfiguredChat(chatId)) {
        console.log(`🚫 Ignoring /unpair from non-configured chat ${chatId}`);
        return;
      }
      this.audit.unpairUser(chatId);
      this.audit.revokeTemporaryServiceApprovals?.();
      this.serviceMenu.clear();
      console.log(`🔓 Telegram unpaired: chat ${chatId}`);
      await this.safeSendMessage(chatId, '🔓 Unpaired. You will no longer receive approval requests.');
    });

    this.bot.onText(/^\/status(?:@\w+)?\s*$/i, async (msg) => {
      const chatId = msg.chat.id.toString();
      if (!this.isConfiguredChat(chatId)) {
        console.log(`🚫 Ignoring /status from non-configured chat ${chatId}`);
        return;
      }
      const isPaired = this.isConfiguredChatPaired();
      const status = isPaired ? '✅ Paired' : '❌ Not paired';
      const showlog = isPaired && this.audit.isShowlogEnabled(chatId) ? 'on' : 'off';
      const temporary = this.serviceCommands?.controller.getTemporaryServiceApprovals() ?? [];
      const grants = temporary.map(item => `${item.service}: ${Math.ceil((item.expiresAt - Date.now()) / 60000)} min${item.accessMode ? ` (${item.accessMode})` : ''}`).join('\n');
      await this.safeSendMessage(
        chatId,
        `ClawGuard Status\n\nPairing: ${status}\nEnhanced alerts (webhook): ${this.webhookAlertStatus()}\nShowlog: ${showlog}\nTemporary approvals:\n${grants || 'None'}`,
        this.sendOptions({ parse_mode: undefined }),
      );
    });

    this.bot.onText(/^\/showlog(?:@\w+)?(?:\s+(on|off))?\s*$/i, async (msg, match) => {
      const chatId = msg.chat.id.toString();
      if (!this.isConfiguredChat(chatId)) {
        console.log(`🚫 Ignoring /showlog from non-configured chat ${chatId}`);
        return;
      }
      if (this.config.pairing.enabled && !this.audit.isPairedUser(chatId)) {
        await this.safeSendMessage(chatId, '❌ Not paired. Send /pair <secret> first.');
        return;
      }
      const arg = match?.[1]?.toLowerCase();
      if (arg !== 'on' && arg !== 'off') {
        const current = this.audit.isShowlogEnabled(chatId) ? 'on' : 'off';
        await this.safeSendMessage(
          chatId,
          `ℹ️ Showlog is currently *${current}*. Usage: \`/showlog on\` or \`/showlog off\`.`,
          { parse_mode: 'Markdown' },
        );
        return;
      }
      this.audit.setShowlog(chatId, arg === 'on');
      const icon = arg === 'on' ? '🔔' : '🔕';
      await this.safeSendMessage(
        chatId,
        `${icon} Showlog *${arg}* — you will ${arg === 'on' ? 'now' : 'no longer'} receive info-only notifications for auto-approved calls, including temporary service approvals.`,
        { parse_mode: 'Markdown' },
      );
    });
  }

  /**
   * Returns true if the given Telegram user is allowed to approve/deny.
   * When `allowedApprovers` is unset/empty, anyone in the paired chat is allowed
   * (backwards-compatible). Entries may be numeric user ids or @usernames.
   */
  private isAllowedApprover(from: User | undefined): boolean {
    const list = this.config.allowedApprovers;
    if (!list || list.length === 0) return true;
    if (!from) return false;
    const username = from.username?.toLowerCase();
    const userId = String(from.id);
    return list.some((entry) => {
      const normalized = entry.trim().replace(/^@/, '').toLowerCase();
      return normalized === userId || (!!username && normalized === username);
    });
  }

  /** Send options shared by all approval-related messages (adds the group topic thread). */
  private sendOptions(extra?: SendMessageOptions): SendMessageOptions {
    const opts: SendMessageOptions = { parse_mode: 'Markdown', ...extra };
    if (this.config.messageThreadId !== undefined) {
      opts.message_thread_id = this.config.messageThreadId;
    }
    return opts;
  }

  // ─── Callback handler (approve/deny buttons) ─────────────

  private setupCallbackHandler(): void {
    this.bot.on('callback_query', async (query) => {
      if (!query.data) return;
      this.lastCallbackAt = Date.now();
      this.lastUpdateAt = this.lastCallbackAt;
      this.consecutivePollingErrors = 0;
      this.pollingRecovery.noteHealthy();

      if (this.scopeMenu.owns(query.data)) {
        await this.scopeMenu.handle(query);
        return;
      }
      if (this.serviceMenu.owns(query.data)) {
        await this.serviceMenu.handle(query);
        return;
      }
      if (!query.message) return;

      const chatId = query.message.chat.id.toString();
      if (!this.isConfiguredChat(chatId) || query.from.is_bot) return;

      // Verify the user is paired
      if (this.config.pairing.enabled && !this.audit.isPairedUser(chatId)) {
        try {
          await this.bot.answerCallbackQuery(query.id, { text: '❌ Not paired. Send /pair <secret> first.' });
        } catch (err) {
          console.warn(`⚠️ Telegram callback ack error (not paired): ${this.formatCallbackError(err)}`);
        }
        return;
      }

      // In a shared group, optionally restrict who may approve/deny.
      if (!this.isAllowedApprover(query.from)) {
        const who = query.from.username ? `@${query.from.username}` : (query.from.first_name || 'this user');
        console.log(`🚫 Telegram approver not allowlisted: ${who} (id=${query.from.id})`);
        try {
          await this.bot.answerCallbackQuery(query.id, { text: '🚫 You are not authorized to approve ClawGuard requests.' });
        } catch (err) {
          console.warn(`⚠️ Telegram callback ack error (not allowlisted): ${this.formatCallbackError(err)}`);
        }
        return;
      }

      const [action, requestId] = query.data.split(':');
      const httpMessage = this.httpMessages.get(requestId);
      if (httpMessage && (httpMessage.messageId !== query.message.message_id || !httpMessage.actions.has(action))) {
        await this.bot.answerCallbackQuery(query.id, { text: 'Choice not available for this request.' });
        return;
      }
      const callback = this.pendingCallbacks.get(requestId);

      console.log(`📲 Telegram callback: action=${action} requestId=${requestId} chatId=${chatId}`);

      if (!callback) {
        try {
          await this.bot.answerCallbackQuery(query.id, { text: '⏰ Request expired' });
        } catch (err) {
          console.warn(`⚠️ Telegram callback ack error (expired): ${this.formatCallbackError(err)}`);
        }
        return;
      }

      // Claim the decision synchronously, before the first await below. This
      // makes a received human decision atomic with respect to circuit-open
      // draining and ensures concurrent/double taps cannot resolve it twice.
      this.pendingCallbacks.delete(requestId);

      const userName = query.from.first_name || query.from.username || 'unknown';
      const originalText = this.pendingTexts.get(requestId) || '';
      const html = this.htmlRequests.has(requestId);
      // The decision edit below replaces the message; no separate cleanup.
      this.sshMessages.delete(requestId);
      const editOpts = {
        chat_id: query.message.chat.id,
        message_id: query.message.message_id,
        parse_mode: html ? 'HTML' as const : 'Markdown' as const,
      };
      let approved = false;
      let ttlSeconds = 0;
      let pathScoped = false;
      let ftpAccessMode: FtpAccessMode | undefined;
      let ackText = '⚠️ Unknown action';
      let finalText = `${originalText}\n\n⚠️ *Unknown action* by ${userName}`;

      switch (action) {
        case 'approve_ssh_session':
          approved = true;
          // Deliberately zero: SSH decisions are consumed directly by the
          // waiting session and are never stored as TTL approvals.
          ttlSeconds = 0;
          ackText = '✅ Approved for this SSH session';
          finalText = `${originalText}\n\n✅ *Approved for this SSH session* by ${userName}`;
          break;
        case 'approve_ftp_read_only':
          approved = true;
          ttlSeconds = 0;
          ftpAccessMode = 'read_only';
          ackText = '✅ Approved read-only FTP lease';
          finalText = `${originalText}\n\n✅ *Approved read-only FTP lease* by ${userName}`;
          break;
        case 'approve_ftp_read_write':
          approved = true;
          ttlSeconds = 0;
          ftpAccessMode = 'read_write';
          ackText = '✅ Approved read/write FTP lease';
          finalText = `${originalText}\n\n✅ *Approved read/write FTP lease* by ${userName}`;
          break;
        case 'approve_once':
          approved = true;
          ttlSeconds = 0;
          ackText = '✅ Approved once';
          finalText = `${originalText}\n\n✅ *Approved once* by ${userName}`;
          break;
        case 'approve_15m':
          approved = true;
          ttlSeconds = 900;
          ackText = '✅ Approved for 15 minutes';
          finalText = `${originalText}\n\n✅ *Approved for 15min* by ${userName}`;
          break;
        case 'approve_1h':
          approved = true;
          ttlSeconds = 3600;
          ackText = '✅ Approved for 1 hour (method-wide)';
          finalText = `${originalText}\n\n✅ *Approved for 1h (method-wide)* by ${userName}`;
          break;
        case 'approve_24h':
          approved = true;
          ttlSeconds = 86400;
          ackText = '✅ Approved for 24 hours';
          finalText = `${originalText}\n\n✅ *Approved for 24h* by ${userName}`;
          break;
        case 'approve_1w':
          approved = true;
          ttlSeconds = 604800;
          ackText = '✅ Approved for 1 week';
          finalText = `${originalText}\n\n✅ *Approved for 1 week* by ${userName}`;
          break;
        case 'approve_1month':
          approved = true;
          ttlSeconds = 2592000; // 30 days
          ackText = '✅ Approved for 1 month';
          finalText = `${originalText}\n\n✅ *Approved for 1 month* by ${userName}`;
          break;
        case 'approve_15m_path':
          approved = true;
          pathScoped = true;
          ttlSeconds = 900;
          ackText = '✅ Approved for 15 minutes (this path only)';
          finalText = `${originalText}\n\n✅ *Approved for 15min (path-only)* by ${userName}`;
          break;
        case 'approve_24h_path':
          approved = true;
          pathScoped = true;
          ttlSeconds = 86400;
          ackText = '✅ Approved for 24 hours (this path only)';
          finalText = `${originalText}\n\n✅ *Approved for 24h (path-only)* by ${userName}`;
          break;
        case 'approve_forever_path':
          approved = true;
          pathScoped = true;
          ttlSeconds = 315360000; // 10 years ≈ forever
          ackText = '✅ Approved forever (this path only)';
          finalText = `${originalText}\n\n✅ *Approved forever (path-only)* by ${userName}`;
          break;
        case 'deny':
          ackText = '❌ Denied';
          finalText = `${originalText}\n\n❌ *Denied* by ${userName}`;
          break;
        default:
          break;
      }

      if (html) {
        finalText = `${originalText}\n\n<b>${escapeTelegramHtml(ackText)}</b> by ${escapeTelegramHtml(userName)}`;
      }

      try {
        await this.bot.answerCallbackQuery(query.id, { text: ackText });
      } catch (err) {
        console.warn(`⚠️ Telegram callback ack error: ${this.formatCallbackError(err)}`);
      }

      try {
        callback(approved, ttlSeconds, userName, pathScoped, ftpAccessMode);
      } catch (err) {
        console.error(`❌ Telegram approval resolve error: ${err instanceof Error ? err.stack || err.message : err}`);
      }

      try {
        await this.bot.editMessageText(finalText, editOpts);
      } catch (err) {
        console.error(`❌ Telegram callback edit error: ${err instanceof Error ? err.stack || err.message : err}`);
      } finally {
        this.clearPendingRequest(requestId);
      }
    });
  }

  // ─── Request approval ─────────────────────────────────────

  async requestApproval(
    requestId: string,
    service: string,
    method: string,
    path: string,
    agentIp: string,
    meta?: RequestMeta,
    approvalInfo?: RequestApprovalInfo,
    deadline: number = Date.now() + 120000,
    allowedMethods?: string[]
  ): Promise<{ approved: boolean; ttlSeconds: number; approvedBy: string; pathScoped: boolean; scope?: HttpApprovalScope }> {
    // If the configured chat isn't paired, deny immediately
    if (!this.isConfiguredChatPaired()) {
      console.log('❌ Cannot request approval: configured Telegram chat is not paired');
      return { approved: false, ttlSeconds: 0, approvedBy: 'unpaired', pathScoped: false };
    }

    if (this.pollingRecovery.getState().circuitOpen) {
      console.error('❌ Cannot request approval: Telegram polling is paused after repeated 409 conflicts');
      return {
        approved: false,
        ttlSeconds: 0,
        approvedBy: 'telegram_polling_unavailable',
        pathScoped: false,
      };
    }

    return new Promise((resolve) => {
      const callback: ApprovalCallback = (approved, ttlSeconds, approvedBy, pathScoped, _ftpMode, scope) => {
        resolve({ approved, ttlSeconds, approvedBy, pathScoped, ...(scope ? { scope } : {}) });
      };

      this.pendingCallbacks.set(requestId, callback);

      const text: string = [
        `🛡️ *ClawGuard — Approval Request*`,
        ``,
        `🔹 Service: *${service}*`,
        `🔹 Method: \`${method}\``,
        `🔹 Path: \`${path}\``,
        ...approvalInfoLines(approvalInfo),
        ...metaLines(meta),
        `🔹 Agent IP: \`${agentIp}\``,
        `🔹 Time: ${new Date().toLocaleString('it-IT', { timeZone: 'Europe/Rome' })}`,
        `🔹 Request ID: \`${requestId}\``,
      ].join('\n');

      this.pendingTexts.set(requestId, text);
      const actions = new Set(['approve_once', 'deny', ...(approvalInfo?.oneTime ? [] : ['approve_1h'])]);
      this.httpMessages.set(requestId, { messageId: 0, actions });
      const scopeActions = approvalInfo?.oneTime ? undefined
        : this.scopeMenu.register(requestId, service, method, path, deadline, allowedMethods);

      (async () => {
        const sent = await this.safeSendMessage(this.config.chatId, text, this.sendOptions({
          reply_markup: {
            inline_keyboard: approvalInfo?.oneTime ? [
              [
                { text: '✅ Approve this request', callback_data: `approve_once:${requestId}` },
                { text: '❌ Deny', callback_data: `deny:${requestId}` },
              ],
            ] : [[
              { text: '✅ Only this request', callback_data: `approve_once:${requestId}` },
              { text: '⚡ 1h method-wide', callback_data: `approve_1h:${requestId}` },
            ], ...(scopeActions ? [[
              { text: 'Method-wide', callback_data: scopeActions.methodWide },
              { text: 'Path-based', callback_data: scopeActions.pathBased },
            ]] : []), [
              { text: '❌ Deny', callback_data: `deny:${requestId}` },
            ]],
          },
        }));

        if (!sent) {
          this.clearPendingRequest(requestId);
          resolve({ approved: false, ttlSeconds: 0, approvedBy: 'telegram_error', pathScoped: false });
          return;
        }

        if (this.pendingCallbacks.has(requestId)) {
          this.httpMessages.set(requestId, { messageId: sent.message_id, actions });
          this.scopeMenu.attach(requestId, sent.message_id);
        }

        console.log(`📤 Telegram approval request sent: requestId=${requestId} service=${service} method=${method}`);
      })().catch((err) => {
        console.error(`❌ Telegram requestApproval error: ${err instanceof Error ? err.stack || err.message : err}`);
        this.clearPendingRequest(requestId);
        resolve({ approved: false, ttlSeconds: 0, approvedBy: 'telegram_error', pathScoped: false });
      });
    });
  }

  /**
   * Request a one-time SSH session decision. This is separate from the HTTP
   * approval UI so reusable TTL buttons can never be presented for SSH.
   */
  async requestSshSessionApproval(
    requestId: string,
    service: string,
    path: string,
    agentIp: string,
    meta?: RequestMeta,
    command?: SshCommandSummary
  ): Promise<{ approved: boolean; approvedBy: string }> {
    if (!this.isConfiguredChatPaired()) {
      console.log('❌ Cannot request SSH approval: configured Telegram chat is not paired');
      return { approved: false, approvedBy: 'unpaired' };
    }
    if (this.pollingRecovery.getState().circuitOpen) {
      console.error('❌ Cannot request SSH approval: Telegram polling is unavailable');
      return { approved: false, approvedBy: 'telegram_polling_unavailable' };
    }

    const message = buildSshApprovalMessage({ requestId, service, path, agentIp, meta, command });
    // Never send a shortened command: an oversized message fails closed.
    if (message.pending.length > TELEGRAM_MAX_MESSAGE_LENGTH) {
      console.error(`❌ SSH approval message too long for Telegram: requestId=${requestId}`);
      return { approved: false, approvedBy: 'message_too_long' };
    }

    return new Promise((resolve) => {
      const callback: ApprovalCallback = (approved, _ttlSeconds, approvedBy) => {
        resolve({ approved, approvedBy });
      };

      this.pendingCallbacks.set(requestId, callback);
      // After the decision only the command-free text stays in the chat.
      this.pendingTexts.set(requestId, message.decided);
      this.htmlRequests.add(requestId);

      (async () => {
        const sent = await this.safeSendMessage(this.config.chatId, message.pending, this.sendOptions({
          parse_mode: 'HTML',
          reply_markup: buildSshSessionApprovalKeyboard(requestId),
        }));

        if (!sent) {
          this.clearPendingRequest(requestId);
          resolve({ approved: false, approvedBy: 'telegram_error' });
          return;
        }

        this.sshMessages.set(requestId, { messageId: sent.message_id, decidedText: message.decided });
        // The request may have ended while the message was in flight.
        if (!this.pendingCallbacks.has(requestId)) this.closeSshMessage(requestId);

        console.log(`📤 Telegram SSH approval request sent: requestId=${requestId} service=${service}`);
      })().catch((err) => {
        console.error(`❌ Telegram requestSshSessionApproval error: ${err instanceof Error ? err.stack || err.message : err}`);
        this.clearPendingRequest(requestId);
        resolve({ approved: false, approvedBy: 'telegram_error' });
      });
    });
  }

  /** Request a one-time decision for one bounded FTP/FTPS gateway lease. */
  async requestFtpSessionApproval(
    requestId: string,
    service: string,
    path: string,
    agentIp: string,
    meta?: RequestMeta
  ): Promise<{ approved: boolean; approvedBy: string; accessMode?: FtpAccessMode }> {
    if (!this.isConfiguredChatPaired()) {
      console.log('❌ Cannot request FTP approval: configured Telegram chat is not paired');
      return { approved: false, approvedBy: 'unpaired' };
    }
    if (this.pollingRecovery.getState().circuitOpen) {
      console.error('❌ Cannot request FTP approval: Telegram polling is unavailable');
      return { approved: false, approvedBy: 'telegram_polling_unavailable' };
    }

    return new Promise((resolve) => {
      const callback: ApprovalCallback = (approved, _ttlSeconds, approvedBy, _pathScoped, accessMode) => {
        resolve({ approved, approvedBy, accessMode });
      };
      this.pendingCallbacks.set(requestId, callback);

      const text: string = [
        `🛡️ *ClawGuard — FTP/FTPS Lease Approval*`,
        ``,
        `🔹 Service: *${sanitizeForTelegram(service)}*`,
        `🔹 Lease: \`${sanitizeForTelegram(path)}\``,
        ...metaLines(meta),
        `🔹 Agent IP: \`${sanitizeForTelegram(agentIp)}\``,
        `🔹 Time: ${new Date().toLocaleString('it-IT', { timeZone: 'Europe/Rome' })}`,
        `🔹 Request ID: \`${requestId}\``,
        ``,
        `Choose read-only or read/write access for this one time-bounded FTP gateway lease.`,
      ].join('\n');
      this.pendingTexts.set(requestId, text);

      (async () => {
        const sent = await this.safeSendMessage(this.config.chatId, text, this.sendOptions({
          reply_markup: buildFtpSessionApprovalKeyboard(requestId),
        }));
        if (!sent) {
          this.clearPendingRequest(requestId);
          resolve({ approved: false, approvedBy: 'telegram_error' });
          return;
        }
        console.log(`📤 Telegram FTP approval request sent: requestId=${requestId} service=${service}`);
      })().catch((err) => {
        console.error(`❌ Telegram requestFtpSessionApproval error: ${err instanceof Error ? err.stack || err.message : err}`);
        this.clearPendingRequest(requestId);
        resolve({ approved: false, approvedBy: 'telegram_error' });
      });
    });
  }

  /**
   * Emit an info-only notification for a call that was auto-approved
   * (by policy or an existing approval). Gated per-chat by /showlog.
   */
  notifyAutoApproved(
    service: string,
    method: string,
    path: string,
    agentIp: string,
    reason: string,
    meta?: RequestMeta,
    approvalInfo?: RequestApprovalInfo,
    options?: { silent?: boolean },
  ): void {
    const chatIds = this.audit.getShowlogEnabledChatIds().filter(chatId => this.isConfiguredChat(chatId));
    if (chatIds.length === 0) return;

    const text = [
      `ℹ️ *ClawGuard — Auto-approved call*`,
      ``,
      `🔹 Service: *${sanitizeForTelegram(service)}*`,
      `🔹 Method: \`${sanitizeForTelegram(method)}\``,
      `🔹 Path: \`${sanitizeForTelegram(path)}\``,
      ...approvalInfoLines(approvalInfo),
      ...metaLines(meta),
      `🔹 Agent IP: \`${sanitizeForTelegram(agentIp)}\``,
      `🔹 Time: ${new Date().toLocaleString('it-IT', { timeZone: 'Europe/Rome' })}`,
      `🔹 Auto-approve: _${sanitizeForTelegram(reason)}_`,
    ].join('\n');

    for (const chatId of chatIds) {
      // fire-and-forget; errors surface via safeSendMessage logging
      this.safeSendMessage(chatId, text, this.sendOptions({ disable_notification: options?.silent === true }));
    }
  }

  /**
   * Info-only notification for an SSH session admitted by a temporary
   * /allow grant. The exact command is included (HTML, never truncated).
   */
  notifySshAutoApproved(
    service: string,
    path: string,
    agentIp: string,
    reason: string,
    meta?: RequestMeta,
    command?: SshCommandSummary,
    options?: { silent?: boolean },
  ): void {
    const chatIds = this.audit.getShowlogEnabledChatIds().filter(chatId => this.isConfiguredChat(chatId));
    if (chatIds.length === 0) return;

    const text = [
      `ℹ️ <b>ClawGuard — Auto-approved SSH ${command ? 'command' : 'shell'}</b>`,
      ``,
      `🔹 Service: <b>${escapeTelegramHtml(service)}</b>`,
      `🔹 Session: <code>${escapeTelegramHtml(path)}</code>`,
      ...htmlMetaLines(meta),
      ...(command ? [`💻 Command:`, `<pre>${escapeTelegramHtml(command.command)}</pre>`] : []),
      ...(command && command.secretNames.length > 0
        ? [`🔑 Secrets injected: ${command.secretNames.map((name) => `<code>${escapeTelegramHtml(name)}</code>`).join(', ')}`]
        : []),
      `🔹 Agent IP: <code>${escapeTelegramHtml(agentIp)}</code>`,
      `🔹 Time: ${escapeTelegramHtml(new Date().toLocaleString('it-IT', { timeZone: 'Europe/Rome' }))}`,
      `🔹 Auto-approve: <i>${escapeTelegramHtml(reason)}</i>`,
    ].join('\n');
    if (text.length > TELEGRAM_MAX_MESSAGE_LENGTH) {
      console.error(`❌ SSH auto-approval notice too long for Telegram (service: ${service})`);
      return;
    }

    for (const chatId of chatIds) {
      this.safeSendMessage(chatId, text, this.sendOptions({
        parse_mode: 'HTML',
        disable_notification: options?.silent === true,
      }));
    }
  }

  // ─── Safe send (with error handling) ──────────────────────

  private async safeSendMessage(
    chatId: string,
    text: string,
    options?: SendMessageOptions
  ): Promise<Message | null> {
    try {
      return await this.bot.sendMessage(chatId, text, options);
    } catch (err) {
      console.error(`❌ Telegram send error: ${err instanceof Error ? err.message : err}`);
      return null;
    }
  }

  // ─── Info notifications ─────────────────────────────────────

  async notifyDiscoveryBlocked(hostname: string, clientIp: string): Promise<void> {
    if (!this.isConfiguredChatPaired()) return;

    const text = [
      `🔍 *Discovery: new host blocked*`,
      ``,
      `Host: \`${hostname}\``,
      `Agent IP: \`${clientIp}\``,
      `Time: ${new Date().toLocaleString('it-IT', { timeZone: 'Europe/Rome' })}`,
      ``,
      `Add to services config or set \`discoveryPolicy: silent_allow\``,
    ].join('\n');

    await this.safeSendMessage(this.config.chatId, text, { parse_mode: 'Markdown' });
  }

  // ─── Lifecycle ─────────────────────────────────────────────

  async stop(): Promise<void> {
    this.serviceMenu.clear();
    this.failPendingApprovals('shutdown');
    await this.pollingRecovery.stop();
  }
}
