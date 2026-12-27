import { createHash, randomBytes } from 'crypto';

/**
 * SSH exec commands are shown verbatim to the human approver, so they are
 * deliberately restricted to what can be displayed without ambiguity:
 * printable ASCII only (no control, invisible, bidi or homoglyph characters)
 * and a bounded length that is never truncated in the approval message.
 */
export const MAX_SSH_COMMAND_LENGTH = 2048;
export const SECRET_PLACEHOLDER_NAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
export const MAX_COMMAND_SECRETS = 32;
export const MAX_COMMAND_SECRET_BYTES = 4096;

const PLACEHOLDER = /\{\{secret:([A-Za-z0-9_-]{1,64})\}\}/y;
// Anything that looks like an attempt at a secret placeholder but does not
// match the strict syntax is rejected instead of being sent literally.
const PLACEHOLDER_LIKE = /\{\{\s*secret\b/iy;

export class SshCommandError extends Error {}

export type PlaceholderContext = 'unquoted' | 'double';

export interface SecretPlaceholder {
  readonly name: string;
  readonly start: number;
  readonly end: number;
  readonly context: PlaceholderContext;
}

export interface SshCommandSummary {
  readonly command: string;
  readonly sha256: string;
  readonly secretNames: string[];
}

export function sshCommandSha256(command: string): string {
  return createHash('sha256').update(command, 'utf8').digest('hex');
}

/** Validate the displayable shape of an exec command (throws SshCommandError). */
export function validateSshCommandShape(command: unknown): string {
  if (typeof command !== 'string' || command.trim().length === 0) {
    throw new SshCommandError('missing remote command');
  }
  if (command.length > MAX_SSH_COMMAND_LENGTH) {
    throw new SshCommandError(`remote command must be at most ${MAX_SSH_COMMAND_LENGTH} characters`);
  }
  if (!/^[\x20-\x7e]+$/.test(command)) {
    throw new SshCommandError('remote command must contain printable ASCII characters only (no control, invisible or non-ASCII characters)');
  }
  return command;
}

/**
 * Locate `{{secret:NAME}}` placeholders and the POSIX-shell quoting context
 * each one appears in. Placeholders inside single quotes (or bash `$'...'`)
 * would never be expanded by the remote shell, so they are rejected.
 */
export function findSecretPlaceholders(command: string): SecretPlaceholder[] {
  type Frame =
    | { kind: 'code'; closer: ')' | '`' | null; depth: number }
    | { kind: 'single' | 'double' | 'ansi' };
  // Command substitutions ($(...) and `...`) open a fresh unquoted context,
  // also when they appear inside double quotes.
  const stack: Frame[] = [{ kind: 'code', closer: null, depth: 0 }];
  const found: SecretPlaceholder[] = [];
  let i = 0;
  while (i < command.length) {
    const frame = stack[stack.length - 1];
    const ch = command[i];

    if (ch === '{') {
      PLACEHOLDER.lastIndex = i;
      const match = PLACEHOLDER.exec(command);
      if (match) {
        if (frame.kind === 'single' || frame.kind === 'ansi') {
          throw new SshCommandError('secret placeholders must not be inside single quotes; use "{{secret:NAME}}" or leave them unquoted');
        }
        found.push({
          name: match[1],
          start: i,
          end: i + match[0].length,
          context: frame.kind === 'double' ? 'double' : 'unquoted',
        });
        i += match[0].length;
        continue;
      }
      PLACEHOLDER_LIKE.lastIndex = i;
      if (PLACEHOLDER_LIKE.test(command)) {
        throw new SshCommandError('malformed secret placeholder; use {{secret:NAME}} with NAME made of letters, digits, "_" or "-"');
      }
    }

    const next = command[i + 1];
    if (frame.kind === 'code') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '\'') stack.push({ kind: 'single' });
      else if (ch === '"') stack.push({ kind: 'double' });
      else if (ch === '$' && next === '\'') { stack.push({ kind: 'ansi' }); i += 2; continue; }
      else if (ch === '$' && next === '(') { stack.push({ kind: 'code', closer: ')', depth: 0 }); i += 2; continue; }
      else if (ch === '(') frame.depth += 1;
      else if (ch === ')') {
        if (frame.depth > 0) frame.depth -= 1;
        else if (frame.closer === ')') stack.pop();
      } else if (ch === '`') {
        if (frame.closer === '`') stack.pop();
        else stack.push({ kind: 'code', closer: '`', depth: 0 });
      }
    } else if (frame.kind === 'double') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '"') stack.pop();
      else if (ch === '$' && next === '(') { stack.push({ kind: 'code', closer: ')', depth: 0 }); i += 2; continue; }
      else if (ch === '`') stack.push({ kind: 'code', closer: '`', depth: 0 });
    } else if (frame.kind === 'single') {
      if (ch === '\'') stack.pop();
    } else {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '\'') stack.pop();
    }
    i += 1;
  }
  return found;
}

export function uniqueSecretNames(placeholders: SecretPlaceholder[]): string[] {
  return [...new Set(placeholders.map((item) => item.name))];
}

/** Allowed secret-value prefixes: a ClawGuard placeholder or a server-side variable. */
const SENTINEL = '\u0001';
function isIndirectValue(value: string): boolean {
  return /^["']?(\u0001|\$)/.test(value);
}

interface SecretPattern {
  readonly label: string;
  readonly pattern: RegExp;
  /** When set, only commands matching this guard are inspected. */
  readonly guard?: RegExp;
  /** Index of the capture group holding the value; absent = always a finding. */
  readonly valueGroup?: number;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    label: 'private key material',
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  },
  {
    label: 'credential assignment',
    pattern: /(?:^|[\s;&|("'])-{0,2}[A-Za-z0-9_.-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z0-9_.-]*=(\S+)/gi,
    valueGroup: 1,
  },
  {
    label: 'credential option',
    pattern: /(?:^|\s)--?(?:password|passwd|passphrase|token|secret|api[_-]?key)\s+(\S+)/gi,
    valueGroup: 1,
  },
  {
    label: 'MySQL inline password',
    guard: /\b(?:mysql|mariadb|mysqldump|mysqladmin|mysqlimport)\b/,
    pattern: /(?:^|\s)-p(\S+)/g,
    valueGroup: 1,
  },
  {
    label: 'Authorization header',
    pattern: /authorization:\s*(?:(?:bearer|basic|token|digest)\s+)?([^\s"']+)/gi,
    valueGroup: 1,
  },
  {
    label: 'bearer token',
    pattern: /\bbearer\s+([A-Za-z0-9._~+/=-]{16,})/gi,
    valueGroup: 1,
  },
  {
    label: 'credentials in URL',
    pattern: /[a-z][a-z0-9+.-]*:\/\/[^\s/:@"']+:([^\s/@"']+)@/gi,
    valueGroup: 1,
  },
  {
    label: 'user:password option',
    pattern: /(?:^|\s)(?:-u|--user)\s+["']?[^\s:"']+:([^\s"']+)/g,
    valueGroup: 1,
  },
  {
    label: 'known token format',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[abposr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)/,
  },
];

/**
 * Best-effort detection of secrets written literally into a command.
 * Returns a short label for the first finding, or undefined.
 * Placeholders and `$VARIABLE` references are not findings.
 */
export function detectLiteralSecret(command: string, placeholders: SecretPlaceholder[]): string | undefined {
  let masked = '';
  let cursor = 0;
  for (const item of placeholders) {
    masked += command.slice(cursor, item.start) + SENTINEL;
    cursor = item.end;
  }
  masked += command.slice(cursor);

  for (const rule of SECRET_PATTERNS) {
    if (rule.guard && !rule.guard.test(masked)) continue;
    if (rule.valueGroup === undefined) {
      if (rule.pattern.test(masked)) return rule.label;
      continue;
    }
    rule.pattern.lastIndex = 0;
    for (const match of masked.matchAll(rule.pattern)) {
      const value = match[rule.valueGroup];
      if (value && !isIndirectValue(value)) return rule.label;
    }
  }
  return undefined;
}

/** Full pre-approval analysis of an exec command. */
export function analyzeSshCommand(command: unknown): { summary: SshCommandSummary; placeholders: SecretPlaceholder[] } {
  const valid = validateSshCommandShape(command);
  const placeholders = findSecretPlaceholders(valid);
  const finding = detectLiteralSecret(valid, placeholders);
  if (finding) {
    throw new SshCommandError(
      `remote command appears to contain a literal secret (${finding}); store it in ClawGuard and use {{secret:NAME}}, or keep it on the server`
    );
  }
  return {
    summary: {
      command: valid,
      sha256: sshCommandSha256(valid),
      secretNames: uniqueSecretNames(placeholders),
    },
    placeholders,
  };
}

/** POSIX single-quote a literal value. */
export function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function validateCommandSecretValue(value: unknown): value is string {
  return typeof value === 'string'
    && value.length > 0
    && Buffer.byteLength(value, 'utf8') <= MAX_COMMAND_SECRET_BYTES
    && !/[\u0000-\u001f\u007f]/.test(value);
}

/**
 * Validate a `{ NAME: value }` command-secret map. Returns a frozen,
 * prototype-free copy, or undefined when the shape or any entry is invalid.
 */
export function parseCommandSecrets(value: unknown): Readonly<Record<string, string>> | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
    return undefined;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length > MAX_COMMAND_SECRETS) return undefined;
  const result: Record<string, string> = Object.create(null);
  for (const [name, item] of entries) {
    if (!SECRET_PLACEHOLDER_NAME_PATTERN.test(name) || !validateCommandSecretValue(item)) return undefined;
    result[name] = item;
  }
  return Object.freeze(result);
}

/**
 * Build the command actually sent to the upstream shell. Secret values never
 * replace text in the approved command: each value is assigned once, at the
 * top level and single-quoted, to a shell variable with an unguessable name,
 * and the placeholder becomes a reference to that variable. Variable
 * expansion results are never re-parsed as shell syntax, so a secret value
 * cannot inject commands regardless of where the placeholder appears.
 */
export function buildRemoteCommand(
  command: string,
  placeholders: SecretPlaceholder[],
  secrets: Readonly<Record<string, string>>,
  randomSuffix: string = randomBytes(8).toString('hex')
): string {
  if (placeholders.length === 0) return command;
  if (!/^[a-f0-9]{8,64}$/.test(randomSuffix)) throw new Error('invalid variable suffix');

  const variables = new Map<string, string>();
  for (const name of uniqueSecretNames(placeholders)) {
    const value = secrets[name];
    if (!Object.hasOwn(secrets, name) || !validateCommandSecretValue(value)) {
      throw new SshCommandError(`unknown or invalid command secret: ${name}`);
    }
    variables.set(name, `_cg_${randomSuffix}_${variables.size + 1}`);
  }

  const assignments = [...variables.entries()]
    .map(([name, variable]) => `${variable}=${shellSingleQuote(secrets[name])};`)
    .join(' ');

  let body = '';
  let cursor = 0;
  for (const item of placeholders) {
    const variable = variables.get(item.name)!;
    body += command.slice(cursor, item.start);
    body += item.context === 'double' ? `\${${variable}}` : `"\${${variable}}"`;
    cursor = item.end;
  }
  body += command.slice(cursor);
  return `${assignments} ${body}`;
}
