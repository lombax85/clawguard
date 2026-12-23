/** Telegram rejects messages longer than this many characters. */
export const TELEGRAM_MAX_MESSAGE_LENGTH = 4096;

/**
 * Budget for the client-supplied parts (command + reason, after escaping) of
 * an SSH approval message, leaving room for the fixed lines around them.
 */
export const SSH_APPROVAL_VARIABLE_BUDGET = 3400;

/**
 * Escape text for Telegram's HTML parse mode. Unlike the legacy Markdown
 * sanitizer, this keeps every character visible, which is required when the
 * approver must see the exact command that will run.
 */
export function escapeTelegramHtml(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
