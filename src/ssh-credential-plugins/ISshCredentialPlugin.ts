/** Credentials an SSH credential plugin may supply to the lease manager. */
export interface SshCredentials {
  readonly username: string;
  readonly privateKey: string | Buffer;
  /**
   * Optional named values that an approved exec command may reference as
   * `{{secret:NAME}}`. They are injected by the gateway after approval and
   * are never shown to the agent or in Telegram.
   */
  readonly commandSecrets?: Readonly<Record<string, string>>;
}

/** Non-target context supplied when credentials are requested. */
export interface SshCredentialContext {
  readonly serviceName: string;
  /** Aborted when broker shutdown or the credential retrieval deadline occurs. */
  readonly signal?: AbortSignal;
}

/**
 * SSH credential plugins are deliberately separate from HTTP auth plugins.
 * Host, port, host keys, and other target data are not part of this contract.
 */
export interface ISshCredentialPlugin {
  readonly name: string;

  /** Called once before the plugin is registered for a service. */
  init?(dataDir: string, config: Record<string, unknown>): Promise<void>;

  /**
   * Return only the upstream username, private key and optional command secrets. Plugins should honor
   * ctx.signal and return a disposable Buffer copy when practical.
   */
  getCredentials(ctx: SshCredentialContext): Promise<SshCredentials>;
}
