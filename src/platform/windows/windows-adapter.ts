// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The Windows platform adapter: every clipboard read, clipboard write,
// notification, process listing and shortcut goes through the PowerShell
// helper (helper/safetycatch-helper.ps1). This file only translates between the
// adapter interface and the helper's line protocol.

import { spawn } from 'node:child_process';
import path from 'node:path';

import { DEFAULT_BACKOFF, type BackoffPolicy } from '../../core/backoff.ts';
import { helperDir } from '../../paths.ts';
import { CLIPBOARD_TEXT_CAP, HELPER_PROTOCOL, PRODUCT } from '../../product.ts';
import {
  AdapterError,
  type AdapterHandlers,
  type AdapterHealth,
  type ClipboardEvent,
  type NotifyRequest,
  type NotifyResult,
  type PlatformAdapter,
  type SetClipboardOptions,
  type SetClipboardResult,
  type StartupSpec,
  type StartupStatus,
  type WatchOptions,
} from '../adapter.ts';
import { DEFAULT_TIMING, HelperClient, type ChildLike, type HelperClientOptions, type Timers } from './helper-client.ts';
import { verifyHelperFile } from './integrity.ts';
import { decodeText, encodeText, parseClipboard } from './protocol.ts';
import { helperArgs, powershellPath } from './startup.ts';

export const HELPER_SCRIPT = 'safetycatch-helper.ps1';
export const LAUNCHER_SCRIPT = 'safetycatch-launch.ps1';

export interface WindowsAdapterOptions {
  /** Folder that holds the helper scripts. Default: next to the program. */
  helperDirectory?: string;
  env?: Readonly<Record<string, string | undefined>>;
  /** Application identity for notifications. Default: the product's. */
  appId?: string;
  appName?: string;
  backoff?: BackoffPolicy;
  timing?: Partial<typeof DEFAULT_TIMING>;
  /** Receives what the helper writes to its error stream (diagnostics; never clipboard content). */
  onDiagnostics?: (text: string) => void;
  /** Replace the process start (tests). */
  spawnHelper?: () => ChildLike;
  /** Replace the file check (tests). */
  verify?: () => Promise<void>;
}

const realTimers: Timers = {
  set: (callback, ms) => {
    const handle = setTimeout(callback, ms);
    return handle;
  },
  clear: (handle) => clearTimeout(handle as NodeJS.Timeout | undefined),
};

/** Start the real helper with PowerShell: no shell in between, no profile, script given by file. */
export function spawnPowerShellHelper(executable: string, scriptPath: string, onDiagnostics?: (text: string) => void): ChildLike {
  const child = spawn(executable, helperArgs(scriptPath), { shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  let exited = false;
  const exitListeners: Array<(code: number | null) => void> = [];
  const finish = (code: number | null): void => {
    if (exited) return;
    exited = true;
    for (const listener of exitListeners) listener(code);
  };
  child.once('exit', (code) => finish(code));
  child.once('error', () => finish(null));
  // Writing to a helper that has just died must not crash the service.
  child.stdin.on('error', () => undefined);
  child.stderr.on('data', (chunk: Buffer) => onDiagnostics?.(chunk.toString('utf8').slice(0, 2_000)));
  return {
    get pid() {
      return child.pid;
    },
    write: (data) => {
      if (exited || child.stdin.destroyed) throw new Error('helper input is closed');
      child.stdin.write(data, 'utf8');
    },
    endInput: () => child.stdin.end(),
    kill: () => {
      child.kill();
    },
    onData: (listener) => {
      child.stdout.on('data', (chunk: Buffer) => listener(chunk));
    },
    onExit: (listener) => {
      if (exited) listener(null);
      else exitListeners.push(listener);
    },
  };
}

const cut = (text: string, max: number): string => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

export class WindowsAdapter implements PlatformAdapter {
  readonly platform = 'win32';
  #client: HelperClient;
  #handlers: AdapterHandlers | null = null;
  #watch: WatchOptions | null = null;
  #appId: string;
  #appName: string;
  #exitHook: (() => void) | null = null;

  constructor(options: WindowsAdapterOptions = {}) {
    const env = options.env ?? process.env;
    const directory = options.helperDirectory ?? helperDir();
    const script = path.join(directory, HELPER_SCRIPT);
    this.#appId = options.appId ?? PRODUCT.appId;
    this.#appName = options.appName ?? PRODUCT.shortName;
    const clientOptions: HelperClientOptions = {
      spawn: options.spawnHelper ?? (() => spawnPowerShellHelper(powershellPath(env), script, options.onDiagnostics)),
      verify: options.verify ?? (() => verifyHelperFile(directory, HELPER_SCRIPT)),
      timers: realTimers,
      now: () => Date.now(),
      backoff: options.backoff ?? DEFAULT_BACKOFF,
      protocol: HELPER_PROTOCOL,
      ...DEFAULT_TIMING,
      ...options.timing,
      onEvent: (message) => {
        if (message.type === 'clipboard') this.#handlers?.onClipboard(message.event);
        else this.#handlers?.onBrowserProcesses(message.events);
      },
      onState: (state) => this.#handlers?.onState(state),
      onReady: () => {
        if (this.#watch) void this.#sendWatch(this.#watch).catch(() => undefined);
      },
    };
    this.#client = new HelperClient(clientOptions);
  }

  /** Process id of the helper, when it is running (used by tests to check that no orphan is left). */
  get helperPid(): number | undefined {
    return this.#client.pid;
  }

  get restarts(): number {
    return this.#client.restarts;
  }

  async start(handlers: AdapterHandlers): Promise<void> {
    this.#handlers = handlers;
    if (!this.#exitHook) {
      // Last line of defence: if this process exits without stop(), take the
      // helper with it. (The helper also exits by itself when its input closes.)
      this.#exitHook = () => this.#client.killNow();
      process.once('exit', this.#exitHook);
    }
    await this.#client.start();
  }

  async watch(options: WatchOptions): Promise<void> {
    this.#watch = options;
    if (this.#client.state === 'running') await this.#sendWatch(options);
  }

  async #sendWatch(options: WatchOptions): Promise<void> {
    await this.#client.request('watch', {
      clip: options.clipboard,
      clipMs: Math.round(options.clipboardIntervalMs),
      procs: options.browsers,
      procMs: Math.round(options.browserIntervalMs),
      names: [...options.browserProcessNames],
    });
  }

  async readClipboard(): Promise<ClipboardEvent> {
    const fields = await this.#client.request('read-clip');
    const event = parseClipboard(fields);
    if (!event) throw new AdapterError('bad-reply');
    return event;
  }

  async setClipboardText(text: string, options: SetClipboardOptions): Promise<SetClipboardResult> {
    if (text.length === 0 || text.length > CLIPBOARD_TEXT_CAP) throw new AdapterError('bad-text');
    const payload: Record<string, unknown> = { text: encodeText(text), private: options.markPrivate };
    if (options.ifSeq !== undefined) payload['ifN'] = options.ifSeq;
    const fields = await this.#client.request('set-clip', payload);
    return { replaced: fields['replaced'] === true };
  }

  async notify(request: NotifyRequest): Promise<NotifyResult> {
    if (!/^[a-z0-9-]{1,32}$/.test(request.tag)) throw new AdapterError('bad-tag');
    const fields = await this.#client.request(
      'notify',
      {
        appId: this.#appId,
        appName: encodeText(cut(this.#appName, 64)),
        tag: request.tag,
        style: request.style,
        title: encodeText(cut(request.title, 200)),
        body: encodeText(cut(request.body, 600)),
        more: encodeText(cut(request.more, 400)),
        long: encodeText(cut(request.long, 4000)),
        close: encodeText(cut(request.closeLabel, 60)),
        rtl: request.rightToLeft,
        fallback: true,
      },
      20_000,
    );
    const toast = fields['toast'] === 'shown';
    const window = fields['window'] === true;
    return {
      delivered: toast || window,
      method: toast && window ? 'both' : toast ? 'toast' : window ? 'window' : 'none',
      fellBack: request.style === 'toast' && !toast && window,
    };
  }

  async health(): Promise<AdapterHealth> {
    const f = await this.#client.request('ping');
    const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
    return { uptimeMs: num(f['up']), cpuMs: num(f['cpu']), memoryMb: num(f['mem']), clipboardErrors: num(f['clipErrors']), processErrors: num(f['procErrors']) };
  }

  #startupPayload(directory: string | undefined): Record<string, unknown> {
    const payload: Record<string, unknown> = { name: PRODUCT.startupName };
    if (directory !== undefined) payload['dir'] = encodeText(directory);
    return payload;
  }

  #startupReply(fields: Readonly<Record<string, unknown>>): StartupStatus {
    const location = decodeText(fields['link'], 2048);
    if (location === undefined) throw new AdapterError('bad-reply');
    return {
      installed: fields['installed'] === true,
      location,
      target: fields['target'] === null ? null : (decodeText(fields['target'], 2048) ?? null),
      args: fields['args'] === null ? null : (decodeText(fields['args'], 8192) ?? null),
    };
  }

  async startupStatus(directory?: string): Promise<StartupStatus> {
    return this.#startupReply(await this.#client.request('startup', { ...this.#startupPayload(directory), action: 'status' }));
  }

  async installStartup(spec: StartupSpec, directory?: string): Promise<StartupStatus> {
    return this.#startupReply(
      await this.#client.request('startup', {
        ...this.#startupPayload(directory),
        action: 'install',
        target: encodeText(spec.target),
        args: encodeText(spec.args),
        workdir: encodeText(spec.workingDirectory),
        desc: encodeText(cut(spec.description, 200)),
      }),
    );
  }

  async uninstallStartup(directory?: string): Promise<{ removed: boolean; location: string }> {
    const fields = await this.#client.request('startup', { ...this.#startupPayload(directory), action: 'remove' });
    return { removed: fields['removed'] === true, location: decodeText(fields['link'], 2048) ?? '' };
  }

  async removeNotificationIdentity(): Promise<void> {
    const pause = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
    if (await this.notificationIdentityRegistered()) {
      await this.#client.request('appid', { appId: this.#appId, action: 'clear' }, 20_000).catch(() => undefined);
      // Windows writes its own settings entry for the app back for a moment
      // after notifications were cleared; give it time to settle first.
      await pause(1_500);
    }
    await this.#client.request('appid', { appId: this.#appId, action: 'remove' });
    await pause(1_500);
    await this.#client.request('appid', { appId: this.#appId, action: 'remove' });
  }

  // ---- Windows-only extras (used by the smoke run and the manual tests) ----

  /** True when the per-user application identity for notifications exists in the registry. */
  async notificationIdentityRegistered(): Promise<boolean> {
    const fields = await this.#client.request('appid', { appId: this.#appId, action: 'status' });
    return fields['registered'] === true;
  }

  /** How many of our notifications are in the Windows notification centre right now. */
  async notificationCount(): Promise<number> {
    const fields = await this.#client.request('appid', { appId: this.#appId, action: 'toasts' }, 20_000);
    const count = fields['count'];
    return typeof count === 'number' && Number.isInteger(count) && count >= 0 ? count : 0;
  }

  /** Remove our notifications from the Windows notification centre. */
  async clearNotifications(): Promise<void> {
    await this.#client.request('appid', { appId: this.#appId, action: 'clear' }, 20_000);
  }

  /** Close any alert windows that are open. */
  async closeAlertWindows(): Promise<void> {
    await this.#client.request('close-windows');
  }

  /** Empty the clipboard (the smoke run uses this to leave an empty clipboard as it found it). */
  async clearClipboard(): Promise<void> {
    await this.#client.request('clear-clip');
  }

  async stop(): Promise<void> {
    await this.#client.stop();
    if (this.#exitHook) {
      process.removeListener('exit', this.#exitHook);
      this.#exitHook = null;
    }
  }
}

/** The adapter for the system this program runs on, or null when the system is not supported yet. */
export function createPlatformAdapter(platform: string = process.platform, options: WindowsAdapterOptions = {}): PlatformAdapter | null {
  return platform === 'win32' ? new WindowsAdapter(options) : null;
}
