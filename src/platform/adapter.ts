// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The boundary between the decision logic (pure, portable, unit-tested) and
// the operating system. Everything that touches the clipboard, the process
// list, notifications or the sign-in launcher goes through this interface.
//
// Windows is implemented (src/platform/windows). macOS (pbpaste, osascript)
// and Linux (wl-paste or xclip, notify-send, /proc) are on the roadmap; they
// need to provide exactly this and nothing else.

/** What the clipboard holds right now, as reported by the platform. */
export interface ClipboardEvent {
  /** Counter kept by the adapter; used to replace "the text you just told me about" and nothing newer. */
  seq: number;
  /**
   * `text`: plain text is present and was read.
   * `private`: the application that copied it asked not to be recorded or
   *   monitored (password managers). The adapter did not read the text.
   * `none`: no text.
   */
  kind: 'text' | 'private' | 'none';
  /** Names of the data formats on the clipboard (names only, never their content). */
  formats: readonly string[];
  /** Value of the "may be kept in clipboard history" marker: false means "no", null means the marker is absent. */
  historyAllowed: boolean | null;
  /** Value of the "may be synced to other devices" marker. */
  cloudAllowed: boolean | null;
  /** The text. Null unless `kind` is `text`. */
  text: string | null;
  /** Length of the full text in UTF-16 units (it may have been cut; see `truncated`). */
  chars: number;
  truncated: boolean;
}

export interface SetClipboardOptions {
  /** Mark the text as "do not record or monitor", so clipboard history and other watchers skip it. */
  markPrivate: boolean;
  /** Only replace if the clipboard still holds the text reported as this event number. */
  ifSeq?: number | undefined;
}

export interface SetClipboardResult {
  /** False when the clipboard had already changed and was left alone. */
  replaced: boolean;
}

export type NotifyStyle = 'toast' | 'window' | 'both';

export interface NotifyRequest {
  /** Short id; a new alert with the same tag replaces the previous one. Lowercase letters, digits, hyphens. */
  tag: string;
  style: NotifyStyle;
  title: string;
  /** Main sentence(s) of the notification. */
  body: string;
  /** Optional extra line for the notification. */
  more: string;
  /** Full explanation for the alert window. */
  long: string;
  /** Label of the button that closes the alert window. */
  closeLabel: string;
  rightToLeft: boolean;
}

export interface NotifyResult {
  /** True when a notification was accepted by the system or a window was opened. */
  delivered: boolean;
  /** How the person was told. `none` means nothing could be shown. */
  method: 'toast' | 'window' | 'both' | 'none';
  /** True when the notification service refused (turned off) and a window was used instead. */
  fellBack: boolean;
}

export interface ProcessRecord {
  pid: number;
  parentPid: number;
  /** Executable file name, for example `chrome.exe`. */
  name: string;
  /** Full path of the executable, when the system allowed reading it. */
  path: string | null;
  /** Full command line, when the system allowed reading it. */
  commandLine: string | null;
  /** Start time in milliseconds since 1970 (UTC), when known. */
  createdMs: number | null;
}

/** A browser process that was not there at the previous look, with the programs that started it. */
export interface BrowserProcessEvent {
  process: ProcessRecord;
  /** Parent, grandparent, great-grandparent (nearest first). Empty when the parent is gone or is a browser process itself. */
  ancestors: readonly ProcessRecord[];
}

export interface WatchOptions {
  clipboard: boolean;
  clipboardIntervalMs: number;
  browsers: boolean;
  browserIntervalMs: number;
  /** Process names to watch, without extension (for example `chrome`, `msedge`). */
  browserProcessNames: readonly string[];
}

export type AdapterState =
  | { state: 'starting' }
  | { state: 'running' }
  /** The helper stopped; it will be started again after `retryInMs`. */
  | { state: 'restarting'; retryInMs: number; restarts: number }
  /** The helper cannot be used; `reason` says why. It is retried after `retryInMs`. */
  | { state: 'blocked'; reason: 'integrity' | 'restricted' | 'incompatible'; retryInMs: number }
  | { state: 'stopped' };

export interface AdapterHandlers {
  onClipboard(event: ClipboardEvent): void;
  onBrowserProcesses(events: readonly BrowserProcessEvent[]): void;
  onState(state: AdapterState): void;
}

export interface StartupSpec {
  /** Program the shortcut starts. */
  target: string;
  /** Its arguments, already quoted. */
  args: string;
  workingDirectory: string;
  description: string;
}

export interface StartupStatus {
  installed: boolean;
  /** Where the launcher is (or would be). */
  location: string;
  target: string | null;
  args: string | null;
}

export interface AdapterHealth {
  uptimeMs: number;
  cpuMs: number;
  memoryMb: number;
  clipboardErrors: number;
  processErrors: number;
}

export interface PlatformAdapter {
  /** `win32`, `darwin`, `linux`. */
  readonly platform: string;
  /** Start the platform side. Resolves when it is ready or rejects when it cannot start at all. */
  start(handlers: AdapterHandlers): Promise<void>;
  /** Choose what is watched. Remembered and applied again after a restart of the platform side. */
  watch(options: WatchOptions): Promise<void>;
  /** Read the clipboard once. Private content is reported as `private` without its text. */
  readClipboard(): Promise<ClipboardEvent>;
  setClipboardText(text: string, options: SetClipboardOptions): Promise<SetClipboardResult>;
  notify(request: NotifyRequest): Promise<NotifyResult>;
  health(): Promise<AdapterHealth>;
  /** The sign-in launcher. `directory` overrides the system's Startup folder (tests). */
  startupStatus(directory?: string): Promise<StartupStatus>;
  installStartup(spec: StartupSpec, directory?: string): Promise<StartupStatus>;
  uninstallStartup(directory?: string): Promise<{ removed: boolean; location: string }>;
  /** Remove what notifications needed (on Windows: the per-user application identity). */
  removeNotificationIdentity(): Promise<void>;
  /** Stop the platform side and wait until its process is gone. */
  stop(): Promise<void>;
}

/** Thrown by adapter calls that cannot be carried out. `code` is a short machine-readable reason. */
export class AdapterError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.name = 'AdapterError';
    this.code = code;
  }
}
