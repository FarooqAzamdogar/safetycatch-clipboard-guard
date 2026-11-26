// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The running guard: wires the platform adapter to the clipboard guard and
// the browser watcher, keeps the status file fresh, picks up changed
// settings, and answers requests from the command line (stop, restore).

import { isAtLeast, type RiskLevel, type Verdict } from 'actionguard-engine';

import type { Config } from './config.ts';
import { BrowserWatcher, type LaunchAlert, type ProfileInspector } from './core/browser-watcher.ts';
import { envInfoFrom, WATCHED_PROCESS_NAMES } from './core/browsers.ts';
import { cleanName } from './core/alert-log.ts';
import { ClipboardGuard, type GuardOutcome } from './core/clipboard-guard.ts';
import { resolveUiLocale, systemLocale, t, type MessageKey, type UiLocale } from './i18n/index.ts';
import { AdapterError, type AdapterState, type NotifyRequest, type NotifyResult, type PlatformAdapter } from './platform/adapter.ts';
import { PRODUCT } from './product.ts';
import type { StatusFile, Store } from './store.ts';

/** Starts a repeating task; returns the function that stops it. */
export type Every = (ms: number, task: () => void) => () => void;

export interface ServiceDeps {
  adapter: PlatformAdapter;
  store: Store;
  /** The engine's command analyzer. */
  analyze(text: string): Verdict;
  inspector: ProfileInspector;
  env: Readonly<Record<string, string | undefined>>;
  now(): number;
  /** Prints a status line (the foreground window). */
  print(line: string): void;
  every: Every;
  /** Language chosen on the command line; overrides the setting. */
  language?: UiLocale | undefined;
  pid: number;
}

export const HEARTBEAT_MS = 5_000;
export const CONTROL_POLL_MS = 1_000;

export type StartResult =
  | { started: true }
  /** Another guard is already running for this user. */
  | { started: false; runningPid: number }
  /** The helper must not or cannot be used (changed file, restricted PowerShell, wrong version). */
  | { started: false; blocked: string };

export class GuardService {
  #deps: ServiceDeps;
  #config: Config;
  #configStamp = '';
  #guard: ClipboardGuard;
  #watcher: BrowserWatcher;
  #helper: AdapterState['state'] = 'stopped';
  #helperRestarts = 0;
  #startedAt = 0;
  #stoppers: Array<() => void> = [];
  #running = false;
  #stopping: Promise<void> | null = null;
  #saidWindow = false;
  #clipErrors = 0;
  #clipFailedTicks = 0;
  #clipBusy = false;
  #resolveDone: () => void = () => undefined;
  /** Resolves when the guard has stopped. */
  readonly done: Promise<void>;

  constructor(deps: ServiceDeps) {
    this.#deps = deps;
    this.#config = deps.store.readConfig().config;
    this.done = new Promise<void>((resolve) => {
      this.#resolveDone = resolve;
    });
    const notify = (request: NotifyRequest): Promise<NotifyResult> => this.#notify(request);
    const log = deps.store.appendAlert.bind(deps.store);
    this.#guard = new ClipboardGuard({
      analyze: deps.analyze,
      setClipboardText: (text, options) => deps.adapter.setClipboardText(text, options),
      notify,
      log,
      now: deps.now,
      config: () => this.#config,
      locale: () => this.locale(),
      report: (outcome) => this.#reportClipboard(outcome),
    });
    this.#watcher = new BrowserWatcher({
      inspector: deps.inspector,
      rateCommand: (commandLine) => deps.analyze(commandLine).level,
      notify,
      log,
      now: deps.now,
      config: () => this.#config,
      locale: () => this.locale(),
      env: envInfoFrom(deps.env),
      report: (alert) => this.#reportBrowser(alert),
    });
  }

  get guard(): ClipboardGuard {
    return this.#guard;
  }

  get watcher(): BrowserWatcher {
    return this.#watcher;
  }

  /** Language for alerts and status lines. */
  locale(): UiLocale {
    if (this.#deps.language) return this.#deps.language;
    return this.#config.language === 'auto' ? systemLocale(this.#deps.env) : resolveUiLocale(this.#config.language);
  }

  #say(key: MessageKey, params?: Readonly<Record<string, string | number>>): void {
    this.#deps.print(t(this.locale(), key, params));
  }

  #modeWords(): { mode: string; browsers: string } {
    const locale = this.locale();
    const modeKey: MessageKey = this.#config.mode === 'neutralize' ? 'mode.neutralize' : this.#config.mode === 'warn' ? 'mode.warn' : 'mode.off';
    return { mode: t(locale, modeKey), browsers: t(locale, this.#config.browserWatch ? 'word.on' : 'word.off') };
  }

  /** Start watching. Returns the process id of the other guard when one is already running. */
  async start(): Promise<StartResult> {
    const { store, adapter, now } = this.#deps;
    store.ensure();
    const other = store.acquireLock(now());
    if (other !== null) return { started: false, runningPid: other };
    this.#running = true;
    this.#startedAt = now();
    store.purgeControl();
    const loaded = store.readConfig();
    this.#config = loaded.config;
    this.#configStamp = store.configStamp();
    if (loaded.problems.length > 0) this.#say('config.problems', { keys: loaded.problems.join(', ') });
    store.appendService(new Date(now()).toISOString(), 'start', `pid=${this.#deps.pid} version=${PRODUCT.version}`);

    try {
      await adapter.start({
        onClipboard: (event) => void this.#guard.handle(event),
        onBrowserProcesses: (events) => void this.#watcher.handle(events),
        onState: (state) => this.#onAdapterState(state),
      });
    } catch (error) {
      const code = error instanceof AdapterError ? error.code : 'error';
      if (code === 'integrity' || code === 'restricted' || code === 'incompatible') {
        // Not something that fixes itself in a second: stop and say so.
        this.#running = false;
        try {
          await adapter.stop();
        } catch {
          // Nothing was started.
        }
        store.appendService(new Date(now()).toISOString(), 'start-refused', code);
        store.releaseLock();
        this.#resolveDone();
        return { started: false, blocked: code };
      }
      // The helper stopped right away. The adapter keeps trying; the state
      // handler reports each attempt.
    }
    await this.#applyWatch();

    this.#say('svc.started', { name: PRODUCT.name, version: PRODUCT.version, ...this.#modeWords() });
    this.#writeStatus();
    this.#stoppers.push(this.#deps.every(HEARTBEAT_MS, () => void this.tick()));
    this.#stoppers.push(this.#deps.every(CONTROL_POLL_MS, () => void this.pollControl()));
    return { started: true };
  }

  async #applyWatch(): Promise<void> {
    try {
      await this.#deps.adapter.watch({
        clipboard: this.#config.mode !== 'off',
        clipboardIntervalMs: this.#config.clipboardIntervalMs,
        browsers: this.#config.browserWatch,
        browserIntervalMs: this.#config.browserIntervalMs,
        browserProcessNames: WATCHED_PROCESS_NAMES,
      });
    } catch {
      // Applied again when the helper is back (the adapter remembers it).
    }
  }

  /** Regular upkeep: forget an expired blocked text, notice changed settings, refresh the status file. */
  async tick(): Promise<void> {
    if (!this.#running) return;
    this.#guard.expire();
    await this.#checkClipboardHealth();
    // stop() may have run while the helper was being asked: do not write a
    // "running" status over the "stopped" one.
    if (!this.#running) return;
    const stamp = this.#deps.store.configStamp();
    if (stamp !== this.#configStamp) {
      this.#configStamp = stamp;
      this.#config = this.#deps.store.readConfig().config;
      await this.#applyWatch();
      if (!this.#running) return;
      this.#say('svc.config.reloaded', this.#modeWords());
    }
    this.#writeStatus();
  }

  /**
   * Notice when the clipboard cannot be read at all (another program is
   * holding it open). The guard cannot protect then, and must say so instead
   * of looking as if all were well.
   */
  async #checkClipboardHealth(): Promise<void> {
    if (this.#config.mode === 'off' || this.#helper !== 'running') return;
    let errors: number;
    try {
      errors = (await this.#deps.adapter.health()).clipboardErrors;
    } catch {
      return;
    }
    const failing = errors > this.#clipErrors;
    this.#clipErrors = errors;
    this.#clipFailedTicks = failing ? this.#clipFailedTicks + 1 : 0;
    if (this.#clipFailedTicks >= 2 && !this.#clipBusy) {
      this.#clipBusy = true;
      this.#deps.store.appendService(new Date(this.#deps.now()).toISOString(), 'clipboard-busy');
      this.#say('svc.clip.busy');
    } else if (!failing && this.#clipBusy) {
      this.#clipBusy = false;
      this.#deps.store.appendService(new Date(this.#deps.now()).toISOString(), 'clipboard-ok');
      this.#say('svc.clip.ok');
    }
  }

  /** Carry out requests left by the command line. */
  async pollControl(): Promise<void> {
    if (!this.#running) return;
    const { store, now } = this.#deps;
    for (const request of store.takeControlRequests(now())) {
      if (request.cmd === 'stop') {
        store.respondControl(request.id, { ok: true, code: 'stopping' });
        void this.stop();
        return;
      }
      const result = await this.#guard.restore();
      store.respondControl(request.id, { ok: result === 'restored', code: result });
      if (!this.#running) return;
      if (result === 'restored') this.#say('svc.clip.restored');
      this.#writeStatus();
    }
  }

  /** Stop watching, stop the helper, release the lock. Safe to call more than once. */
  stop(): Promise<void> {
    this.#stopping ??= this.#stop();
    return this.#stopping;
  }

  async #stop(): Promise<void> {
    if (!this.#running) {
      this.#resolveDone();
      return;
    }
    const { store, adapter, now } = this.#deps;
    this.#say('svc.stopping');
    this.#running = false;
    for (const stopTask of this.#stoppers.splice(0)) stopTask();
    this.#guard.forget();
    try {
      await adapter.stop();
    } catch {
      // The adapter kills the helper as a last resort; nothing else to do.
    }
    this.#helper = 'stopped';
    try {
      store.writeStatus(this.#status('stopped'));
    } catch {
      // Best effort.
    }
    store.appendService(new Date(now()).toISOString(), 'stop');
    store.releaseLock();
    this.#say('svc.stopped');
    this.#resolveDone();
  }

  async #notify(request: NotifyRequest): Promise<NotifyResult> {
    const result = await this.#deps.adapter.notify(request);
    if (result.fellBack && !this.#saidWindow) {
      this.#saidWindow = true;
      this.#say('svc.notify.window');
    }
    return result;
  }

  #onAdapterState(state: AdapterState): void {
    const before = this.#helper;
    this.#helper = state.state;
    const stamp = new Date(this.#deps.now()).toISOString();
    switch (state.state) {
      case 'restarting':
        this.#helperRestarts = state.restarts;
        this.#deps.store.appendService(stamp, 'helper-restart', `count=${state.restarts} in=${state.retryInMs}`);
        this.#say('svc.helper.down', { seconds: Math.round(state.retryInMs / 1000), count: state.restarts });
        break;
      case 'blocked':
        this.#deps.store.appendService(stamp, 'helper-blocked', state.reason);
        if (before !== 'blocked') this.#say(state.reason === 'integrity' ? 'svc.helper.tampered' : 'svc.helper.restricted');
        break;
      case 'running':
        // A new helper counts its errors from zero.
        this.#clipErrors = 0;
        if (before === 'restarting' || before === 'blocked') {
          this.#deps.store.appendService(stamp, 'helper-running');
          this.#say('svc.helper.up');
        }
        break;
      default:
        break;
    }
    if (this.#running) {
      try {
        this.#writeStatus();
      } catch {
        // Best effort.
      }
    }
  }

  #reportClipboard(outcome: GuardOutcome): void {
    const params = { level: outcome.level ?? 'high', rules: (outcome.rules ?? []).join(', ') };
    if (outcome.action === 'neutralized') this.#say('svc.clip.blocked', params);
    else if (outcome.action === 'warned') this.#say('svc.clip.warned', params);
    else if (outcome.action === 'neutralize-failed') this.#say('svc.clip.failed', params);
    else if (outcome.action === 'unchecked') this.#say('svc.clip.unchecked');
    if (this.#running) this.#writeStatus();
  }

  #reportBrowser(alert: LaunchAlert): void {
    const level: RiskLevel = alert.level;
    this.#say(isAtLeast(level, 'high') ? 'svc.browser.alert' : 'svc.browser.note', {
      level,
      browser: alert.family.display,
      parent: alert.parentName ? cleanName(alert.parentName) : t(this.locale(), 'word.unknown'),
      rules: alert.rules.join(', '),
    });
    if (this.#running) this.#writeStatus();
  }

  #status(state: 'running' | 'stopped'): StatusFile {
    const { now, pid } = this.#deps;
    const iso = (ms: number): string => new Date(ms).toISOString();
    const g = this.#guard.counters;
    const blocked = state === 'running' ? this.#guard.blockedInfo() : null;
    const lastAlert = Math.max(this.#guard.lastAlertAt ?? 0, this.#watcher.lastAlertAt ?? 0);
    return {
      v: 1,
      version: PRODUCT.version,
      pid,
      state,
      startedAt: iso(this.#startedAt),
      heartbeatAt: iso(now()),
      helper: this.#helper,
      helperRestarts: this.#helperRestarts,
      mode: this.#config.mode,
      browserWatch: this.#config.browserWatch,
      clipboardReadable: !this.#clipBusy,
      counters: {
        copies: g.events,
        private: g.private,
        dropped: g.dropped,
        checked: g.analysed,
        alerts: g.alerts,
        neutralized: g.neutralized,
        browserAlerts: this.#watcher.counters.alerts,
      },
      lastAlertAt: lastAlert > 0 ? iso(lastAlert) : null,
      blocked: blocked ? { at: iso(blocked.at), until: iso(blocked.expiresAt), level: blocked.level, rules: blocked.rules } : null,
    };
  }

  #writeStatus(): void {
    try {
      this.#deps.store.writeStatus(this.#status('running'));
    } catch {
      // A full disk must not stop the guard.
    }
  }
}
