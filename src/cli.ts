// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The `safetycatch-desktop` command line. Everything it needs from the outside (the
// terminal, the clock, the platform adapter) is passed in, so the commands
// are tested without a terminal and without Windows.

import { existsSync } from 'node:fs';
import path from 'node:path';

import { analyzeCommand, levelLabel, localize, type Verdict } from 'safetycatch-engine';

import { allowedValues, CONFIG_KEYS, displayValue, findKey, setConfigValue, weakens, type Config } from './config.ts';
import { assessClipboardText } from './core/clipboard-guard.ts';
import { privacyReason } from './core/clipboard-policy.ts';
import { looksLikeCommand } from './core/prefilter.ts';
import { isUiLocale, resolveUiLocale, systemLocale, t, type MessageKey, type UiLocale } from './i18n/index.ts';
import { dataDir } from './paths.ts';
import { AdapterError, type PlatformAdapter, type StartupSpec } from './platform/adapter.ts';
import { createProfileInspector } from './platform/profile-inspector.ts';
import { verifyHelperFile } from './platform/windows/integrity.ts';
import { powershellPath, startupSpec } from './platform/windows/startup.ts';
import { PRODUCT } from './product.ts';
import { GuardService, type Every } from './service.ts';
import { isAlive, Store, type ControlCommand, type ControlResponse } from './store.ts';

export const EXIT = Object.freeze({
  ok: 0,
  /** check-clipboard: medium risk. */
  medium: 1,
  /** check-clipboard: high or critical risk. */
  danger: 2,
  /** The guard is not running (stop, restore) or is already running (start, cleanup). */
  state: 3,
  /** The person did not confirm. */
  cancelled: 4,
  usage: 64,
  /** Not supported on this system, or the helper could not be used. */
  unavailable: 69,
  internal: 70,
});

export interface CliIo {
  out(line: string): void;
  err(line: string): void;
  /**
   * Ask a question on the terminal and return the typed answer. Null when
   * there is no terminal to type into (a script, a pipe).
   */
  ask(question: string): Promise<string | null>;
  env: Readonly<Record<string, string | undefined>>;
  platform: string;
  now(): number;
  /** A fresh confirmation code (digits). */
  code(): string;
  sleep(ms: number): Promise<void>;
  every: Every;
  /** The platform adapter, or null when this system is not supported yet. */
  createAdapter(): PlatformAdapter | null;
  /** Register what to do when the process is asked to stop (Ctrl+C). */
  onStopSignal(handler: () => void): void;
  pid: number;
  /** Full path of the Node program running this. */
  execPath: string;
  /** Full path of this program's entry file. */
  cliPath: string;
  /** Folder holding the helper scripts. */
  helperDirectory: string;
}

interface Parsed {
  command: string | undefined;
  args: string[];
  json: boolean;
  help: boolean;
  version: boolean;
  visible: boolean;
  background: boolean;
  data: boolean;
  count: number;
  lang: string | undefined;
  bad: boolean;
}

function parseArgs(argv: readonly string[]): Parsed {
  const p: Parsed = { command: undefined, args: [], json: false, help: false, version: false, visible: false, background: false, data: false, count: 20, lang: undefined, bad: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? '';
    if (a === '--json') p.json = true;
    else if (a === '--help' || a === '-h') p.help = true;
    else if (a === '--version' || a === '-v') p.version = true;
    else if (a === '--visible') p.visible = true;
    else if (a === '--background') p.background = true;
    else if (a === '--data') p.data = true;
    else if (a === '-n' || a === '--lang') {
      const value = argv[++i];
      if (value === undefined) p.bad = true;
      else if (a === '-n') {
        if (/^\d{1,3}$/.test(value) && Number(value) > 0) p.count = Math.min(500, Number(value));
        else p.bad = true;
      } else p.lang = value;
    } else if (a.startsWith('--lang=')) p.lang = a.slice(7);
    else if (a.startsWith('-') && a.length > 1) p.bad = true;
    else if (p.command === undefined) p.command = a;
    else p.args.push(a);
  }
  return p;
}

const pad = (n: number): string => String(n).padStart(2, '0');

/** Local date and time, the same shape everywhere: 2026-11-26 17:05:09. */
export function formatTime(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

const noHandlers = { onClipboard: () => undefined, onBrowserProcesses: () => undefined, onState: () => undefined };

class Session {
  readonly io: CliIo;
  readonly store: Store;
  readonly config: Config;
  readonly problems: string[];
  readonly locale: UiLocale;
  readonly forcedLocale: UiLocale | undefined;

  constructor(io: CliIo, lang: string | undefined) {
    this.io = io;
    this.store = new Store(dataDir(io.env, io.platform));
    const loaded = this.store.readConfig();
    this.config = loaded.config;
    this.problems = loaded.problems;
    this.forcedLocale = lang !== undefined && isUiLocale(lang.toLowerCase()) ? (lang.toLowerCase() as UiLocale) : lang !== undefined ? resolveUiLocale(lang) : undefined;
    this.locale = this.forcedLocale ?? (this.config.language === 'auto' ? systemLocale(io.env) : resolveUiLocale(this.config.language));
  }

  say(key: MessageKey, params?: Readonly<Record<string, string | number>>): void {
    this.io.out(t(this.locale, key, params));
  }

  complain(key: MessageKey, params?: Readonly<Record<string, string | number>>): void {
    this.io.err(t(this.locale, key, params));
  }

  /**
   * The deliberate step in front of anything that lowers protection: the
   * person must type a code that did not exist before this moment. A pasted
   * block of commands cannot contain it, and without a terminal there is no
   * way to answer at all.
   */
  async confirm(): Promise<boolean> {
    const code = this.io.code();
    const answer = await this.io.ask(t(this.locale, 'confirm.type', { code }));
    if (answer === null) {
      this.complain('confirm.needtty');
      return false;
    }
    if (answer.trim() !== code) {
      this.say('confirm.cancelled');
      return false;
    }
    return true;
  }

  /** Run something that needs the platform helper, and always stop the helper afterwards. */
  async withAdapter<T>(task: (adapter: PlatformAdapter) => Promise<T>): Promise<{ ok: true; value: T } | { ok: false; exit: number }> {
    const adapter = this.io.createAdapter();
    if (!adapter) {
      this.complain('err.unsupported');
      return { ok: false, exit: EXIT.unavailable };
    }
    try {
      await adapter.start(noHandlers);
      return { ok: true, value: await task(adapter) };
    } catch (error) {
      const reason = error instanceof AdapterError ? error.code : 'error';
      if (reason === 'integrity') this.complain('svc.helper.tampered');
      else if (reason === 'restricted') this.complain('svc.helper.restricted');
      else this.complain('err.helper', { reason });
      return { ok: false, exit: EXIT.unavailable };
    } finally {
      await adapter.stop().catch(() => undefined);
    }
  }

  /** Ask the running guard to do something and wait for its answer. */
  async control(cmd: ControlCommand, waitMs = 10_000): Promise<ControlResponse | null> {
    const id = this.store.submitControl(cmd, this.io.now());
    for (let waited = 0; waited < waitMs; waited += 200) {
      await this.io.sleep(200);
      const response = this.store.takeControlResponse(id);
      if (response) return response;
    }
    this.store.withdrawControl(id);
    return null;
  }

  startupShortcutPresent(): boolean {
    if (this.io.platform !== 'win32') return false;
    const override = this.io.env['SAFETYCATCH_DESKTOP_STARTUP_DIR'];
    const appData = this.io.env['APPDATA'];
    const dir = override ?? (appData ? path.win32.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup') : undefined);
    return dir !== undefined && existsSync(path.join(dir, `${PRODUCT.startupName}.lnk`));
  }

  /** Folder for the sign-in shortcut when a test redirects it; undefined means the real Startup folder. */
  startupOverride(): string | undefined {
    const override = this.io.env['SAFETYCATCH_DESKTOP_STARTUP_DIR'];
    return override && path.isAbsolute(override) ? override : undefined;
  }
}

async function cmdStart(s: Session, p: Parsed): Promise<number> {
  const { io } = s;
  const adapter = io.createAdapter();
  if (!adapter) {
    s.complain('err.unsupported');
    return EXIT.unavailable;
  }
  const service = new GuardService({
    adapter,
    store: s.store,
    analyze: analyzeCommand,
    inspector: createProfileInspector(),
    env: io.env,
    now: io.now,
    print: (line) => io.out(`[${formatTime(io.now()).slice(11)}] ${line}`),
    every: io.every,
    language: s.forcedLocale,
    pid: io.pid,
  });
  const result = await service.start();
  if (!result.started) {
    if ('runningPid' in result) {
      s.complain('svc.already', { pid: result.runningPid });
      return EXIT.state;
    }
    s.complain(result.blocked === 'integrity' ? 'svc.helper.tampered' : result.blocked === 'restricted' ? 'svc.helper.restricted' : 'err.helper', { reason: result.blocked });
    return EXIT.unavailable;
  }
  io.onStopSignal(() => void service.stop());
  if (!p.background) s.say('svc.stop.hint');
  await service.done;
  return EXIT.ok;
}

async function cmdStop(s: Session): Promise<number> {
  if (!isAlive(s.store.readStatus(), s.io.now())) {
    s.say('stop.notrunning');
    return EXIT.state;
  }
  s.say('config.off.warn');
  if (!(await s.confirm())) return EXIT.cancelled;
  const response = await s.control('stop');
  if (!response) {
    s.complain('stop.timeout');
    return EXIT.unavailable;
  }
  for (let waited = 0; waited < 10_000 && isAlive(s.store.readStatus(), s.io.now()); waited += 200) await s.io.sleep(200);
  if (isAlive(s.store.readStatus(), s.io.now())) {
    s.complain('stop.timeout');
    return EXIT.unavailable;
  }
  s.say('stop.done');
  return EXIT.ok;
}

function cmdStatus(s: Session, p: Parsed): number {
  const { io, store, locale } = s;
  const status = store.readStatus();
  const alive = isAlive(status, io.now());
  const startup = s.startupShortcutPresent();
  if (p.json) {
    io.out(JSON.stringify({ running: alive, supported: io.platform === 'win32', status, config: s.config, configProblems: s.problems, startsAtSignIn: startup, dataDir: store.dir }, null, 2));
    return EXIT.ok;
  }
  if (io.platform !== 'win32') s.say('status.unsupported');
  const modeKey: MessageKey = s.config.mode === 'neutralize' ? 'mode.neutralize' : s.config.mode === 'warn' ? 'mode.warn' : 'mode.off';
  if (alive && status) {
    s.say('status.running', { pid: status.pid, since: formatTime(Date.parse(status.startedAt)) });
    s.say('status.helper', { state: status.helper, restarts: status.helperRestarts });
    const c = status.counters;
    s.say('status.counts', { copies: c.copies, private: c.private, dropped: c.dropped, checked: c.checked, alerts: c.alerts + c.browserAlerts });
    if (!status.clipboardReadable) s.say('status.clip.busy');
    if (status.lastAlertAt) s.say('status.lastalert', { when: formatTime(Date.parse(status.lastAlertAt)) });
    else s.say('status.noalert');
    if (status.blocked && Date.parse(status.blocked.until) > io.now()) s.say('status.blocked', { until: formatTime(Date.parse(status.blocked.until)).slice(11) });
  } else if (status && status.state === 'running') {
    s.say('status.stale', { since: formatTime(Date.parse(status.heartbeatAt)) });
  } else {
    s.say('status.notrunning');
  }
  s.say('status.mode', { mode: t(locale, modeKey) });
  s.say('status.browsers', { browsers: t(locale, s.config.browserWatch ? 'word.on' : 'word.off') });
  s.say(startup ? 'status.startup.yes' : 'status.startup.no');
  s.say('status.datadir', { dir: store.dir });
  if (s.problems.length > 0) s.say('config.problems', { keys: s.problems.join(', ') });
  return EXIT.ok;
}

function describeVerdict(s: Session, verdict: Verdict | null): void {
  if (!verdict) return;
  const shown = localize(verdict, s.locale);
  for (const finding of shown.findings.slice(0, 6)) {
    s.io.out(`  - ${finding.title} [${finding.ruleId}]`);
    s.io.out(`    ${finding.detail}`);
  }
  for (const advice of shown.advice) s.io.out(`  > ${advice}`);
}

async function cmdCheckClipboard(s: Session, p: Parsed): Promise<number> {
  const read = await s.withAdapter((adapter) => adapter.readClipboard());
  if (!read.ok) return read.exit;
  const event = read.value;
  const finish = (state: string, exit: number, extra: Record<string, unknown> = {}): number => {
    if (p.json) s.io.out(JSON.stringify({ state, ...extra }));
    return exit;
  };
  if (event.kind === 'private' || privacyReason(event) !== null) {
    if (!p.json) s.say('check.private');
    return finish('private', EXIT.ok);
  }
  if (event.kind !== 'text' || !event.text) {
    if (!p.json) s.say('check.empty');
    return finish('empty', EXIT.ok);
  }
  if (!looksLikeCommand(event.text).pass) {
    if (!p.json) s.say('check.plain');
    return finish('not-a-command', EXIT.ok);
  }
  const assessment = assessClipboardText(event.text, analyzeCommand);
  const { level, rules, incomplete } = assessment;
  const danger = level === 'high' || level === 'critical';
  const exit = danger ? EXIT.danger : level === 'medium' ? EXIT.medium : EXIT.ok;
  if (p.json) return finish(incomplete && !danger ? 'unchecked' : 'checked', exit, { level, rules, truncated: event.truncated });
  if (incomplete && !danger) {
    s.say('check.unchecked');
    return exit;
  }
  s.say('check.result', { level: levelLabel(level, s.locale) });
  describeVerdict(s, assessment.verdict);
  if (level === 'safe') s.say('check.safe');
  if (event.truncated) s.say('check.truncated');
  if (s.config.mode === 'off') s.say('check.off');
  return exit;
}

function cmdLog(s: Session, p: Parsed): number {
  const records = s.store.readAlerts(p.count);
  if (p.json) {
    s.io.out(JSON.stringify(records, null, 2));
    return EXIT.ok;
  }
  if (records.length === 0) {
    s.say('log.empty');
    return EXIT.ok;
  }
  s.say('log.header');
  for (const r of records) {
    const kind = t(s.locale, r.kind === 'clipboard' ? 'log.kind.clipboard' : 'log.kind.browser');
    const action = t(s.locale, `log.action.${r.action}` as MessageKey);
    const who = r.kind === 'browser' ? ` ${r.browser ?? '?'}${r.parent ? ` <- ${r.parent}` : ''}` : '';
    s.io.out(`${formatTime(Date.parse(r.t))}  ${kind.padEnd(10)} ${levelLabel(r.level, s.locale).padEnd(14)} ${action}${who}  ${r.rules.join(', ')}`);
  }
  return EXIT.ok;
}

async function cmdConfig(s: Session, p: Parsed): Promise<number> {
  const [sub, name, value] = p.args;
  if (sub === 'get') {
    if (name === undefined) {
      if (p.json) s.io.out(JSON.stringify(s.config, null, 2));
      else for (const key of CONFIG_KEYS) s.io.out(`${key} = ${displayValue(s.config, key)}`);
      if (s.problems.length > 0 && !p.json) s.say('config.problems', { keys: s.problems.join(', ') });
      return EXIT.ok;
    }
    const key = findKey(name);
    if (!key) {
      s.complain('config.unknown', { key: name.slice(0, 40), keys: CONFIG_KEYS.join(', ') });
      return EXIT.usage;
    }
    s.io.out(p.json ? JSON.stringify({ [key]: s.config[key] }) : displayValue(s.config, key));
    return EXIT.ok;
  }
  if (sub !== 'set' || name === undefined || value === undefined || p.args.length !== 3) {
    s.complain('err.usage');
    return EXIT.usage;
  }
  const result = setConfigValue(s.config, name, value);
  if (!result.ok) {
    if (result.reason === 'unknown-key') s.complain('config.unknown', { key: name.slice(0, 40), keys: CONFIG_KEYS.join(', ') });
    else s.complain('config.invalid', { key: result.key ?? name.slice(0, 40), allowed: result.key ? allowedValues(result.key) : '' });
    return EXIT.usage;
  }
  if (weakens(s.config, result.config)) {
    s.say(result.config.mode === 'warn' && s.config.mode === 'neutralize' ? 'config.weaker.warn' : 'config.off.warn');
    if (!(await s.confirm())) return EXIT.cancelled;
  }
  s.store.writeConfig(result.config);
  s.say('config.set.ok', { key: result.key, value: displayValue(result.config, result.key) });
  if (isAlive(s.store.readStatus(), s.io.now())) s.say('config.set.running');
  return EXIT.ok;
}

async function cmdRestore(s: Session): Promise<number> {
  const status = s.store.readStatus();
  const blocked = status && isAlive(status, s.io.now()) ? status.blocked : null;
  if (!blocked || Date.parse(blocked.until) <= s.io.now()) {
    s.say('restore.none');
    return EXIT.state;
  }
  s.say('restore.warn', { level: levelLabel(blocked.level, s.locale) });
  if (blocked.rules.length > 0) s.say('restore.rules', { rules: blocked.rules.join(', ') });
  s.say('restore.advice');
  if (!(await s.confirm())) return EXIT.cancelled;
  const response = await s.control('restore');
  if (!response) {
    s.complain('restore.timeout');
    return EXIT.unavailable;
  }
  if (response.ok) {
    s.say('restore.done');
    return EXIT.ok;
  }
  if (response.code === 'nothing' || response.code === 'expired') s.say('restore.none');
  else s.complain('restore.failed', { reason: response.code });
  return EXIT.state;
}

async function cmdInstallStartup(s: Session, p: Parsed): Promise<number> {
  const { io } = s;
  if (io.platform !== 'win32') {
    s.complain('err.unsupported');
    return EXIT.unavailable;
  }
  const launcher = path.win32.join(io.helperDirectory, 'safetycatch-launch.ps1');
  let spec: StartupSpec;
  try {
    if (!p.visible) await verifyHelperFile(io.helperDirectory, 'safetycatch-launch.ps1');
    spec = startupSpec({ nodePath: io.execPath, cliPath: io.cliPath, launcherPath: launcher, powershellPath: powershellPath(io.env), visible: p.visible });
  } catch (error) {
    if (error instanceof AdapterError) s.complain('svc.helper.tampered');
    else s.complain('startup.failed', { reason: 'path' });
    return EXIT.unavailable;
  }
  const done = await s.withAdapter((adapter) => adapter.installStartup(spec, s.startupOverride()));
  if (!done.ok) return done.exit;
  if (!done.value.installed) {
    s.complain('startup.failed', { reason: 'not-created' });
    return EXIT.unavailable;
  }
  s.say('startup.installed', { path: done.value.location });
  s.say(p.visible ? 'startup.installed.visible' : 'startup.installed.note');
  if (io.cliPath.endsWith('.ts')) s.say('startup.source');
  return EXIT.ok;
}

async function cmdUninstallStartup(s: Session): Promise<number> {
  const done = await s.withAdapter((adapter) => adapter.uninstallStartup(s.startupOverride()));
  if (!done.ok) return done.exit;
  s.say(done.value.removed ? 'startup.removed' : 'startup.absent');
  return EXIT.ok;
}

async function cmdCleanup(s: Session, p: Parsed): Promise<number> {
  if (isAlive(s.store.readStatus(), s.io.now())) {
    s.complain('cleanup.running');
    return EXIT.state;
  }
  const done = await s.withAdapter(async (adapter) => {
    await adapter.uninstallStartup(s.startupOverride());
    await adapter.removeNotificationIdentity();
  });
  if (!done.ok) return done.exit;
  s.say('cleanup.done');
  if (p.data) {
    s.store.removeAll();
    s.say('cleanup.data', { dir: s.store.dir });
  } else {
    s.say('cleanup.keepdata', { dir: s.store.dir });
  }
  return EXIT.ok;
}

/** Run one command. Returns the process exit code. Never throws. */
export async function runCli(argv: readonly string[], io: CliIo): Promise<number> {
  let locale: UiLocale = 'en';
  try {
    const p = parseArgs(argv);
    const s = new Session(io, p.lang);
    locale = s.locale;
    if (p.version) {
      io.out(`${PRODUCT.cli} ${PRODUCT.version}`);
      return EXIT.ok;
    }
    if (p.help || p.command === 'help' || (p.command === undefined && !p.bad)) {
      s.say('help.text');
      return p.command === undefined && !p.help ? EXIT.usage : EXIT.ok;
    }
    if (p.bad) {
      s.complain('err.usage');
      return EXIT.usage;
    }
    switch (p.command) {
      case 'start':
        return await cmdStart(s, p);
      case 'stop':
        return await cmdStop(s);
      case 'status':
        return cmdStatus(s, p);
      case 'check-clipboard':
        return await cmdCheckClipboard(s, p);
      case 'log':
        return cmdLog(s, p);
      case 'config':
        return await cmdConfig(s, p);
      case 'restore':
        return await cmdRestore(s);
      case 'install-startup':
        return await cmdInstallStartup(s, p);
      case 'uninstall-startup':
        return await cmdUninstallStartup(s);
      case 'cleanup':
        return await cmdCleanup(s, p);
      default:
        s.complain('err.usage');
        return EXIT.usage;
    }
  } catch (error) {
    const reason = error instanceof AdapterError ? error.code : error instanceof Error ? error.name : 'error';
    io.err(t(locale, 'err.internal', { reason }));
    return EXIT.internal;
  }
}
