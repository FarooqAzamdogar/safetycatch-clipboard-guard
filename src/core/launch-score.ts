// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Judging one browser launch. Pure: it gets the parsed command line, the
// programs that started the browser, and facts about the profile folder, and
// returns a level with the reasons.
//
// The point is to tell a developer's test run from a thief's launch. No single
// fact does that, so three things are combined:
//   1. Was remote control switched on?       (the signals)
//   2. Whose sign-ins could be reached?       (the profile)
//   3. Who started the browser?               (the parent)
// See docs/HOW_IT_WORKS.md for the table and its limits. This is a tripwire:
// an attacker who knows these rules can stay under them.

import type { RiskLevel } from 'actionguard-engine';

import type { ProcessRecord } from '../platform/adapter.ts';
import {
  isAutomationProfilePath,
  isInstalledProgramPath,
  isLocalPath,
  isRealProfilePath,
  isRiskyProgramPath,
  isTempPath,
  isTestBrowserPath,
  normalizePath,
  type BrowserFamily,
  type EnvInfo,
} from './browsers.ts';
import { hasSwitch, programName, splitCommandLine, switchValues, type BrowserArgs } from './cmdline.ts';

export interface LaunchSignals {
  debugPort: boolean;
  debugPipe: boolean;
  /** The debugging port listens on more than this computer. */
  exposed: boolean;
  allowOrigins: boolean;
  headless: boolean;
  /** The window was placed far outside the screen. */
  offscreen: boolean;
  automationFlag: boolean;
  loadExtension: boolean;
  silentDebugger: boolean;
  marionette: boolean;
  debuggerServer: boolean;
}

/** True when another program can drive the browser and read its data. */
export function isRemoteControl(s: LaunchSignals): boolean {
  return s.debugPort || s.debugPipe || s.marionette || s.debuggerServer;
}

function isLoopback(address: string): boolean {
  const a = address.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return a === '' || a === 'localhost' || a === '::1' || /^127(?:\.\d{1,3}){3}$/.test(a);
}

function isOffscreen(value: string): boolean {
  const m = /^\s*(-?\d{1,7})\s*,\s*(-?\d{1,7})\s*$/.exec(value);
  if (!m) return false;
  const x = Number(m[1]);
  const y = Number(m[2]);
  return x <= -2000 || y <= -2000 || x >= 10000 || y >= 10000;
}

/** Read the launch signals from a browser's arguments. */
export function detectSignals(family: BrowserFamily, args: BrowserArgs): LaunchSignals {
  const gecko = family.engine === 'gecko';
  return {
    debugPort: hasSwitch(args, 'remote-debugging-port'),
    debugPipe: !gecko && (hasSwitch(args, 'remote-debugging-pipe') || hasSwitch(args, 'remote-debugging-io-pipes')),
    exposed: !gecko && switchValues(args, 'remote-debugging-address').some((v) => !isLoopback(v)),
    allowOrigins: hasSwitch(args, 'remote-allow-origins') || (gecko && hasSwitch(args, 'remote-allow-hosts')),
    headless: hasSwitch(args, 'headless'),
    offscreen: !gecko && switchValues(args, 'window-position').some(isOffscreen),
    automationFlag: !gecko && hasSwitch(args, 'enable-automation'),
    loadExtension: !gecko && hasSwitch(args, 'load-extension'),
    silentDebugger: !gecko && hasSwitch(args, 'silent-debugger-extension-api'),
    marionette: gecko && hasSwitch(args, 'marionette'),
    debuggerServer: gecko && hasSwitch(args, 'start-debugger-server'),
  };
}

/** True when the launch deserves a closer look at all. */
export function isInteresting(s: LaunchSignals): boolean {
  return isRemoteControl(s) || s.headless || s.loadExtension || s.silentDebugger;
}

/** The profile folders named on the command line (empty list: the browser's default). */
export function profileDirs(family: BrowserFamily, args: BrowserArgs): string[] {
  return family.engine === 'gecko' ? switchValues(args, 'profile') : switchValues(args, 'user-data-dir');
}

/** What was found in a profile folder. Gathered by the platform layer; only sizes and dates, never content. */
export interface ProfileFacts {
  /** The folder's real path after resolving links and short names, when it exists. */
  canonical: string | null;
  exists: boolean;
  /** When the folder was created (ms since 1970). */
  createdMs: number | null;
  /** Size of the largest cookie database in it. */
  cookieBytes: number | null;
  /** A saved-passwords file is present (Firefox). */
  loginsFile: boolean;
}

export type ProfileKind =
  /** The person's real profile, where their sign-ins live. */
  | 'real'
  /** A folder created moments ago that already holds sign-in data: probably a copy of a real profile. */
  | 'copy-suspected'
  /** Some other folder outside the temporary folders. */
  | 'separate'
  /** A temporary or test-tool folder. */
  | 'temp'
  /** The default profile of a browser build downloaded by a test tool (not the person's browser). */
  | 'test-default';

export type ParentKind =
  /** A test runner, web driver or development tool. */
  | 'automation'
  /** Installed software that is neither a shell nor a script runner. */
  | 'installed-app'
  /** A person at a command prompt, or a shortcut. */
  | 'shell'
  /** A shell whose own command line looks like a paste-and-run attack. */
  | 'suspicious-shell'
  /** A script runner or a Windows tool that attackers use to start things. */
  | 'script-host'
  /** A program in Downloads, a temporary folder or a similar place. */
  | 'risky-path'
  /** Another process of the same browser. */
  | 'browser'
  | 'unknown'
  /** The program that started it is no longer running. */
  | 'gone';

const COOKIE_BYTES_CHROMIUM = 64 * 1024;
const COOKIE_BYTES_GECKO = 256 * 1024;
const FRESH_MS = 15 * 60_000;

function holdsSignIns(facts: ProfileFacts, family: BrowserFamily): boolean {
  if (family.engine === 'gecko') return facts.loginsFile || (facts.cookieBytes ?? 0) >= COOKIE_BYTES_GECKO;
  return (facts.cookieBytes ?? 0) >= COOKIE_BYTES_CHROMIUM;
}

const PROFILE_ORDER: readonly ProfileKind[] = ['test-default', 'temp', 'separate', 'copy-suspected', 'real'];

export interface ProfileInput {
  family: BrowserFamily;
  args: BrowserArgs;
  exePath: string | null;
  env: EnvInfo;
  /** Facts by the folder text used on the command line. */
  facts: ReadonlyMap<string, ProfileFacts>;
  /** When the browser process started, or the current time when that is unknown. */
  startedMs: number;
}

/** Decide whose sign-ins the launch can reach. With several folders named, the most serious one counts. */
export function classifyProfile(input: ProfileInput): ProfileKind {
  const { family, args, env } = input;
  const testBrowser = input.exePath !== null && isTestBrowserPath(normalizePath(input.exePath));
  const dirs = profileDirs(family, args);
  const kinds: ProfileKind[] = [];
  // No folder, or an empty value somewhere: the browser may use its default.
  if (dirs.length === 0 || dirs.some((d) => d.trim().replace(/^"+|"+$/g, '') === '')) kinds.push(testBrowser ? 'test-default' : 'real');
  for (const dir of dirs) {
    if (dir.trim().replace(/^"+|"+$/g, '') === '') continue;
    const facts = input.facts.get(dir);
    const raw = normalizePath(dir);
    const resolved = facts?.canonical ? normalizePath(facts.canonical) : raw;
    if (isRealProfilePath(raw) || isRealProfilePath(resolved)) {
      kinds.push('real');
    } else if (facts?.exists && holdsSignIns(facts, family) && facts.createdMs !== null && input.startedMs - facts.createdMs < FRESH_MS && input.startedMs - facts.createdMs > -60_000) {
      kinds.push('copy-suspected');
    } else if (isTempPath(raw, env) || isTempPath(resolved, env) || isAutomationProfilePath(raw)) {
      kinds.push('temp');
    } else {
      kinds.push('separate');
    }
  }
  return kinds.reduce<ProfileKind>((worst, k) => (PROFILE_ORDER.indexOf(k) > PROFILE_ORDER.indexOf(worst) ? k : worst), 'test-default');
}

const WEBDRIVERS = new Set(['chromedriver', 'msedgedriver', 'geckodriver', 'operadriver', 'iedriverserver', 'selenium-manager']);
const DEV_TOOLS = new Set([
  'code', 'code - insiders', 'cursor', 'windsurf', 'vscodium', 'devenv', 'idea', 'idea64', 'webstorm', 'webstorm64', 'pycharm', 'pycharm64',
  'phpstorm64', 'rider64', 'goland64', 'clion64', 'rubymine64', 'studio64', 'eclipse', 'cypress', 'zed', 'fleet',
]);
const RUNTIMES = new Set(['node', 'bun', 'deno', 'python', 'pythonw', 'python3', 'py', 'java', 'javaw', 'dotnet', 'ruby', 'php', 'perl', 'electron', 'npm', 'npx', 'pnpm', 'yarn', 'go', 'cargo']);
const SHELLS = new Set(['cmd', 'powershell', 'pwsh', 'bash', 'sh', 'zsh', 'fish', 'nu', 'wsl', 'git-bash']);
/** Programs that host an interactive session or the desktop itself. */
const TERMINALS = new Set(['windowsterminal', 'wt', 'openconsole', 'conhost', 'explorer', 'sihost', 'mintty', 'alacritty', 'wezterm-gui', 'tmux', 'gnome-terminal-server', 'konsole', 'iterm2', 'terminal', 'finder', 'launchd', 'systemd']);
const SCRIPT_HOSTS = new Set([
  'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'msiexec', 'installutil', 'regasm', 'regsvcs', 'msbuild', 'wmiprvse', 'forfiles',
  'pcalua', 'taskeng', 'taskhostw', 'schtasks', 'odbcconf', 'cmstp', 'mavinject', 'osascript',
]);
const AUTOMATION_WORDS_RE =
  /(?<![a-z])(?:playwright|puppeteer|selenium|webdriver|wdio|cypress|testcafe|karma|jest|vitest|mocha|jasmine|lighthouse|pytest|robot|behave|nightwatch|protractor|chrome-launcher|web-ext|storybook|pa11y|backstop|chromedp|pyppeteer|nodriver|browser-use|devtools-mcp|web-test-runner|junit|testng|surefire|nunit|xunit|vstest)(?![a-z])|(?<![a-z])(?:npm|pnpm|yarn|dotnet|gradle|mvn|ng)(?:-cli\.js|\.cmd|\.exe)?["']?\s{1,4}(?:run\s{1,4})?(?:test|e2e)/i;

// PowerShell switches that still leave a person at a prompt.
const PS_INTERACTIVE_FLAG_RE = /^[-/](?:nologo|nol|noexit|noe|noprofile|nop|sta|mta|login|l|interactive|i)$/i;
const PS_VALUE_FLAG_RE = /^[-/](?:executionpolicy|exec|ex|ep|windowstyle|w|inputformat|outputformat|version|workingdirectory|wd|settingsfile|psconsolefile)$/i;

/**
 * True when a shell process was started to run one thing and exit (a
 * wrapper), false when it is a prompt a person types into.
 */
export function isWrapperShell(name: string, commandLine: string | null): boolean {
  if (commandLine === null) return false;
  const argv = splitCommandLine(commandLine).slice(1);
  if (argv.length === 0) return false;
  if (name === 'cmd') return argv.some((a) => /^\/[cr]/i.test(a));
  if (name === 'powershell' || name === 'pwsh') {
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i] ?? '';
      if (PS_INTERACTIVE_FLAG_RE.test(a)) continue;
      if (PS_VALUE_FLAG_RE.test(a)) {
        i++;
        continue;
      }
      return true;
    }
    return false;
  }
  // Unix-style shells: a script file or -c means "run this".
  return argv.some((a) => a === '-c' || !a.startsWith('-'));
}

export interface ParentInput {
  family: BrowserFamily;
  /** Parent first. */
  ancestors: readonly ProcessRecord[];
  /** The parent process is known to be another process of the same browser. */
  parentIsBrowser: boolean;
  /** Start time of the browser process, when known. */
  startedMs: number | null;
  env: EnvInfo;
  /** The engine's level for a shell's own command line. */
  rateCommand(commandLine: string): RiskLevel;
}

export interface ParentVerdict {
  kind: ParentKind;
  /** File name of the program the verdict is about (not cleaned). */
  name: string | null;
}

function classifyProgram(record: ProcessRecord, input: ParentInput): ParentKind {
  const name = programName(record.name);
  const command = record.commandLine ?? '';
  if (SCRIPT_HOSTS.has(name) || (name === 'svchost' && /\bschedule\b/i.test(command))) return 'script-host';
  if (input.family.processNames.includes(name)) return 'browser';
  if (WEBDRIVERS.has(name) || DEV_TOOLS.has(name) || AUTOMATION_WORDS_RE.test(name)) return 'automation';
  if (RUNTIMES.has(name)) return AUTOMATION_WORDS_RE.test(command.slice(0, 4000)) ? 'automation' : 'unknown';
  if (record.path !== null && isInstalledProgramPath(normalizePath(record.path), input.env)) return 'installed-app';
  return 'unknown';
}

/**
 * Work out who started the browser. Shells that only pass a command along are
 * looked through to the program behind them; a prompt a person types into
 * stops the search.
 */
export function classifyParent(input: ParentInput): ParentVerdict {
  if (input.ancestors.length === 0) return input.parentIsBrowser ? { kind: 'browser', name: null } : { kind: 'gone', name: null };
  let nearest: string | null = null;
  let childStarted = input.startedMs;
  for (const record of input.ancestors.slice(0, 4)) {
    // A "parent" that started after its child is a different program that
    // reused the process number. The real one is gone.
    if (childStarted !== null && record.createdMs !== null && record.createdMs > childStarted + 2_000) break;
    if (record.createdMs !== null) childStarted = record.createdMs;
    nearest ??= record.name;
    const name = programName(record.name);
    if (record.path !== null && isRiskyProgramPath(normalizePath(record.path), input.env)) return { kind: 'risky-path', name: record.name };
    if (name === 'conhost' && /--headless/i.test(record.commandLine ?? '')) return { kind: 'script-host', name: record.name };
    if (SHELLS.has(name)) {
      const command = record.commandLine ?? '';
      if (command.length > 0) {
        const level = input.rateCommand(command.slice(0, 20_000));
        if (level === 'high' || level === 'critical') return { kind: 'suspicious-shell', name: record.name };
      }
      if (!isWrapperShell(name, record.commandLine)) return { kind: 'shell', name: record.name };
      continue;
    }
    if (TERMINALS.has(name)) return { kind: 'shell', name: record.name };
    return { kind: classifyProgram(record, input), name: record.name };
  }
  return { kind: 'gone', name: nearest };
}

export interface LaunchVerdict {
  level: RiskLevel;
  /** Signal and context ids, signals first (for the log). */
  rules: string[];
  profile: ProfileKind;
  parent: ParentKind;
  /** File name of the program that started the browser (not cleaned), or null. */
  parentName: string | null;
  remoteControl: boolean;
}

type ParentClass = 'trusted' | 'person' | 'unclear' | 'hostile';

function parentClass(kind: ParentKind): ParentClass {
  switch (kind) {
    case 'automation':
    case 'installed-app':
      return 'trusted';
    case 'shell':
      return 'person';
    case 'suspicious-shell':
    case 'script-host':
    case 'risky-path':
      return 'hostile';
    default:
      return 'unclear';
  }
}

const LEVELS: readonly RiskLevel[] = ['safe', 'low', 'medium', 'high', 'critical'];
const raise = (level: RiskLevel): RiskLevel => LEVELS[Math.min(LEVELS.length - 1, LEVELS.indexOf(level) + 1)] ?? 'critical';

// Remote control is on. Rows: whose sign-ins are reachable. Columns: who started it.
const REMOTE_TABLE: Readonly<Record<ProfileKind, Readonly<Record<ParentClass, RiskLevel>>>> = {
  real: { trusted: 'high', person: 'high', unclear: 'high', hostile: 'critical' },
  'copy-suspected': { trusted: 'medium', person: 'high', unclear: 'high', hostile: 'critical' },
  separate: { trusted: 'low', person: 'low', unclear: 'medium', hostile: 'high' },
  temp: { trusted: 'low', person: 'low', unclear: 'medium', hostile: 'high' },
  'test-default': { trusted: 'low', person: 'low', unclear: 'low', hostile: 'medium' },
};

// No remote control, but hidden (headless) on a profile with sign-ins.
const HIDDEN_TABLE: Readonly<Record<ParentClass, RiskLevel>> = { trusted: 'low', person: 'medium', unclear: 'medium', hostile: 'high' };
// No remote control, not hidden, but an extension is side-loaded on a profile with sign-ins.
const EXTENSION_TABLE: Readonly<Record<ParentClass, RiskLevel>> = { trusted: 'low', person: 'low', unclear: 'medium', hostile: 'high' };

/** Combine signals, profile and parent into a level. */
export function scoreLaunch(signals: LaunchSignals, profile: ProfileKind, parent: ParentKind): RiskLevel {
  const who = parentClass(parent);
  if (isRemoteControl(signals)) {
    const level = REMOTE_TABLE[profile][who];
    // A debugging port that other computers can reach is one step worse.
    return signals.exposed ? raise(level) : level;
  }
  const withSignIns = profile === 'real' || profile === 'copy-suspected';
  if (withSignIns && signals.headless) return HIDDEN_TABLE[who];
  if (withSignIns && (signals.loadExtension || signals.silentDebugger)) {
    const level = EXTENSION_TABLE[who];
    return signals.loadExtension && signals.silentDebugger ? raise(level) : level;
  }
  if (who === 'hostile' && (signals.headless || signals.loadExtension || signals.silentDebugger)) return 'medium';
  return 'safe';
}

function ruleIds(signals: LaunchSignals, profile: ProfileKind, parent: ParentKind, testBrowser: boolean): string[] {
  const ids: string[] = [];
  const add = (on: boolean, id: string): void => {
    if (on) ids.push(id);
  };
  add(signals.debugPort, 'proc.debug-port');
  add(signals.debugPipe, 'proc.debug-pipe');
  add(signals.marionette, 'proc.marionette');
  add(signals.debuggerServer, 'proc.debugger-server');
  add(signals.exposed, 'proc.debug-exposed');
  add(signals.headless, 'proc.headless');
  add(signals.offscreen, 'proc.offscreen');
  add(signals.loadExtension, 'proc.load-extension');
  add(signals.silentDebugger, 'proc.silent-debugger');
  add(signals.allowOrigins, 'proc.allow-origins');
  add(signals.automationFlag, 'proc.automation-flag');
  ids.push(`ctx.profile-${profile}`, `ctx.parent-${parent}`);
  add(testBrowser, 'ctx.test-browser');
  return ids.slice(0, 12);
}

export interface LaunchInput extends ParentInput {
  args: BrowserArgs;
  exePath: string | null;
  facts: ReadonlyMap<string, ProfileFacts>;
  /** Current time, used when the start time of the process is unknown. */
  nowMs: number;
}

/** Judge one launch. Returns null when the launch shows nothing of interest. */
export function assessLaunch(input: LaunchInput): LaunchVerdict | null {
  if (input.args.isChild) return null;
  const signals = detectSignals(input.family, input.args);
  if (!isInteresting(signals)) return null;
  const profile = classifyProfile({ family: input.family, args: input.args, exePath: input.exePath, env: input.env, facts: input.facts, startedMs: input.startedMs ?? input.nowMs });
  const parent = classifyParent(input);
  const testBrowser = input.exePath !== null && isTestBrowserPath(normalizePath(input.exePath));
  // A browser build that a test tool downloaded is not the person's browser:
  // with a throw-away or separate folder it is scored like its own default.
  const scoredAs: ProfileKind = testBrowser && (profile === 'temp' || profile === 'separate') ? 'test-default' : profile;
  const level = scoreLaunch(signals, scoredAs, parent.kind);
  return { level, rules: ruleIds(signals, profile, parent.kind, testBrowser), profile, parent: parent.kind, parentName: parent.name, remoteControl: isRemoteControl(signals) };
}

/** Profile folders worth inspecting on disk: local paths only (a network path is never touched). */
export function inspectableDirs(family: BrowserFamily, args: BrowserArgs): string[] {
  return profileDirs(family, args)
    .filter((d) => d.trim().length > 0 && d.length < 1024 && isLocalPath(d))
    .slice(0, 4);
}
