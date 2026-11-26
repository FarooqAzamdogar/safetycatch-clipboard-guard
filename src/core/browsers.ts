// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// What we know about browsers and about the places programs run from.
// Everything here is pure: paths are compared as text, nothing is opened.

import type { BrowserEngine } from './cmdline.ts';

export interface BrowserFamily {
  /** Short id used in logs. Lower-case letters only. */
  id: string;
  /** Name shown to people. Comes from this table, never from the process. */
  display: string;
  engine: BrowserEngine;
  /** Process names without extension, lower case. */
  processNames: readonly string[];
}

export const BROWSERS: readonly BrowserFamily[] = [
  { id: 'chrome', display: 'Google Chrome', engine: 'chromium', processNames: ['chrome'] },
  { id: 'edge', display: 'Microsoft Edge', engine: 'chromium', processNames: ['msedge'] },
  { id: 'brave', display: 'Brave', engine: 'chromium', processNames: ['brave'] },
  { id: 'vivaldi', display: 'Vivaldi', engine: 'chromium', processNames: ['vivaldi'] },
  { id: 'opera', display: 'Opera', engine: 'chromium', processNames: ['opera'] },
  { id: 'firefox', display: 'Firefox', engine: 'gecko', processNames: ['firefox'] },
];

/** Process names the platform helper is asked to watch. */
export const WATCHED_PROCESS_NAMES: readonly string[] = BROWSERS.flatMap((b) => b.processNames);

export function familyOf(processName: string): BrowserFamily | undefined {
  const base = processName.replace(/^.*[\\/]/, '').toLowerCase().replace(/\.exe$/, '');
  return BROWSERS.find((b) => b.processNames.includes(base));
}

/**
 * Bring a path into one comparable form: lower case, backslashes, no
 * surrounding quotes, no `\\?\` prefix, no doubled or trailing separators.
 */
export function normalizePath(path: string): string {
  let p = path.trim().replace(/^"+|"+$/g, '').toLowerCase().replace(/\//g, '\\');
  const unc = p.startsWith('\\\\') && !p.startsWith('\\\\?\\');
  p = p.replace(/^\\\\\?\\/, '').replace(/\\{2,}/g, '\\');
  if (unc) p = `\\${p}`;
  return p.length > 3 ? p.replace(/\\+$/, '') : p;
}

/** True for a path on this computer's own drives (not a network share or a device). */
export function isLocalPath(path: string): boolean {
  const p = path.trim().replace(/^"+|"+$/g, '');
  if (/^[A-Za-z]:[\\/]/.test(p)) return true;
  return p.startsWith('/') && !p.startsWith('//');
}

/** Places on this computer that matter for judging a program or a profile folder. */
export interface EnvInfo {
  /** Temporary folders (normalised), from the environment. */
  tempDirs: readonly string[];
  /** The person's home folder (normalised), when known. */
  home: string | null;
}

export function envInfoFrom(env: Readonly<Record<string, string | undefined>>): EnvInfo {
  const temps = new Set<string>();
  for (const name of ['TEMP', 'TMP', 'TMPDIR']) {
    const value = env[name];
    if (value && value.length > 3 && value.length < 300) temps.add(normalizePath(value));
  }
  const home = env['USERPROFILE'] ?? env['HOME'];
  return { tempDirs: [...temps], home: home && home.length > 2 ? normalizePath(home) : null };
}

// The folder where each browser keeps a person's real profile. Matched on the
// tail of the path so that any user folder (also its short 8.3 form) fits.
const REAL_PROFILE_RES: readonly RegExp[] = [
  /\\appdata\\local\\google\\chrome(?: beta| dev| sxs)?\\user data(?:\\|$)/,
  /\\appdata\\local\\microsoft\\edge(?: beta| dev| sxs)?\\user data(?:\\|$)/,
  /\\appdata\\local\\bravesoftware\\brave-browser(?:-beta|-dev|-nightly)?\\user data(?:\\|$)/,
  /\\appdata\\local\\vivaldi\\user data(?:\\|$)/,
  /\\appdata\\local\\chromium\\user data(?:\\|$)/,
  /\\appdata\\roaming\\opera software\\opera [a-z ]{2,24}(?:\\|$)/,
  /\\appdata\\(?:roaming|local)\\mozilla\\firefox\\profiles\\[^\\]{1,80}(?:\\|$)/,
  // macOS and Linux, for the adapters on the roadmap
  /\\library\\application support\\(?:google\\chrome|microsoft edge|bravesoftware\\brave-browser|vivaldi|chromium|com\.operasoftware\.opera)(?:\\|$)/,
  /\\library\\application support\\firefox\\profiles\\[^\\]{1,80}(?:\\|$)/,
  /\\\.config\\(?:google-chrome|microsoft-edge|bravesoftware\\brave-browser|vivaldi|chromium|opera)(?:\\|$)/,
  /\\\.mozilla\\firefox\\[^\\]{1,80}(?:\\|$)/,
];

/** True when a normalised path is (inside) a browser's real profile folder. */
export function isRealProfilePath(normalized: string): boolean {
  return REAL_PROFILE_RES.some((re) => re.test(normalized));
}

const TEMP_RES: readonly RegExp[] = [/\\appdata\\local\\temp(?:\\|$)/, /\\windows\\temp(?:\\|$)/, /^(?:[a-z]:)?\\te?mp(?:\\|$)/, /^\\var\\tmp(?:\\|$)/, /^(?:\\private)?\\var\\folders\\/, /^\\dev\\shm(?:\\|$)/];

function under(normalized: string, dir: string): boolean {
  return normalized === dir || normalized.startsWith(`${dir}\\`);
}

/** True when a normalised path is inside a temporary folder. */
export function isTempPath(normalized: string, env: EnvInfo): boolean {
  return TEMP_RES.some((re) => re.test(normalized)) || env.tempDirs.some((dir) => under(normalized, dir));
}

// Profile folder names that test tools create for themselves.
const AUTOMATION_PROFILE_RE = /(?:puppeteer_dev_(?:chrome|firefox)_profile|playwright_(?:chromium|firefox)dev_profile|playwright-artifacts|scoped_dir\d|rust_mozprofile|lighthouse\.|karma-\d|\.org\.chromium\.|chrome-remote-debug|cypress\\cy\\)/;

/** True when the folder name is one that browser test tools generate. */
export function isAutomationProfilePath(normalized: string): boolean {
  return AUTOMATION_PROFILE_RE.test(normalized);
}

const RISKY_PROGRAM_RES: readonly RegExp[] = [/\\downloads\\/, /\\users\\public\\/, /\\\$recycle\.bin\\/, /\\appdata\\local\\microsoft\\windows\\inetcache\\/];

/**
 * True when a program runs from a place where downloaded or unpacked files
 * land: a temporary folder, Downloads, the Public folder, the recycle bin or
 * the browser cache. Installed software does not live there.
 */
export function isRiskyProgramPath(normalized: string, env: EnvInfo): boolean {
  return isTempPath(normalized, env) || RISKY_PROGRAM_RES.some((re) => re.test(normalized));
}

const INSTALLED_RES: readonly RegExp[] = [/^[a-z]:\\program files(?: \(x86\))?\\/, /^[a-z]:\\windows\\/, /^\\(?:usr|opt|bin|sbin|snap|applications|system)\\/];

/** True when a program lives where only an administrator can install software. */
export function isInstalledProgramPath(normalized: string, env: EnvInfo): boolean {
  return INSTALLED_RES.some((re) => re.test(normalized)) && !isTempPath(normalized, env);
}

// Browser builds that test tools download for themselves. They are not the
// person's own browser and do not use its profile unless told to.
const TEST_BROWSER_RE = /\\ms-playwright\\|\\\.cache\\puppeteer\\|\\\.cache\\selenium\\|\\chrome-for-testing|\\chrome for testing\\|\\chrome-win(?:32|64)?\\|\\chrome-headless-shell|\\\.local-chromium\\|\\node_modules\\|\\cypress\\cache\\|\\(?:chromium|firefox|webkit)-\d{3,6}\\/;

export function isTestBrowserPath(normalized: string): boolean {
  return TEST_BROWSER_RE.test(normalized);
}
