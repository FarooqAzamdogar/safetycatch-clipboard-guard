// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Where things live: the per-user data folder and the helper scripts that
// ship next to the program.

import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { PRODUCT } from './product.ts';

/**
 * The per-user folder for settings and logs. Nothing here needs
 * administrator rights.
 *   Windows: %APPDATA%\SafetyCatch\desktop
 *   macOS:   ~/Library/Application Support/SafetyCatch/desktop
 *   Linux:   $XDG_CONFIG_HOME/safetycatch/desktop (or ~/.config/...)
 * `SAFETYCATCH_DESKTOP_HOME` overrides it (tests and the smoke run use this
 * so they never touch real settings).
 */
export function dataDir(env: Readonly<Record<string, string | undefined>>, platform: string): string {
  const override = env[PRODUCT.homeEnv];
  if (override && path.isAbsolute(override)) return path.normalize(override);
  const join = platform === 'win32' ? path.win32.join : path.posix.join;
  if (platform === 'win32') {
    const base = env['APPDATA'] ?? (env['USERPROFILE'] ? path.win32.join(env['USERPROFILE'], 'AppData', 'Roaming') : undefined);
    if (base) return join(base, 'SafetyCatch', 'desktop');
  } else if (platform === 'darwin') {
    if (env['HOME']) return join(env['HOME'], 'Library', 'Application Support', 'SafetyCatch', 'desktop');
  } else {
    if (env['XDG_CONFIG_HOME'] && path.posix.isAbsolute(env['XDG_CONFIG_HOME'])) return join(env['XDG_CONFIG_HOME'], 'safetycatch', 'desktop');
    if (env['HOME']) return join(env['HOME'], '.config', 'safetycatch', 'desktop');
  }
  throw new Error('cannot find the per-user settings folder (APPDATA or HOME is not set)');
}

export const FILES = Object.freeze({
  config: 'config.json',
  alerts: 'alerts.log',
  service: 'service.log',
  status: 'status.json',
  lock: 'service.lock',
  control: 'control',
});

/**
 * The folder holding `safetycatch-helper.ps1` and `safetycatch-launch.ps1`. In the built
 * program it is `helper/` next to the program files; in a source checkout it is
 * `helper/` at the project root.
 */
export function helperDir(moduleUrl: string = import.meta.url): string {
  const here = path.dirname(fileURLToPath(moduleUrl));
  const candidates = [path.join(here, 'helper'), path.join(here, '..', 'helper')];
  for (const candidate of candidates) {
    if (existsSync(path.join(candidate, 'safetycatch-helper.ps1'))) return candidate;
  }
  return candidates[0] ?? path.join(here, 'helper');
}

/** File name of the built program (the small launcher that scripts/build.ts writes into dist/). */
export const PROGRAM_FILE = 'safetycatch-desktop.mjs';

/** Path of the program file to start (the built launcher, or `src/bin.ts` in a source checkout). */
export function cliEntry(moduleUrl: string = import.meta.url): string {
  const here = fileURLToPath(moduleUrl);
  // In a source checkout this module sits next to bin.ts. In the build it is
  // part of the program file that the launcher loads, which sits next to the
  // launcher.
  return path.join(path.dirname(here), path.basename(here) === 'paths.ts' ? 'bin.ts' : PROGRAM_FILE);
}
