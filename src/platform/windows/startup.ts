// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// What the optional sign-in shortcut starts. Pure: paths in, shortcut
// description out. The shortcut is created only by `safetycatch-desktop
// install-startup`, never on its own.

import path from 'node:path';

import { PRODUCT } from '../../product.ts';
import type { StartupSpec } from '../adapter.ts';

export interface StartupInput {
  /** Full path of node.exe. */
  nodePath: string;
  /** Full path of the program file (the bundle). */
  cliPath: string;
  /** Full path of safetycatch-launch.ps1. */
  launcherPath: string;
  /** Full path of powershell.exe. */
  powershellPath: string;
  /**
   * false (default): start hidden through the launcher script.
   * true: start node directly in a minimised window that the person can see and close.
   */
  visible: boolean;
}

/** A Windows path that can be put between double quotes on a command line as it is. */
export function isQuotablePath(p: string): boolean {
  return p.length > 2 && p.length < 1000 && path.win32.isAbsolute(p) && !/["\r\n\0%]/.test(p) && !p.endsWith('\\');
}

/** Full path of Windows PowerShell 5.1. Taken from the Windows folder, not from PATH. */
export function powershellPath(env: Readonly<Record<string, string | undefined>>): string {
  const root = env['SystemRoot'] ?? env['windir'] ?? 'C:\\Windows';
  const safeRoot = path.win32.isAbsolute(root) && !/["\r\n\0]/.test(root) ? root : 'C:\\Windows';
  return path.win32.join(safeRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}

/** The arguments used to start the helper: no profile, no prompts, single-threaded apartment, script by file. */
export function helperArgs(scriptPath: string): string[] {
  return ['-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass', '-File', scriptPath];
}

/**
 * Describe the sign-in shortcut. Throws when a path cannot be quoted safely
 * (a quote, a percent sign or a line break in it): such a path is refused
 * rather than escaped.
 */
export function startupSpec(input: StartupInput): StartupSpec {
  for (const p of [input.nodePath, input.cliPath, input.launcherPath, input.powershellPath]) {
    if (!isQuotablePath(p)) throw new Error('path cannot be used in a shortcut');
  }
  const description = `${PRODUCT.name}: clipboard and browser guard`;
  const workingDirectory = path.win32.dirname(input.cliPath);
  if (input.visible) {
    return { target: input.nodePath, args: `"${input.cliPath}" start --background`, workingDirectory, description };
  }
  return {
    target: input.powershellPath,
    args: `-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "${input.launcherPath}" -Node "${input.nodePath}" -Cli "${input.cliPath}"`,
    workingDirectory,
    description,
  };
}
