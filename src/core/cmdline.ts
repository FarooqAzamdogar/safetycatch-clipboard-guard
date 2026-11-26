// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Reading a browser's command line. A command line is written by whoever
// started the process, so it is hostile input: it is only split and compared,
// never executed, and its length is capped.

const MAX_COMMAND_LINE = 32_767; // Windows cannot create longer ones
const MAX_ARGS = 2_000;

/**
 * Split a Windows command line into arguments the way CommandLineToArgvW
 * (which Chromium and Firefox use) does:
 *  - the program name ends at the next quote if it starts with one, otherwise
 *    at the first blank;
 *  - elsewhere blanks separate arguments unless inside quotes;
 *  - 2n backslashes before a quote give n backslashes and the quote toggles
 *    quoting; 2n+1 backslashes give n backslashes and a literal quote;
 *  - inside quotes, two quotes in a row give one literal quote.
 */
export function splitCommandLine(commandLine: string): string[] {
  const s = commandLine.length > MAX_COMMAND_LINE ? commandLine.slice(0, MAX_COMMAND_LINE) : commandLine;
  const args: string[] = [];
  let i = 0;
  const n = s.length;
  const isBlank = (c: string | undefined): boolean => c === ' ' || c === '\t';
  while (i < n && isBlank(s[i])) i++;
  if (i >= n) return args;

  // Program name: no backslash escaping.
  let program = '';
  if (s[i] === '"') {
    i++;
    while (i < n && s[i] !== '"') program += s[i++];
    i++; // closing quote
  } else {
    while (i < n && !isBlank(s[i])) program += s[i++];
  }
  args.push(program);

  while (i < n && args.length < MAX_ARGS) {
    while (i < n && isBlank(s[i])) i++;
    if (i >= n) break;
    let current = '';
    let quoted = false;
    for (;;) {
      if (i >= n) break;
      const c = s[i];
      if (!quoted && isBlank(c)) break;
      if (c === '\\') {
        let slashes = 0;
        while (i < n && s[i] === '\\') {
          slashes++;
          i++;
        }
        if (i < n && s[i] === '"') {
          current += '\\'.repeat(Math.floor(slashes / 2));
          if (slashes % 2 === 1) {
            current += '"';
            i++;
          }
        } else {
          current += '\\'.repeat(slashes);
        }
        continue;
      }
      if (c === '"') {
        if (quoted && s[i + 1] === '"') {
          current += '"';
          i += 2;
          continue;
        }
        quoted = !quoted;
        i++;
        continue;
      }
      current += c;
      i++;
    }
    args.push(current);
  }
  return args;
}

export type BrowserEngine = 'chromium' | 'gecko';

export interface BrowserArgs {
  /**
   * Switch names in lower case without the leading dashes, each with every
   * value it was given, in order (an occurrence without a value is recorded
   * as an empty string). All occurrences are kept because a browser acts on
   * only one of several repeated switches: the caller must assume the worst
   * of them.
   */
  switches: Map<string, string[]>;
  /** Arguments that are not switches (pages to open, files). */
  positional: string[];
  /** True for a helper process of the browser (renderer, GPU, crash handler), not the browser itself. */
  isChild: boolean;
}

/** Firefox options that take their value from the next argument. */
const GECKO_VALUE_FLAGS = new Set(['profile', 'p', 'createprofile', 'remote-debugging-port', 'start-debugger-server', 'new-tab', 'new-window', 'private-window', 'url', 'search', 'screenshot', 'window-size', 'remote-allow-origins', 'remote-allow-hosts', 'marionette-port', 'install-extension', 'load-extension']);

/**
 * Parse the arguments of a browser process.
 *
 * Chromium on Windows accepts `--name`, `-name` and `/name` for a switch,
 * ignores the case of the name, takes the value after `=`, and stops reading
 * switches at a bare `--`. All of these are handled, so a switch cannot be
 * hidden by writing it differently.
 */
export function parseBrowserArgs(engine: BrowserEngine, argv: readonly string[]): BrowserArgs {
  const switches = new Map<string, string[]>();
  const positional: string[] = [];
  let switchesEnded = false;
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i] ?? '';
    if (!switchesEnded && arg === '--') {
      switchesEnded = true;
      continue;
    }
    const prefix = switchesEnded ? '' : arg.startsWith('--') ? '--' : arg.startsWith('-') ? '-' : arg.startsWith('/') ? '/' : '';
    const rest = arg.slice(prefix.length);
    const eq = rest.indexOf('=');
    const rawName = eq >= 0 ? rest.slice(0, eq) : rest;
    // A switch name is letters, digits, hyphens and underscores. Anything
    // else (a Unix path such as /tmp/x, a lone dash) is an ordinary argument.
    if (prefix === '' || !/^[A-Za-z][A-Za-z0-9_-]{0,80}$/.test(rawName)) {
      positional.push(arg);
      continue;
    }
    const name = rawName.toLowerCase();
    let value: string | null = eq >= 0 ? rest.slice(eq + 1) : null;
    if (engine === 'gecko' && value === null && GECKO_VALUE_FLAGS.has(name)) {
      const next = argv[i + 1];
      if (next !== undefined && !/^(?:--?|\/)[A-Za-z]/.test(next)) {
        value = next;
        i++;
      }
    }
    const values = switches.get(name) ?? [];
    values.push(value ?? '');
    switches.set(name, values);
  }
  // Chromium runs as the browser itself when --type is absent or empty, and a
  // repeated switch is decided by one occurrence only. So a process counts as
  // a helper process only when every --type it was given names a type.
  const types = switches.get('type');
  const isChild = engine === 'chromium' ? types !== undefined && types.every((v) => v.length > 0) : switches.has('contentproc');
  return { switches, positional, isChild };
}

/** True when the switch is present (with or without a value). */
export function hasSwitch(args: BrowserArgs, name: string): boolean {
  return args.switches.has(name);
}

/** Every value the switch was given, in order. An occurrence without a value is an empty string. */
export function switchValues(args: BrowserArgs, name: string): string[] {
  return args.switches.get(name) ?? [];
}

/** Lower-case file name without directory and without a trailing `.exe`. */
export function programName(nameOrPath: string): string {
  const base = nameOrPath.replace(/^.*[\\/]/, '').toLowerCase();
  return base.endsWith('.exe') ? base.slice(0, -4) : base;
}
