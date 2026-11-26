// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Settings. The settings file is treated like any other input: it may be
// missing, damaged, huge or edited by another program. Invalid values fall
// back to the defaults and are reported; they never stop the guard.

import { isUiLocale, UI_LOCALES } from './i18n/index.ts';
import type { NotifyStyle } from './platform/adapter.ts';

export type GuardMode = 'neutralize' | 'warn' | 'off';

export interface Config {
  /**
   * What to do with a dangerous command on the clipboard.
   * `neutralize` (default): replace it with a one-line warning and notify.
   * `warn`: notify only. `off`: do not look at the clipboard.
   */
  mode: GuardMode;
  /** Watch for browsers started in remote-control mode. */
  browserWatch: boolean;
  /** How alerts are shown. `toast` falls back to a window when notifications are turned off. */
  notify: NotifyStyle;
  /** `auto` (follow the system) or one of the catalog languages. */
  language: string;
  /** How often the clipboard is looked at, in milliseconds. */
  clipboardIntervalMs: number;
  /** How often the list of browser processes is looked at, in milliseconds. */
  browserIntervalMs: number;
  /** How long a blocked text is kept in memory so that it can be restored. */
  restoreMinutes: number;
}

export const DEFAULT_CONFIG: Readonly<Config> = Object.freeze({
  mode: 'neutralize',
  browserWatch: true,
  notify: 'toast',
  language: 'auto',
  clipboardIntervalMs: 250,
  browserIntervalMs: 3000,
  restoreMinutes: 10,
});

export const CONFIG_KEYS = Object.keys(DEFAULT_CONFIG) as ReadonlyArray<keyof Config>;

/** Largest settings file that is read at all. */
export const MAX_CONFIG_BYTES = 16_384;

interface KeySpec {
  /** Human-readable list of allowed values. */
  allowed: string;
  /** Parse a value typed on the command line or read from the file. Undefined means "not valid". */
  parse(value: unknown): Config[keyof Config] | undefined;
}

const oneOf = <T extends string>(values: readonly T[]): KeySpec => ({
  allowed: values.join(' | '),
  parse: (v) => (typeof v === 'string' && (values as readonly string[]).includes(v.toLowerCase()) ? (v.toLowerCase() as T) : undefined),
});

const integer = (min: number, max: number): KeySpec => ({
  allowed: `${min} to ${max}`,
  parse: (v) => {
    const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d{1,7}$/.test(v.trim()) ? Number(v.trim()) : Number.NaN;
    return Number.isInteger(n) && n >= min && n <= max ? n : undefined;
  },
});

const onOff: KeySpec = {
  allowed: 'on | off',
  parse: (v) => {
    if (typeof v === 'boolean') return v;
    if (typeof v !== 'string') return undefined;
    const s = v.toLowerCase();
    if (s === 'on' || s === 'true' || s === 'yes') return true;
    if (s === 'off' || s === 'false' || s === 'no') return false;
    return undefined;
  },
};

const SPECS: Readonly<Record<keyof Config, KeySpec>> = {
  mode: oneOf(['neutralize', 'warn', 'off'] as const),
  browserWatch: onOff,
  notify: oneOf(['toast', 'window', 'both'] as const),
  language: {
    allowed: `auto | ${UI_LOCALES.join(' | ')}`,
    parse: (v) => (typeof v === 'string' && (v.toLowerCase() === 'auto' || isUiLocale(v.toLowerCase())) ? v.toLowerCase() : undefined),
  },
  clipboardIntervalMs: integer(100, 2000),
  browserIntervalMs: integer(1000, 60000),
  restoreMinutes: integer(1, 60),
};

/** Find a setting name without caring about upper and lower case. */
export function findKey(name: string): keyof Config | undefined {
  const lower = name.toLowerCase();
  return CONFIG_KEYS.find((k) => k.toLowerCase() === lower);
}

export function allowedValues(key: keyof Config): string {
  return SPECS[key].allowed;
}

export interface ParsedConfig {
  config: Config;
  /** Names of settings (or `file`) that were not valid and were replaced by defaults. */
  problems: string[];
}

/** Build a configuration from whatever a settings file contained. */
export function parseConfig(raw: unknown): ParsedConfig {
  const config: Config = { ...DEFAULT_CONFIG };
  const problems: string[] = [];
  if (raw === undefined) return { config, problems };
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { config, problems: ['file'] };
  const source = raw as Record<string, unknown>;
  for (const key of CONFIG_KEYS) {
    if (!Object.hasOwn(source, key)) continue;
    const parsed = SPECS[key].parse(source[key]);
    if (parsed === undefined) problems.push(key);
    else (config as unknown as Record<string, unknown>)[key] = parsed;
  }
  for (const key of Object.keys(source)) {
    if (!CONFIG_KEYS.includes(key as keyof Config) && problems.length < 20) problems.push(key.slice(0, 40).replace(/[^A-Za-z0-9_.-]/g, '_'));
  }
  return { config, problems };
}

/** Parse the text of a settings file. */
export function parseConfigText(text: string | undefined): ParsedConfig {
  if (text === undefined) return parseConfig(undefined);
  if (text.length > MAX_CONFIG_BYTES) return { config: { ...DEFAULT_CONFIG }, problems: ['file'] };
  try {
    return parseConfig(JSON.parse(text) as unknown);
  } catch {
    return { config: { ...DEFAULT_CONFIG }, problems: ['file'] };
  }
}

export type SetResult = { ok: true; config: Config; key: keyof Config } | { ok: false; reason: 'unknown-key' | 'invalid-value'; key?: keyof Config };

/** Change one setting from a command-line value. */
export function setConfigValue(config: Config, name: string, value: string): SetResult {
  const key = findKey(name);
  if (!key) return { ok: false, reason: 'unknown-key' };
  const parsed = SPECS[key].parse(value);
  if (parsed === undefined) return { ok: false, reason: 'invalid-value', key };
  return { ok: true, key, config: { ...config, [key]: parsed } };
}

/** The settings file content for a configuration. */
export function serializeConfig(config: Config): string {
  return `${JSON.stringify(config, null, 2)}\n`;
}

/** How a value is shown on the command line (`on`/`off` instead of true/false). */
export function displayValue(config: Config, key: keyof Config): string {
  const value = config[key];
  return typeof value === 'boolean' ? (value ? 'on' : 'off') : String(value);
}

/** True when changing from `before` to `after` gives less protection (needs a deliberate confirmation). */
export function weakens(before: Config, after: Config): boolean {
  const rank: Record<GuardMode, number> = { neutralize: 2, warn: 1, off: 0 };
  return rank[after.mode] < rank[before.mode] || (before.browserWatch && !after.browserWatch);
}
