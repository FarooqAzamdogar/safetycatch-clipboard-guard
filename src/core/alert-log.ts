// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The alert log. Privacy by construction: a log record has no field that can
// hold clipboard text, a command line or a path. It holds a time, a level,
// rule ids from a fixed alphabet, an action word and, for browser alerts, the
// browser family, a process id and the cleaned file name of the program that
// started the browser. `toRecord` rebuilds every record from validated parts,
// so nothing else can ride along.

import { isRiskLevel, type RiskLevel } from 'actionguard-engine';

export type AlertKind = 'clipboard' | 'browser';

export const ALERT_ACTIONS = ['neutralized', 'warned', 'neutralize-failed', 'superseded', 'restored', 'reported', 'unchecked'] as const;
export type AlertAction = (typeof ALERT_ACTIONS)[number];

export interface AlertRecord {
  /** ISO 8601 time (UTC). */
  t: string;
  kind: AlertKind;
  level: RiskLevel;
  /** Rule ids, most important first. */
  rules: string[];
  action: AlertAction;
  /** Browser family id (`chrome`, `edge`...), browser alerts only. */
  browser?: string;
  /** Process id of the browser, browser alerts only. */
  pid?: number;
  /** File name of the program that started the browser, cleaned by {@link cleanName}. */
  parent?: string;
}

const RULE_ID_RE = /^[a-z0-9]{1,24}(?:[.-][a-z0-9]{1,24}){0,7}$/;
const ISO_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const FAMILY_RE = /^[a-z]{2,16}$/;
const MAX_RULES = 12;
const MAX_LINE = 2_000;

/** Keep only well-formed rule ids, at most twelve, without duplicates. */
export function cleanRuleIds(ids: readonly unknown[]): string[] {
  const out: string[] = [];
  for (const id of ids) {
    if (out.length >= MAX_RULES) break;
    if (typeof id === 'string' && id.length <= 64 && RULE_ID_RE.test(id) && !out.includes(id)) out.push(id);
  }
  return out;
}

/**
 * Reduce a program file name to letters, digits, spaces, dots, hyphens and
 * underscores, at most 64 characters. A process name is chosen by whoever
 * starts the process, so it is treated as hostile text.
 */
export function cleanName(name: string): string {
  const base = name.replace(/^.*[\\/]/, '').slice(0, 64);
  const cleaned = base.replace(/[^A-Za-z0-9 ._-]/g, '_').trim();
  return cleaned.length > 0 ? cleaned : '_';
}

/** Build a record from untrusted parts. Returns null when a required part is not valid. */
export function toRecord(input: Readonly<Record<string, unknown>>): AlertRecord | null {
  const { t, kind, level, rules, action, browser, pid, parent } = input;
  if (typeof t !== 'string' || !ISO_TIME_RE.test(t)) return null;
  if (kind !== 'clipboard' && kind !== 'browser') return null;
  if (typeof level !== 'string' || !isRiskLevel(level)) return null;
  if (typeof action !== 'string' || !(ALERT_ACTIONS as readonly string[]).includes(action)) return null;
  if (!Array.isArray(rules)) return null;
  const record: AlertRecord = { t, kind, level, rules: cleanRuleIds(rules), action: action as AlertAction };
  if (kind === 'browser') {
    if (typeof browser === 'string' && FAMILY_RE.test(browser)) record.browser = browser;
    if (typeof pid === 'number' && Number.isInteger(pid) && pid > 0 && pid < 2 ** 31) record.pid = pid;
    if (typeof parent === 'string' && parent.length > 0) record.parent = cleanName(parent);
  }
  return record;
}

/** One log line (JSON followed by a newline). */
export function formatLogLine(record: AlertRecord): string {
  const clean = toRecord(record as unknown as Record<string, unknown>);
  if (!clean) throw new Error('invalid alert record');
  return `${JSON.stringify(clean)}\n`;
}

/** Parse one log line. Lines that are damaged or were edited into something else give null. */
export function parseLogLine(line: string): AlertRecord | null {
  const trimmed = line.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_LINE || trimmed[0] !== '{') return null;
  try {
    const value: unknown = JSON.parse(trimmed);
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
    return toRecord(value as Record<string, unknown>);
  } catch {
    return null;
  }
}

/** Parse log text and return the last `count` valid records, oldest first. */
export function parseRecent(text: string, count: number): AlertRecord[] {
  const records: AlertRecord[] = [];
  for (const line of text.split('\n')) {
    const record = parseLogLine(line);
    if (record) records.push(record);
  }
  return count > 0 ? records.slice(-count) : [];
}
