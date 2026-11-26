// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Files in the per-user data folder: settings, the alert log, a small
// operational log, the status file of the running guard, its lock, and the
// request files the command line uses to talk to it.
//
// Nothing written here ever contains clipboard text, a command line or a
// path taken from another program. Every file read here is treated as
// possibly damaged or edited by someone else: sizes are capped and shapes are
// checked.

import { randomBytes } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmdirSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { isRiskLevel, type RiskLevel } from 'actionguard-engine';

import { MAX_CONFIG_BYTES, parseConfigText, serializeConfig, type Config, type ParsedConfig } from './config.ts';
import { cleanRuleIds, formatLogLine, parseRecent, type AlertRecord } from './core/alert-log.ts';
import { FILES } from './paths.ts';

export const MAX_ALERT_LOG_BYTES = 512 * 1024;
export const MAX_SERVICE_LOG_BYTES = 256 * 1024;
/** A running guard writes its status at least this often; older means it is gone. */
export const STALE_AFTER_MS = 20_000;
/** Requests older than this are ignored, so an old "restore" can never fire late. */
export const CONTROL_MAX_AGE_MS = 30_000;

export type ControlCommand = 'stop' | 'restore';

export interface ControlRequest {
  id: string;
  cmd: ControlCommand;
}

export interface ControlResponse {
  ok: boolean;
  /** Short result word, for example `stopped`, `restored`, `nothing`, `expired`, `failed`. */
  code: string;
}

export interface StatusCounters {
  copies: number;
  private: number;
  dropped: number;
  checked: number;
  alerts: number;
  neutralized: number;
  browserAlerts: number;
}

export interface StatusFile {
  v: 1;
  version: string;
  pid: number;
  state: 'running' | 'stopped';
  startedAt: string;
  heartbeatAt: string;
  helper: string;
  helperRestarts: number;
  mode: string;
  browserWatch: boolean;
  /** False while another program holds the clipboard open and it cannot be read. */
  clipboardReadable: boolean;
  counters: StatusCounters;
  lastAlertAt: string | null;
  /** What can be restored (no text): time, expiry, level and rule ids. */
  blocked: { at: string; until: string; level: RiskLevel; rules: string[] } | null;
}

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const isIso = (v: unknown): v is string => typeof v === 'string' && ISO_RE.test(v);
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v < 1e12;
const WORD_RE = /^[a-z-]{1,24}$/;

/** Validate what a status file contained. Anything unexpected gives null. */
export function parseStatus(text: string): StatusFile | null {
  if (text.length > 8_192) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (r['v'] !== 1 || !isCount(r['pid']) || (r['state'] !== 'running' && r['state'] !== 'stopped')) return null;
  if (!isIso(r['startedAt']) || !isIso(r['heartbeatAt'])) return null;
  if (typeof r['version'] !== 'string' || !/^[0-9A-Za-z.+-]{1,24}$/.test(r['version'])) return null;
  if (typeof r['helper'] !== 'string' || !WORD_RE.test(r['helper']) || !isCount(r['helperRestarts'])) return null;
  if (typeof r['mode'] !== 'string' || !WORD_RE.test(r['mode']) || typeof r['browserWatch'] !== 'boolean' || typeof r['clipboardReadable'] !== 'boolean') return null;
  const c = r['counters'];
  if (typeof c !== 'object' || c === null) return null;
  const cc = c as Record<string, unknown>;
  const names = ['copies', 'private', 'dropped', 'checked', 'alerts', 'neutralized', 'browserAlerts'] as const;
  if (!names.every((n) => isCount(cc[n]))) return null;
  const counters = Object.fromEntries(names.map((n) => [n, cc[n] as number])) as unknown as StatusCounters;
  const lastAlertAt = r['lastAlertAt'] === null ? null : isIso(r['lastAlertAt']) ? r['lastAlertAt'] : undefined;
  if (lastAlertAt === undefined) return null;
  let blocked: StatusFile['blocked'] = null;
  const b = r['blocked'];
  if (b !== null) {
    if (typeof b !== 'object' || b === undefined) return null;
    const bb = b as Record<string, unknown>;
    if (!isIso(bb['at']) || !isIso(bb['until']) || typeof bb['level'] !== 'string' || !isRiskLevel(bb['level']) || !Array.isArray(bb['rules'])) return null;
    blocked = { at: bb['at'], until: bb['until'], level: bb['level'], rules: cleanRuleIds(bb['rules']) };
  }
  return {
    v: 1,
    version: r['version'],
    pid: r['pid'],
    state: r['state'],
    startedAt: r['startedAt'],
    heartbeatAt: r['heartbeatAt'],
    helper: r['helper'],
    helperRestarts: r['helperRestarts'],
    mode: r['mode'],
    browserWatch: r['browserWatch'],
    clipboardReadable: r['clipboardReadable'],
    counters,
    lastAlertAt,
    blocked,
  };
}

/** True when a status file describes a guard that is alive right now. */
export function isAlive(status: StatusFile | null, nowMs: number, processExists: (pid: number) => boolean = defaultProcessExists): boolean {
  if (!status || status.state !== 'running') return false;
  const age = nowMs - Date.parse(status.heartbeatAt);
  if (!(age < STALE_AFTER_MS && age > -60_000)) return false;
  return processExists(status.pid);
}

function defaultProcessExists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM means "exists, but not ours to signal".
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

const REQUEST_RE = /^req-([0-9a-f]{16})\.json$/;

export class Store {
  readonly dir: string;

  constructor(dir: string) {
    this.dir = dir;
  }

  #file(name: string): string {
    return path.join(this.dir, name);
  }

  /** Create the data folder (and the request folder) if they are missing. */
  ensure(): void {
    mkdirSync(this.#file(FILES.control), { recursive: true, mode: 0o700 });
  }

  #writeAtomic(file: string, text: string): void {
    const temp = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    writeFileSync(temp, text, { encoding: 'utf8', mode: 0o600 });
    try {
      renameSync(temp, file);
    } catch (error) {
      rmSync(temp, { force: true });
      throw error;
    }
  }

  #readCapped(file: string, maxBytes: number): string | undefined {
    try {
      if (statSync(file).size > maxBytes) return undefined;
      return readFileSync(file, 'utf8');
    } catch {
      return undefined;
    }
  }

  // ---- settings -----------------------------------------------------------

  readConfig(): ParsedConfig {
    const file = this.#file(FILES.config);
    if (!existsSync(file)) return parseConfigText(undefined);
    const text = this.#readCapped(file, MAX_CONFIG_BYTES);
    // An unreadable or oversized file is a problem to report, not "no file".
    return parseConfigText(text ?? 'x'.repeat(MAX_CONFIG_BYTES + 1));
  }

  writeConfig(config: Config): void {
    this.ensure();
    this.#writeAtomic(this.#file(FILES.config), serializeConfig(config));
  }

  /** Changes whenever the settings file changes (used to notice edits while running). */
  configStamp(): string {
    try {
      const s = statSync(this.#file(FILES.config));
      return `${s.mtimeMs}:${s.size}`;
    } catch {
      return 'none';
    }
  }

  // ---- logs ---------------------------------------------------------------

  #appendCapped(file: string, line: string, maxBytes: number): void {
    try {
      if (statSync(file).size + line.length > maxBytes) renameSync(file, `${file}.1`);
    } catch {
      // No file yet.
    }
    appendFileSync(file, line, { encoding: 'utf8', mode: 0o600 });
  }

  /** Append one alert. The record is rebuilt from validated parts first (alert-log.ts). */
  appendAlert(record: AlertRecord): void {
    this.#appendCapped(this.#file(FILES.alerts), formatLogLine(record), MAX_ALERT_LOG_BYTES);
  }

  /** The most recent alerts, oldest first. */
  readAlerts(count: number): AlertRecord[] {
    const current = this.#readCapped(this.#file(FILES.alerts), MAX_ALERT_LOG_BYTES * 2) ?? '';
    let records = parseRecent(current, count);
    if (records.length < count) {
      const older = this.#readCapped(`${this.#file(FILES.alerts)}.1`, MAX_ALERT_LOG_BYTES * 2);
      if (older) records = [...parseRecent(older, count - records.length), ...records];
    }
    return records;
  }

  /**
   * Append a line to the operational log (start, stop, helper restarts).
   * `event` is a fixed word and `detail` a short code: never free text.
   */
  appendService(timeIso: string, event: string, detail = ''): void {
    const clean = (s: string): string => s.replace(/[^A-Za-z0-9 ._:=+-]/g, '_').slice(0, 120);
    try {
      this.#appendCapped(this.#file(FILES.service), `${timeIso} ${clean(event)}${detail ? ` ${clean(detail)}` : ''}\n`, MAX_SERVICE_LOG_BYTES);
    } catch {
      // The operational log is best effort.
    }
  }

  // ---- status and lock ----------------------------------------------------

  writeStatus(status: StatusFile): void {
    this.#writeAtomic(this.#file(FILES.status), `${JSON.stringify(status)}\n`);
  }

  readStatus(): StatusFile | null {
    const text = this.#readCapped(this.#file(FILES.status), 8_192);
    return text === undefined ? null : parseStatus(text);
  }

  /**
   * Become the one running guard for this user. Returns the process id of
   * the guard that is already running, or null when the lock was taken.
   */
  acquireLock(nowMs: number, processExists?: (pid: number) => boolean): number | null {
    this.ensure();
    const file = this.#file(FILES.lock);
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const fd = openSync(file, 'wx', 0o600);
        try {
          writeFileSync(fd, `${process.pid}\n`);
        } finally {
          closeSync(fd);
        }
        return null;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
        const status = this.readStatus();
        if (status && isAlive(status, nowMs, processExists)) return status.pid;
        // Left behind by a guard that did not get to clean up.
        rmSync(file, { force: true });
      }
    }
    throw new Error('could not take the lock');
  }

  releaseLock(): void {
    rmSync(this.#file(FILES.lock), { force: true });
  }

  // ---- requests from the command line to the running guard ----------------

  /** Ask the running guard to do something. Returns the request id. */
  submitControl(cmd: ControlCommand, nowMs: number): string {
    this.ensure();
    const id = randomBytes(8).toString('hex');
    this.#writeAtomic(path.join(this.#file(FILES.control), `req-${id}.json`), `${JSON.stringify({ v: 1, cmd, at: new Date(nowMs).toISOString() })}\n`);
    return id;
  }

  /** Take the pending requests (each is removed as it is read). Old or malformed ones are discarded. */
  takeControlRequests(nowMs: number): ControlRequest[] {
    const dir = this.#file(FILES.control);
    let names: string[];
    try {
      names = readdirSync(dir);
    } catch {
      return [];
    }
    const requests: ControlRequest[] = [];
    for (const name of names.slice(0, 64)) {
      const match = REQUEST_RE.exec(name);
      if (!match) continue;
      const file = path.join(dir, name);
      const text = this.#readCapped(file, 512);
      rmSync(file, { force: true });
      if (text === undefined) continue;
      try {
        const raw = JSON.parse(text) as Record<string, unknown>;
        const cmd = raw['cmd'];
        const at = raw['at'];
        if (raw['v'] !== 1 || (cmd !== 'stop' && cmd !== 'restore') || !isIso(at)) continue;
        const age = nowMs - Date.parse(at);
        if (age > CONTROL_MAX_AGE_MS || age < -CONTROL_MAX_AGE_MS) continue;
        requests.push({ id: match[1] ?? '', cmd });
      } catch {
        // Not a request.
      }
    }
    return requests;
  }

  respondControl(id: string, response: ControlResponse): void {
    if (!/^[0-9a-f]{16}$/.test(id)) return;
    try {
      this.#writeAtomic(path.join(this.#file(FILES.control), `res-${id}.json`), `${JSON.stringify({ v: 1, ok: response.ok, code: response.code.replace(/[^a-z-]/g, '').slice(0, 24) })}\n`);
    } catch {
      // The asker will time out.
    }
  }

  /** Read (and remove) the answer to a request, if it has arrived. */
  takeControlResponse(id: string): ControlResponse | null {
    if (!/^[0-9a-f]{16}$/.test(id)) return null;
    const file = path.join(this.#file(FILES.control), `res-${id}.json`);
    const text = this.#readCapped(file, 512);
    if (text === undefined) return null;
    rmSync(file, { force: true });
    try {
      const raw = JSON.parse(text) as Record<string, unknown>;
      if (raw['v'] !== 1 || typeof raw['ok'] !== 'boolean' || typeof raw['code'] !== 'string' || !/^[a-z-]{0,24}$/.test(raw['code'])) return null;
      return { ok: raw['ok'], code: raw['code'] };
    } catch {
      return null;
    }
  }

  /** Remove a request that nobody answered. */
  withdrawControl(id: string): void {
    if (/^[0-9a-f]{16}$/.test(id)) rmSync(path.join(this.#file(FILES.control), `req-${id}.json`), { force: true });
  }

  /** Throw away every pending request and answer (done when a guard starts). */
  purgeControl(): void {
    const dir = this.#file(FILES.control);
    try {
      for (const name of readdirSync(dir).slice(0, 500)) {
        if (/^(?:req|res)-[0-9a-f]{16}\.json$/.test(name) || name.endsWith('.tmp')) unlinkSync(path.join(dir, name));
      }
    } catch {
      // Nothing to purge.
    }
  }

  /**
   * Delete the settings and logs. Only the files this program creates are
   * removed, by name; the folders are removed only when that leaves them
   * empty. A mistaken data-folder setting can therefore never delete anything
   * else.
   */
  removeAll(): void {
    this.purgeControl();
    const names = [FILES.config, FILES.alerts, `${FILES.alerts}.1`, FILES.service, `${FILES.service}.1`, FILES.status, FILES.lock];
    for (const name of names) rmSync(this.#file(name), { force: true });
    for (const folder of [this.#file(FILES.control), this.dir]) {
      try {
        rmdirSync(folder);
      } catch {
        // Not empty (or already gone): leave it.
      }
    }
  }
}
