// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The browser remote-control launch watcher. It receives the browser
// processes the platform layer found, judges each new browser launch once
// (launch-score.ts), writes medium and higher to the alert log, and notifies
// the person for high and critical.
//
// Privacy: command lines and paths are looked at in memory only. The log gets
// rule ids, the browser family, the process id and the cleaned file name of
// the program that started the browser.

import { levelRank, type RiskLevel } from 'actionguard-engine';

import type { Config } from '../config.ts';
import type { BrowserProcessEvent, NotifyRequest, NotifyResult } from '../platform/adapter.ts';
import type { AlertRecord } from './alert-log.ts';
import { browserAlert } from './alert-text.ts';
import { familyOf, type BrowserFamily, type EnvInfo } from './browsers.ts';
import { parseBrowserArgs, splitCommandLine, type BrowserEngine } from './cmdline.ts';
import { assessLaunch, detectSignals, inspectableDirs, isInteresting, type ParentKind, type ProfileFacts, type ProfileKind } from './launch-score.ts';

/** Looks at a profile folder on disk. Sizes and dates only. */
export interface ProfileInspector {
  inspect(directory: string, engine: BrowserEngine): Promise<ProfileFacts>;
}

export interface LaunchAlert {
  level: RiskLevel;
  rules: string[];
  family: BrowserFamily;
  pid: number;
  profile: ProfileKind;
  parent: ParentKind;
  /** File name of the program that started the browser (not cleaned), or null. */
  parentName: string | null;
  notified: boolean;
}

export interface WatcherDeps {
  inspector: ProfileInspector;
  /** The engine's level for a command line (used for shells that started a browser). */
  rateCommand(commandLine: string): RiskLevel;
  notify(request: NotifyRequest): Promise<NotifyResult>;
  log(record: AlertRecord): void;
  now(): number;
  config(): Config;
  locale(): string;
  env: EnvInfo;
  report?(alert: LaunchAlert): void;
}

export interface WatcherCounters {
  /** Browser processes reported by the platform. */
  processes: number;
  /** Of those, browsers themselves (not their helper processes). */
  browsers: number;
  /** Launches rated medium or higher. */
  flagged: number;
  /** Launches the person was notified about. */
  alerts: number;
}

/** At most one notification per browser in this time. */
export const NOTIFY_GAP_MS = 30_000;
const LOG_WINDOW_MS = 10 * 60_000;
const LOG_MAX_PER_WINDOW = 30;
const MAX_TRACKED = 5_000;

export class BrowserWatcher {
  readonly counters: WatcherCounters = { processes: 0, browsers: 0, flagged: 0, alerts: 0 };
  lastAlertAt: number | null = null;
  #deps: WatcherDeps;
  /** Browser processes seen so far: process id to family id. */
  #known = new Map<number, string>();
  /** Launches already judged (process id and start time). */
  #judged = new Set<string>();
  #lastNotify = new Map<string, number>();
  #logTimes: number[] = [];
  #queue: Promise<unknown> = Promise.resolve();

  constructor(deps: WatcherDeps) {
    this.#deps = deps;
  }

  /** Handle a batch of newly seen browser processes. Batches are processed in order. Never throws. */
  handle(events: readonly BrowserProcessEvent[]): Promise<LaunchAlert[]> {
    const run = this.#queue.then(() => this.#process(events)).catch(() => [] as LaunchAlert[]);
    this.#queue = run;
    return run;
  }

  async #process(events: readonly BrowserProcessEvent[]): Promise<LaunchAlert[]> {
    const alerts: LaunchAlert[] = [];
    if (!this.#deps.config().browserWatch) return alerts;
    // Remember every browser process first, so that "started by the browser
    // itself" is recognised whatever order the batch is in.
    for (const { process } of events) {
      const family = familyOf(process.name);
      if (family) this.#remember(process.pid, family.id);
    }
    for (const event of events) {
      try {
        const alert = await this.#judge(event);
        if (alert) alerts.push(alert);
      } catch {
        // One unreadable process must not hide the others.
      }
    }
    return alerts;
  }

  async #judge(event: BrowserProcessEvent): Promise<LaunchAlert | null> {
    const { process, ancestors } = event;
    const family = familyOf(process.name);
    if (!family) return null;
    this.counters.processes++;
    const key = `${process.pid}:${process.createdMs ?? 0}`;
    if (this.#judged.has(key)) return null;
    if (this.#judged.size >= MAX_TRACKED) this.#judged.clear();
    this.#judged.add(key);
    if (!process.commandLine) return null;

    const args = parseBrowserArgs(family.engine, splitCommandLine(process.commandLine));
    if (args.isChild) return null;
    this.counters.browsers++;
    if (!isInteresting(detectSignals(family, args))) return null;

    const facts = new Map<string, ProfileFacts>();
    for (const directory of inspectableDirs(family, args)) {
      try {
        facts.set(directory, await this.#deps.inspector.inspect(directory, family.engine));
      } catch {
        // Unknown folder facts only make the verdict less specific.
      }
    }
    const now = this.#deps.now();
    const verdict = assessLaunch({
      family,
      args,
      exePath: process.path,
      facts,
      ancestors,
      parentIsBrowser: ancestors.length === 0 && this.#known.get(process.parentPid) === family.id,
      startedMs: process.createdMs,
      env: this.#deps.env,
      rateCommand: this.#deps.rateCommand,
      nowMs: now,
    });
    if (!verdict || levelRank(verdict.level) < levelRank('medium')) return null;

    this.counters.flagged++;
    this.#logTimes = this.#logTimes.filter((t) => now - t < LOG_WINDOW_MS);
    if (this.#logTimes.length < LOG_MAX_PER_WINDOW) {
      this.#logTimes.push(now);
      try {
        const record: AlertRecord = { t: new Date(now).toISOString(), kind: 'browser', level: verdict.level, rules: verdict.rules, action: 'reported', browser: family.id, pid: process.pid };
        if (verdict.parentName) record.parent = verdict.parentName;
        this.#deps.log(record);
      } catch {
        // A full disk must not stop the watcher.
      }
    }

    let notified = false;
    if (levelRank(verdict.level) >= levelRank('high')) {
      const last = this.#lastNotify.get(family.id);
      if (last === undefined || now - last >= NOTIFY_GAP_MS) {
        this.#lastNotify.set(family.id, now);
        this.counters.alerts++;
        this.lastAlertAt = now;
        try {
          const result = await this.#deps.notify(
            browserAlert({
              locale: this.#deps.locale(),
              browserName: family.display,
              profile: verdict.profile === 'real' ? 'real' : verdict.profile === 'copy-suspected' ? 'copy' : 'other',
              parentName: verdict.parentName,
              style: this.#deps.config().notify,
            }),
          );
          notified = result.delivered;
        } catch {
          notified = false;
        }
      }
    }
    const alert: LaunchAlert = { level: verdict.level, rules: verdict.rules, family, pid: process.pid, profile: verdict.profile, parent: verdict.parent, parentName: verdict.parentName, notified };
    this.#deps.report?.(alert);
    return alert;
  }

  #remember(pid: number, familyId: string): void {
    if (this.#known.size >= MAX_TRACKED) {
      let drop = MAX_TRACKED / 2;
      for (const key of this.#known.keys()) {
        if (drop-- <= 0) break;
        this.#known.delete(key);
      }
    }
    this.#known.set(pid, familyId);
  }
}
