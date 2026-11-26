// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The clipboard paste-and-run guard. Pure decision logic: everything it needs
// from the outside world (analysis, clipboard, notifications, log, clock,
// settings) is passed in, so every path can be tested without Windows.
//
// What happens to clipboard text here:
//   - It is never logged, printed or written to disk.
//   - Private content (password managers) is not looked at at all.
//   - Text that does not look like a command is dropped at once.
//   - Only when a dangerous command was replaced is its text kept, in memory,
//     for a limited time, so that the person can deliberately restore it.

import { createHash, randomBytes } from 'node:crypto';

import { levelRank, type RiskLevel, type Verdict } from 'actionguard-engine';

import type { Config } from '../config.ts';
import { neutralText } from '../i18n/index.ts';
import type { ClipboardEvent, NotifyRequest, NotifyResult, SetClipboardOptions, SetClipboardResult } from '../platform/adapter.ts';
import { CLIPBOARD_TEXT_CAP } from '../product.ts';
import { cleanRuleIds, type AlertAction, type AlertRecord } from './alert-log.ts';
import { clipboardAlert, type ClipboardOutcome } from './alert-text.ts';
import { analysisWindows, privacyReason, SELF_PROTECT_RULE, weakensGuard } from './clipboard-policy.ts';
import { looksLikeCommand, type PrefilterReason } from './prefilter.ts';

export type GuardAction =
  /** The guard is switched off. */
  | 'off'
  /** No text on the clipboard. */
  | 'none'
  /** Marked private by the application that copied it; not read. */
  | 'private'
  /** Does not look like a command; not analysed. */
  | 'dropped'
  /** Analysed; below the alert threshold. */
  | 'clean'
  /** The analysis failed. This is not "safe". */
  | 'unchecked'
  | 'neutralized'
  | 'warned'
  | 'neutralize-failed'
  /** Dangerous, but the clipboard had already changed again before it could be replaced. */
  | 'superseded';

export interface GuardOutcome {
  action: GuardAction;
  level?: RiskLevel;
  rules?: string[];
  /** The same text was reported moments ago; it was handled again without a second alert. */
  repeated?: boolean;
  /** Whether the person was shown a notification or window. */
  notified?: boolean;
  /** Why the pre-filter dropped the text. */
  prefilter?: PrefilterReason;
}

export interface GuardCounters {
  /** Clipboard changes reported with text. */
  events: number;
  private: number;
  dropped: number;
  analysed: number;
  alerts: number;
  neutralized: number;
  repeats: number;
  unchecked: number;
}

export interface BlockedInfo {
  at: number;
  expiresAt: number;
  level: RiskLevel;
  rules: string[];
}

export type RestoreResult = 'restored' | 'nothing' | 'expired' | 'failed';

export interface GuardDeps {
  /** The engine's command analyzer. */
  analyze(text: string): Verdict;
  setClipboardText(text: string, options: SetClipboardOptions): Promise<SetClipboardResult>;
  notify(request: NotifyRequest): Promise<NotifyResult>;
  /** Append to the alert log. */
  log(record: AlertRecord): void;
  now(): number;
  config(): Config;
  /** Catalog language for alerts. */
  locale(): string;
  /** Told about every outcome that is worth a status line. */
  report?(outcome: GuardOutcome): void;
}

/** The same text within this time is handled again without a second alert. */
export const REPEAT_WINDOW_MS = 30_000;
const UNCHECKED_REPORT_MS = 60_000;

/** Engine rules that only recognise verification wording, not anything that runs. */
const LURE_ONLY_RULES: ReadonlySet<string> = new Set(['cmd.fake-verification-text']);

export interface Assessment {
  level: RiskLevel;
  rules: string[];
  /** The analysis failed part-way: the result is "could not check", not "safe". */
  incomplete: boolean;
  /** The engine's most serious verdict (for showing details to the person who asked). */
  verdict: Verdict | null;
}

/**
 * Analyse text as a possible command. Long text is checked in several
 * pieces; the most serious result counts. A command that would switch off or
 * weaken this program is rated high even when the engine sees nothing in it.
 */
export function assessClipboardText(text: string, analyze: (text: string) => Verdict): Assessment {
  const selfTamper = weakensGuard(text);
  let worst: Verdict | null = null;
  let incomplete = false;
  for (const piece of analysisWindows(text)) {
    const verdict = analyze(piece);
    if (verdict.meta?.['incomplete'] === true) incomplete = true;
    if (!worst || levelRank(verdict.level) > levelRank(worst.level) || (verdict.level === worst.level && verdict.score > worst.score)) worst = verdict;
  }
  let level: RiskLevel = worst?.level ?? 'safe';
  const ids: string[] = worst ? worst.findings.map((f) => f.ruleId) : [];
  // The engine rates "I am not a robot" wording as high wherever it appears,
  // also in an ordinary sentence. That wording next to a command is a strong
  // sign of an attack; on its own, with nothing command-like around it, it is
  // just text, and replacing it on the clipboard would be a false alarm.
  //
  // The engine also rates the links inside the text. A risky link on its own
  // ("see http://203.0.113.5/update.exe") is not a paste-and-run command, and
  // telling someone "a dangerous command was removed" would be wrong. So the
  // guard acts only when at least one command rule fired.
  if (worst && levelRank(level) >= levelRank('high')) {
    const command = worst.findings.filter((f) => f.ruleId.startsWith('cmd.') && levelRank(f.severity) >= levelRank('medium'));
    if (command.length === 0) level = 'medium';
    else if (command.every((f) => LURE_ONLY_RULES.has(f.ruleId)) && !looksLikeCommand(text, { ignoreLure: true }).pass) level = 'medium';
  }
  if (selfTamper) {
    ids.unshift(SELF_PROTECT_RULE);
    if (levelRank(level) < levelRank('high')) level = 'high';
  }
  return { level, rules: cleanRuleIds(ids), incomplete, verdict: worst };
}

export class ClipboardGuard {
  readonly counters: GuardCounters = { events: 0, private: 0, dropped: 0, analysed: 0, alerts: 0, neutralized: 0, repeats: 0, unchecked: 0 };
  #deps: GuardDeps;
  #blocked: (BlockedInfo & { text: string }) | null = null;
  #lastAlert: { key: string; at: number } | null = null;
  #lastUncheckedReport = Number.NEGATIVE_INFINITY;
  #queue: Promise<unknown> = Promise.resolve();
  #salt = randomBytes(16);
  lastAlertAt: number | null = null;

  constructor(deps: GuardDeps) {
    this.#deps = deps;
  }

  /**
   * Handle one clipboard change. Events are processed one after another, in
   * the order they arrive. Never throws.
   */
  handle(event: ClipboardEvent): Promise<GuardOutcome> {
    const run = this.#queue.then(() => this.#process(event));
    this.#queue = run.catch(() => undefined);
    return run;
  }

  /** What can currently be restored, if anything. */
  blockedInfo(): BlockedInfo | null {
    this.expire();
    if (!this.#blocked) return null;
    const { at, expiresAt, level, rules } = this.#blocked;
    return { at, expiresAt, level, rules: [...rules] };
  }

  /** Forget the blocked text once its time is up. Called regularly by the service. */
  expire(): void {
    if (this.#blocked && this.#deps.now() >= this.#blocked.expiresAt) this.#blocked = null;
  }

  /** Forget the blocked text now (shutdown). */
  forget(): void {
    this.#blocked = null;
  }

  /**
   * Put the last blocked text back on the clipboard. The caller is
   * responsible for the deliberate confirmation step.
   */
  async restore(): Promise<RestoreResult> {
    const blocked = this.#blocked;
    if (!blocked) return 'nothing';
    if (this.#deps.now() >= blocked.expiresAt) {
      this.#blocked = null;
      return 'expired';
    }
    try {
      await this.#deps.setClipboardText(blocked.text, { markPrivate: false });
    } catch {
      return 'failed';
    }
    this.#blocked = null;
    this.#log('restored', blocked.level, blocked.rules);
    return 'restored';
  }

  async #process(event: ClipboardEvent): Promise<GuardOutcome> {
    try {
      return await this.#decide(event);
    } catch {
      // Fail safe: an internal error is "could not check", never "safe".
      return this.#unchecked();
    }
  }

  async #decide(event: ClipboardEvent): Promise<GuardOutcome> {
    const config = this.#deps.config();
    if (config.mode === 'off') return { action: 'off' };
    if (event.kind === 'private' || privacyReason(event) !== null) {
      this.counters.private++;
      return { action: 'private' };
    }
    const text = event.text;
    if (event.kind !== 'text' || typeof text !== 'string' || text.length === 0) return { action: 'none' };
    this.counters.events++;

    const filter = looksLikeCommand(text);
    if (!filter.pass) {
      this.counters.dropped++;
      return { action: 'dropped', prefilter: filter.reason };
    }

    this.counters.analysed++;
    const assessment = assessClipboardText(text, this.#deps.analyze);
    if (levelRank(assessment.level) < levelRank('high')) {
      if (assessment.incomplete) return this.#unchecked();
      return { action: 'clean', level: assessment.level };
    }

    const now = this.#deps.now();
    const key = createHash('sha256').update(this.#salt).update(text, 'utf8').digest('base64');
    const repeated = this.#lastAlert !== null && this.#lastAlert.key === key && now - this.#lastAlert.at < REPEAT_WINDOW_MS;
    this.#lastAlert = { key, at: now };
    const { level, rules } = assessment;

    let action: GuardAction;
    let alertText: ClipboardOutcome;
    if (config.mode === 'neutralize') {
      let replaced = false;
      let failed = false;
      try {
        replaced = (await this.#deps.setClipboardText(neutralText(this.#deps.locale()), { markPrivate: true, ifSeq: event.seq })).replaced;
      } catch {
        failed = true;
      }
      if (failed) {
        action = 'neutralize-failed';
        alertText = 'failed';
      } else if (!replaced) {
        // The person (or the page) has already copied something else. That new
        // content is reported separately; there is nothing to remove.
        if (!repeated) this.#log('superseded', level, rules);
        return { action: 'superseded', level, rules, repeated };
      } else {
        action = 'neutralized';
        alertText = 'neutralized';
        this.counters.neutralized++;
        const keepMs = config.restoreMinutes * 60_000;
        this.#blocked = { text: text.length > CLIPBOARD_TEXT_CAP ? text.slice(0, CLIPBOARD_TEXT_CAP) : text, at: now, expiresAt: now + keepMs, level, rules };
      }
    } else {
      action = 'warned';
      alertText = 'warned';
    }

    if (repeated) {
      this.counters.repeats++;
      return { action, level, rules, repeated: true, notified: false };
    }

    this.counters.alerts++;
    this.lastAlertAt = now;
    this.#log(action === 'neutralized' ? 'neutralized' : action === 'warned' ? 'warned' : 'neutralize-failed', level, rules);
    let notified = false;
    try {
      const result = await this.#deps.notify(clipboardAlert({ locale: this.#deps.locale(), outcome: alertText, ruleIds: rules, restoreMinutes: config.restoreMinutes, style: config.notify }));
      notified = result.delivered;
    } catch {
      notified = false;
    }
    const outcome: GuardOutcome = { action, level, rules, repeated: false, notified };
    this.#deps.report?.(outcome);
    return outcome;
  }

  #unchecked(): GuardOutcome {
    this.counters.unchecked++;
    const outcome: GuardOutcome = { action: 'unchecked' };
    let now = 0;
    try {
      now = this.#deps.now();
    } catch {
      return outcome;
    }
    if (now - this.#lastUncheckedReport >= UNCHECKED_REPORT_MS) {
      this.#lastUncheckedReport = now;
      try {
        this.#log('unchecked', 'low', ['engine.error']);
        this.#deps.report?.(outcome);
      } catch {
        // Reporting is best effort.
      }
    }
    return outcome;
  }

  #log(action: AlertAction, level: RiskLevel, rules: readonly string[]): void {
    try {
      this.#deps.log({ t: new Date(this.#deps.now()).toISOString(), kind: 'clipboard', level, rules: [...rules], action });
    } catch {
      // A full disk must not stop the guard.
    }
  }
}
