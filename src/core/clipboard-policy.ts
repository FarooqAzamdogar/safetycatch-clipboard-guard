// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Pure rules about clipboard content: which content is off limits, and how
// long text is cut into pieces the engine can analyse.

import { MAX_INPUT_CHARS } from 'safetycatch-engine';

/**
 * Clipboard formats an application adds to say "do not record or process
 * this". Password managers and browsers' password tools set them. See
 * https://learn.microsoft.com/windows/win32/dataxchg/clipboard-formats
 * ("Cloud Clipboard and Clipboard History Formats").
 */
export const FORMAT_EXCLUDE = 'ExcludeClipboardContentFromMonitorProcessing';
export const FORMAT_HISTORY = 'CanIncludeInClipboardHistory';
export const FORMAT_CLOUD = 'CanUploadToCloudClipboard';
/**
 * Present (together with the "exclude" format) when the person picked an
 * entry from Windows clipboard history (Win+V). The "exclude" format is then
 * only Windows telling its own history not to record the entry twice. The
 * entry itself was allowed into the history when it was first copied, so it
 * is not private, and it must be checked: otherwise a command the guard
 * removed could be fetched back from the history without being looked at.
 */
export const FORMAT_HISTORY_ITEM = 'ClipboardHistoryItemId';

export type PrivacyReason = 'exclude-format' | 'history-off' | 'cloud-off';

export interface PrivacyInput {
  formats: readonly string[];
  historyAllowed: boolean | null;
  cloudAllowed: boolean | null;
}

/**
 * Decide whether clipboard content must be left unread. Returns the reason,
 * or null when the content may be analysed.
 *
 * The platform helper applies the same rule before it reads the text; this
 * second check means a helper bug cannot make the service analyse private
 * content. A marker that is present but whose value is unknown counts as "no".
 */
export function privacyReason(input: PrivacyInput): PrivacyReason | null {
  const names = input.formats.map((f) => f.toLowerCase());
  if (names.includes(FORMAT_EXCLUDE.toLowerCase()) && !names.includes(FORMAT_HISTORY_ITEM.toLowerCase())) return 'exclude-format';
  if (input.historyAllowed === false) return 'history-off';
  if (input.cloudAllowed === false) return 'cloud-off';
  if (names.includes(FORMAT_HISTORY.toLowerCase()) && input.historyAllowed !== true) return 'history-off';
  if (names.includes(FORMAT_CLOUD.toLowerCase()) && input.cloudAllowed !== true) return 'cloud-off';
  return null;
}

const LONG_BLANK_RE = /[ \t  -   　]{201,}/g;
const MANY_NEWLINES_RE = /(?:\r?\n[ \t]{0,8}){41,}/g;
const WINDOW = MAX_INPUT_CHARS;
const OVERLAP = 4_000;
const MAX_WINDOWS = 6;

/**
 * Cut text into pieces the engine accepts (it reads at most 100,000
 * characters per call). Very long runs of blanks or empty lines are shortened
 * first: padding is a known way to push a command out of sight, and it must
 * not push it out of the analysed part either. The shortened runs are still
 * long enough for the engine's own padding rules to fire.
 */
export function analysisWindows(text: string): string[] {
  let t = text;
  if (t.length > 2_000) {
    t = t.replace(LONG_BLANK_RE, (run) => run.slice(0, 200)).replace(MANY_NEWLINES_RE, (run) => run.slice(0, 80));
  }
  if (t.length <= WINDOW) return [t];
  const windows: string[] = [];
  for (let start = 0; start < t.length && windows.length < MAX_WINDOWS; start += WINDOW - OVERLAP) {
    windows.push(t.slice(start, start + WINDOW));
    if (start + WINDOW >= t.length) break;
  }
  return windows;
}

// A pasted command that turns the guard off, weakens it, or puts a blocked
// command back. The engine cannot know about this program, so the guard
// checks for it itself.
const SELF_TAMPER_RE =
  /(?<![a-z0-9_-])safetycatch-desktop(?:\.mjs|\.cmd|\.ps1)?["']?\s{1,8}(?:[-a-z]{1,20}\s{1,8}){0,2}(?:restore|stop|uninstall-startup|cleanup|config\s{1,8}set\s{1,8}(?:mode\s{1,8}(?:off|warn)|browserwatch\s{1,8}off))(?![a-z0-9-])/i;

/** Rule id recorded when pasted text would switch off or weaken this program. */
export const SELF_PROTECT_RULE = 'desktop.self-protect';

/** True when the text contains a command that would switch off or weaken the guard. */
export function weakensGuard(text: string): boolean {
  return SELF_TAMPER_RE.test(text.length > 20_000 ? text.slice(0, 20_000) : text);
}
