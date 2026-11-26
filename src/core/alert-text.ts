// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Builds the words of an alert.
//
// Privacy rule: Windows keeps notifications in its notification centre (on
// disk) and may show them on the lock screen. So alert text is made only from
// fixed catalog sentences. Nothing taken from the clipboard is ever put into
// it: not the text, not an excerpt, not a host name from inside it. A rule
// title is used only when it is a fixed sentence without placeholders.

import { listRules, translate } from 'actionguard-engine';

import { isRtl, t } from '../i18n/index.ts';
import type { NotifyRequest, NotifyStyle } from '../platform/adapter.ts';
import { cleanName } from './alert-log.ts';
import { SELF_PROTECT_RULE } from './clipboard-policy.ts';

export type ClipboardOutcome = 'neutralized' | 'warned' | 'failed';

/**
 * The engine's title for a rule, in the given language, when that title is a
 * fixed sentence. Titles with placeholders are filled from the analysed text
 * and are therefore not used in alerts.
 */
export function staticRuleTitle(ruleId: string, locale: string): string | null {
  if (!staticTitleIds().has(ruleId)) return null;
  const template = translate(`${ruleId}.title`, locale);
  if (typeof template !== 'string' || template.length === 0 || template.length > 160) return null;
  if (template.includes('{') || template.includes('}')) return null;
  return template;
}

let staticIds: Set<string> | null = null;

/** Ids of the engine rules whose title has no placeholder (checked on the rule definitions themselves). */
function staticTitleIds(): Set<string> {
  staticIds ??= new Set(
    listRules()
      .filter((rule) => !/[{}]/.test(rule.title))
      .map((rule) => rule.id),
  );
  return staticIds;
}

export interface ClipboardAlertInput {
  locale: string;
  outcome: ClipboardOutcome;
  ruleIds: readonly string[];
  restoreMinutes: number;
  style: NotifyStyle;
}

export function clipboardAlert(input: ClipboardAlertInput): NotifyRequest {
  const { locale, outcome, ruleIds } = input;
  const body = t(locale, outcome === 'neutralized' ? 'clip.body.neutralized' : outcome === 'warned' ? 'clip.body.warned' : 'clip.body.failed');
  let why: string;
  if (ruleIds.includes(SELF_PROTECT_RULE)) {
    why = t(locale, 'clip.why.self');
  } else {
    let reason: string | null = null;
    for (const id of ruleIds) {
      reason = staticRuleTitle(id, locale);
      if (reason) break;
    }
    why = reason ? t(locale, 'clip.why', { reason }) : t(locale, 'clip.why.generic');
  }
  const long = [body, '', why, '', t(locale, 'clip.long.happened'), t(locale, 'clip.long.risk'), t(locale, 'clip.long.do'), t(locale, 'clip.long.ran')];
  if (outcome === 'neutralized') long.push('', t(locale, 'clip.long.restore', { minutes: input.restoreMinutes }));
  return {
    tag: 'clipboard',
    style: input.style,
    title: t(locale, 'clip.title'),
    body,
    more: why,
    long: long.join('\n'),
    closeLabel: t(locale, 'alert.close'),
    rightToLeft: isRtl(locale),
  };
}

export interface BrowserAlertInput {
  locale: string;
  /** Display name from our own browser table, never from the process. */
  browserName: string;
  profile: 'real' | 'copy' | 'other';
  /** File name of the program that started the browser, or null when it is gone. Shown in the window only. */
  parentName: string | null;
  style: NotifyStyle;
}

export function browserAlert(input: BrowserAlertInput): NotifyRequest {
  const { locale, browserName } = input;
  const body = t(locale, 'browser.body', { browser: browserName });
  const why = t(locale, input.profile === 'real' ? 'browser.why.real' : input.profile === 'copy' ? 'browser.why.copy' : 'browser.why.other');
  const parent = input.parentName ? t(locale, 'browser.long.parent', { parent: cleanName(input.parentName) }) : t(locale, 'browser.long.parent.unknown');
  const long = [
    body,
    '',
    why,
    '',
    t(locale, 'browser.long.happened', { browser: browserName }),
    parent,
    t(locale, 'browser.long.do'),
    '',
    t(locale, 'browser.long.dev'),
    t(locale, 'browser.long.limit'),
  ];
  return {
    // One tag for all browser alerts: a newer alert replaces the older one
    // instead of stacking windows.
    tag: 'browser',
    style: input.style,
    title: t(locale, 'browser.title', { browser: browserName }),
    body,
    more: why,
    long: long.join('\n'),
    closeLabel: t(locale, 'alert.close'),
    rightToLeft: isRtl(locale),
  };
}
