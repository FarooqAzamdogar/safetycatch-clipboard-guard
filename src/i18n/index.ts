// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { resolveLocale } from 'safetycatch-engine';

import { EN, type MessageKey } from './en.ts';
import { AR, ES, FR, HI, ID, PT, UR, type PartialCatalog } from './locales.ts';

export type { MessageKey } from './en.ts';

/** Locales with a catalog. English is the source; it is also the fallback for missing keys. */
export const UI_LOCALES = ['en', 'es', 'fr', 'pt', 'ar', 'hi', 'ur', 'id'] as const;
export type UiLocale = (typeof UI_LOCALES)[number];

/** Catalogs produced by machine translation that no native speaker has reviewed yet. */
export const MACHINE_TRANSLATED: readonly UiLocale[] = ['es', 'fr', 'pt', 'ar', 'hi', 'ur', 'id'];

const RTL: readonly string[] = ['ar', 'ur'];

const CATALOGS: Readonly<Record<UiLocale, PartialCatalog>> = { en: EN, es: ES, fr: FR, pt: PT, ar: AR, hi: HI, ur: UR, id: ID };

/**
 * Keys every catalog must contain: everything a person sees in an alert, the
 * text that replaces a dangerous command, and the prompts that guard the
 * escape hatches. Other command-line text may fall back to English.
 */
export const REQUIRED_KEYS: readonly MessageKey[] = (Object.keys(EN) as MessageKey[]).filter(
  (k) =>
    k.startsWith('clip.') ||
    k.startsWith('browser.') ||
    k === 'alert.close' ||
    k.startsWith('confirm.') ||
    (k.startsWith('check.') && k !== 'check.truncated' && k !== 'check.off') ||
    ['restore.none', 'restore.warn', 'restore.rules', 'restore.advice', 'restore.done'].includes(k) ||
    ['svc.clip.blocked', 'svc.clip.warned', 'svc.clip.failed', 'svc.clip.unchecked', 'svc.browser.alert'].includes(k) ||
    ['err.unsupported', 'status.notrunning', 'status.running'].includes(k),
);

export function isUiLocale(value: string): value is UiLocale {
  return (UI_LOCALES as readonly string[]).includes(value);
}

export function isRtl(locale: string): boolean {
  return RTL.includes(locale);
}

/**
 * Pick the catalog for a BCP-47 tag ("pt-BR" gives "pt"). Unknown languages
 * give English. Uses the engine's resolver so that both agree.
 */
export function resolveUiLocale(tag: string | undefined | null): UiLocale {
  if (!tag) return 'en';
  const resolved = resolveLocale(tag.replace(/_/g, '-').replace(/\..*$/, ''));
  return isUiLocale(resolved) ? resolved : 'en';
}

/** The language the operating system is set to, as far as Node can tell. */
export function systemLocale(env: Readonly<Record<string, string | undefined>>): UiLocale {
  for (const name of ['LC_ALL', 'LC_MESSAGES', 'LANG']) {
    const value = env[name];
    if (value && value !== 'C' && value !== 'POSIX' && !value.startsWith('C.')) return resolveUiLocale(value);
  }
  try {
    return resolveUiLocale(new Intl.DateTimeFormat().resolvedOptions().locale);
  } catch {
    return 'en';
  }
}

const FSI = '⁨';
const PDI = '⁩';

/**
 * Look up a message and fill in its {placeholders}. In right-to-left
 * languages every inserted value is wrapped in Unicode isolates so that a
 * file name or rule id cannot reorder the sentence around it.
 */
export function t(locale: string, key: MessageKey, params?: Readonly<Record<string, string | number>>): string {
  const catalog = isUiLocale(locale) ? CATALOGS[locale] : EN;
  const template = catalog[key] ?? EN[key];
  if (!params) return template;
  const isolate = isRtl(locale);
  return template.replace(/\{([a-z]+)\}/g, (whole, name: string) => {
    if (!Object.hasOwn(params, name)) return whole;
    const value = String(params[name]);
    return isolate ? `${FSI}${value}${PDI}` : value;
  });
}

/** True when the locale has its own text for the key (not the English fallback). */
export function hasTranslation(locale: UiLocale, key: MessageKey): boolean {
  return CATALOGS[locale][key] !== undefined;
}

/** Placeholders used in a template, sorted. */
export function placeholders(template: string): string[] {
  return [...new Set([...template.matchAll(/\{([a-z]+)\}/g)].map((m) => m[1] ?? ''))].sort();
}

// Letters and digits of any script with their combining marks, spaces, full
// stops and commas (Latin, Arabic, Urdu, Devanagari forms), and a hyphen
// inside a word.
const INERT_RE = /^[\p{L}\p{M}\p{N} .,،۔।-]+$/u;
const PROGRAM_LIKE_FIRST_WORD = /^(?:safetycatch|safetycatch-desktop|start|cmd|powershell|pwsh|echo|set|call|open|run|at|do|if|for|rem|del|rd|cd|sh|bash|sudo|curl|wget|node|npm|npx|python|py|git|net|reg|sc)$/i;

/**
 * True when text is safe to leave on the clipboard as the replacement for a
 * dangerous command: pasted into Run, cmd, PowerShell, a Unix shell or an
 * address bar it must do nothing. No quotes, pipes, redirects, variables,
 * slashes, line breaks; no word that starts with a hyphen (an option); and
 * the first word is not the name of a program.
 */
export function isShellInert(text: string): boolean {
  if (text.length === 0 || text.length > 400) return false;
  if (!INERT_RE.test(text)) return false;
  const words = text.split(' ');
  if (words.some((w) => w.startsWith('-') || w.endsWith('-'))) return false;
  const first = (words[0] ?? '').replace(/[.,،۔।]+$/u, '');
  return first.length > 0 && !PROGRAM_LIKE_FIRST_WORD.test(first);
}

/** The warning sentence that replaces a dangerous command on the clipboard. */
export function neutralText(locale: string): string {
  const text = t(locale, 'clip.neutral');
  return isShellInert(text) ? text : EN['clip.neutral'];
}
