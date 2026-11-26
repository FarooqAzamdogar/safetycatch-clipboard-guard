// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Alert wording, the alert log, and the message catalogs.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { listRules } from 'safetycatch-engine';

import { cleanName, cleanRuleIds, formatLogLine, parseLogLine, parseRecent, toRecord, type AlertRecord } from '../src/core/alert-log.ts';
import { browserAlert, clipboardAlert, staticRuleTitle } from '../src/core/alert-text.ts';
import { SELF_PROTECT_RULE } from '../src/core/clipboard-policy.ts';
import { EN, type MessageKey } from '../src/i18n/en.ts';
import { hasTranslation, isRtl, isShellInert, MACHINE_TRANSLATED, neutralText, placeholders, REQUIRED_KEYS, resolveUiLocale, systemLocale, t, UI_LOCALES } from '../src/i18n/index.ts';

const base = { locale: 'en', ruleIds: ['cmd.combo.lure'], restoreMinutes: 10, style: 'toast' as const };

// ---------------------------------------------------------------- alert wording

test('the clipboard alert says what happened, where not to paste, and what was done', () => {
  const alert = clipboardAlert({ ...base, outcome: 'neutralized' });
  assert.match(alert.title, /Do not paste/);
  assert.match(alert.body, /dangerous command on your clipboard/);
  assert.match(alert.body, /SafetyCatch removed it/);
  for (const place of ['Run', 'PowerShell', 'Terminal']) assert.ok(alert.body.includes(place), place);
  assert.equal(alert.tag, 'clipboard');
  assert.equal(alert.rightToLeft, false);
});

test('each outcome has its own honest wording', () => {
  assert.match(clipboardAlert({ ...base, outcome: 'warned' }).body, /It is still there/);
  assert.match(clipboardAlert({ ...base, outcome: 'failed' }).body, /could not remove it/);
  assert.doesNotMatch(clipboardAlert({ ...base, outcome: 'warned' }).body, /removed it/);
});

test('the reason line uses the rule title only when that title is a fixed sentence', () => {
  assert.equal(clipboardAlert({ ...base, outcome: 'neutralized' }).more, 'Why: ClickFix-style attack: disguised command');
  // cmd.unc-remote has a {host} in its text; cmd.known-installer a {name}: both are skipped.
  const alert = clipboardAlert({ ...base, outcome: 'neutralized', ruleIds: ['cmd.known-installer', 'no.such.rule'] });
  assert.equal(alert.more, t('en', 'clip.why.generic'));
});

test('no rule title with a placeholder is ever used in an alert', () => {
  for (const rule of listRules()) {
    const title = staticRuleTitle(rule.id, 'en');
    if (rule.title.includes('{')) assert.equal(title, null, rule.id);
    else if (title !== null) assert.ok(!/[{}]/.test(title), rule.id);
  }
});

test('the window text explains risk and next steps, and offers the restore path only after a removal', () => {
  const removed = clipboardAlert({ ...base, outcome: 'neutralized' }).long;
  for (const part of ['What happened', 'Why it is risky', 'What to do', 'If you already pasted', 'safetycatch-desktop restore', '10 minutes']) assert.ok(removed.includes(part), part);
  assert.ok(!clipboardAlert({ ...base, outcome: 'warned' }).long.includes('safetycatch-desktop restore'));
});

test('a self-protection alert says the command would weaken SafetyCatch', () => {
  assert.match(clipboardAlert({ ...base, outcome: 'neutralized', ruleIds: [SELF_PROTECT_RULE] }).more, /switch off or weaken SafetyCatch/);
});

test('the browser alert uses the plain sentence from the brief and names the browser from our own table', () => {
  const alert = browserAlert({ locale: 'en', browserName: 'Google Chrome', profile: 'real', parentName: 'evil.exe', style: 'toast' });
  assert.match(alert.body, /Your browser was started in a remote-control mode that malware uses to copy your logins/);
  assert.match(alert.title, /Google Chrome/);
  assert.match(alert.more, /real profile/);
  assert.equal(alert.tag, 'browser');
});

test('the name of the starting program appears only in the window text, cleaned, with a warning that names can be faked', () => {
  const alert = browserAlert({ locale: 'en', browserName: 'Microsoft Edge', profile: 'copy', parentName: 'C:\\Temp\\up<date>"; rm -rf.exe', style: 'toast' });
  const toastText = alert.title + alert.body + alert.more;
  assert.ok(!toastText.includes('rm -rf'));
  assert.ok(alert.long.includes('up_date___ rm -rf.exe'));
  assert.ok(alert.long.includes('can be faked'));
  assert.match(alert.more, /copy of a browser profile/);
});

test('a launcher that is gone is described as such', () => {
  const alert = browserAlert({ locale: 'en', browserName: 'Brave', profile: 'other', parentName: null, style: 'window' });
  assert.match(alert.long, /no longer running/);
  assert.match(alert.long, /tripwire/);
});

test('alerts exist in every catalog language and right-to-left languages are flagged', () => {
  for (const locale of UI_LOCALES) {
    const alert = clipboardAlert({ ...base, locale, outcome: 'neutralized' });
    assert.ok(alert.title.length > 5 && alert.body.length > 40, locale);
    assert.equal(alert.rightToLeft, locale === 'ar' || locale === 'ur', locale);
    for (const place of ['PowerShell', 'Terminal']) assert.ok(alert.body.includes(place), `${locale} ${place}`);
    const browser = browserAlert({ locale, browserName: 'Firefox', profile: 'real', parentName: 'x.exe', style: 'toast' });
    assert.ok(browser.title.includes('Firefox') && browser.body.includes('Firefox'), locale);
  }
});

// ---------------------------------------------------------------- catalogs

test('every catalog has every required key, and nothing that English lacks', () => {
  const english = Object.keys(EN);
  for (const locale of UI_LOCALES) {
    for (const key of REQUIRED_KEYS) assert.ok(hasTranslation(locale, key), `${locale} is missing ${key}`);
    if (locale === 'en') continue;
    for (const key of english as MessageKey[]) if (hasTranslation(locale, key)) assert.ok(english.includes(key));
  }
  assert.ok(REQUIRED_KEYS.length >= 45);
});

test('placeholders are the same in every language', () => {
  for (const locale of UI_LOCALES) {
    for (const key of Object.keys(EN) as MessageKey[]) {
      if (!hasTranslation(locale, key)) continue;
      assert.deepEqual(placeholders(t(locale, key)), placeholders(EN[key]), `${locale} ${key}`);
    }
  }
});

test('machine translations are declared as such', () => {
  assert.deepEqual([...MACHINE_TRANSLATED].sort(), UI_LOCALES.filter((l) => l !== 'en').sort());
});

test('the replacement text of every language is harmless when pasted into a shell', () => {
  for (const locale of UI_LOCALES) {
    const text = t(locale, 'clip.neutral');
    assert.ok(isShellInert(text), `${locale}: ${text}`);
    assert.equal(neutralText(locale), text);
    assert.ok(text.includes('SafetyCatch'), locale);
  }
});

test('isShellInert rejects anything a shell would act on', () => {
  for (const bad of [
    'WARNING; rm x',
    'a | b',
    'a && b',
    'say "hi"',
    "it's",
    'cost $HOME',
    'x > y',
    'a `b` c',
    'two\nlines',
    'tab\there',
    'path C:\\x',
    'see https://example.com',
    '100% sure',
    'a = b',
    'do it (now)',
    'really!',
    '# comment',
    'WARNING -rf now',
    'start the thing',
    'powershell is mentioned first',
    'SafetyCatch first',
    '',
    'x'.repeat(401),
  ]) {
    assert.equal(isShellInert(bad), false, JSON.stringify(bad));
  }
  assert.equal(isShellInert('WARNING from SafetyCatch. A well-known trick, explained.'), true);
});

test('a language with unsafe replacement text falls back to English (safety net)', () => {
  assert.equal(neutralText('xx'), EN['clip.neutral']);
});

test('in right-to-left languages inserted values are isolated so they cannot reorder the sentence', () => {
  const text = t('ar', 'browser.long.parent', { parent: 'evil.exe' });
  assert.ok(text.includes('\u2068evil.exe\u2069'));
  assert.ok(!t('en', 'browser.long.parent', { parent: 'evil.exe' }).includes('\u2068'));
  assert.equal(isRtl('ur'), true);
  assert.equal(isRtl('hi'), false);
});

test('unknown placeholders are left as they are and unknown languages give English', () => {
  assert.equal(t('en', 'clip.why', {}), 'Why: {reason}');
  assert.equal(t('zz', 'alert.close'), EN['alert.close']);
});

test('language tags are resolved to a catalog', () => {
  assert.equal(resolveUiLocale('pt-BR'), 'pt');
  assert.equal(resolveUiLocale('ur_PK.UTF-8'), 'ur');
  assert.equal(resolveUiLocale('de-DE'), 'en');
  assert.equal(resolveUiLocale(undefined), 'en');
  assert.equal(systemLocale({ LANG: 'es_ES.UTF-8' }), 'es');
  assert.equal(systemLocale({ LC_ALL: 'fr_FR', LANG: 'es_ES' }), 'fr');
  assert.ok(UI_LOCALES.includes(systemLocale({ LANG: 'C' })));
});

// ---------------------------------------------------------------- alert log

const record: AlertRecord = { t: '2026-11-26T12:00:00.000Z', kind: 'clipboard', level: 'critical', rules: ['cmd.combo.lure', 'cmd.ps.iex'], action: 'neutralized' };

test('a log line round-trips', () => {
  const line = formatLogLine(record);
  assert.ok(line.endsWith('\n') && !line.slice(0, -1).includes('\n'));
  assert.deepEqual(parseLogLine(line), record);
});

test('PRIVACY: extra fields cannot ride along into the log', () => {
  const sneaky = { ...record, text: 'the clipboard text', evidence: 'secret', commandLine: 'chrome --x', title: 'free text' } as unknown as AlertRecord;
  const line = formatLogLine(sneaky);
  for (const leaked of ['clipboard text', 'secret', 'chrome --x', 'free text']) assert.ok(!line.includes(leaked), leaked);
  assert.deepEqual(Object.keys(JSON.parse(line) as object).sort(), ['action', 'kind', 'level', 'rules', 't']);
});

test('rule ids that are not plain ids are dropped; at most twelve are kept', () => {
  assert.deepEqual(cleanRuleIds(['cmd.ok', 'has space', 'UPPER', 'a'.repeat(70), '../x', 'cmd.ok', 7, null, 'proc.debug-port', 'x;y', 'cmd.<script>']), ['cmd.ok', 'proc.debug-port']);
  assert.equal(cleanRuleIds(Array.from({ length: 30 }, (_, i) => `r.n${i}`)).length, 12);
});

test('a program name is cut down to safe characters and its directory is removed', () => {
  assert.equal(cleanName('C:\\Users\\x\\AppData\\Local\\Temp\\upd.exe'), 'upd.exe');
  assert.equal(cleanName('/tmp/a b.sh'), 'a b.sh');
  assert.equal(cleanName('ev\u202eil<>|".exe'), 'ev_il____.exe');
  assert.equal(cleanName('x'.repeat(200)).length, 64);
  assert.equal(cleanName(''), '_');
  assert.equal(cleanName('\n\r\t'), '___'.trim() || '_');
});

test('browser records keep family, process id and a cleaned parent name; clipboard records never do', () => {
  const browser = toRecord({ t: record.t, kind: 'browser', level: 'high', rules: ['proc.debug-port'], action: 'reported', browser: 'chrome', pid: 4242, parent: 'C:\\x\\node.exe' });
  assert.deepEqual(browser, { t: record.t, kind: 'browser', level: 'high', rules: ['proc.debug-port'], action: 'reported', browser: 'chrome', pid: 4242, parent: 'node.exe' });
  const clipboard = toRecord({ ...record, browser: 'chrome', pid: 1, parent: 'x' });
  assert.deepEqual(clipboard, record);
  assert.equal(toRecord({ ...browser, browser: 'Chrome; rm' })?.browser, undefined);
});

test('records with a bad time, kind, level or action are rejected', () => {
  for (const bad of [{ t: 'yesterday' }, { t: '2026-11-26T12:00:00+05:00' }, { kind: 'network' }, { level: 'severe' }, { action: 'deleted' }, { rules: 'cmd.x' }]) {
    assert.equal(toRecord({ ...record, ...bad }), null, JSON.stringify(bad));
  }
  assert.throws(() => formatLogLine({ ...record, level: 'nope' } as unknown as AlertRecord));
});

test('damaged log lines are skipped, not fatal', () => {
  const text = [formatLogLine(record).trim(), 'not json', '{"t":1}', '', '[1,2]', `{"t":"${record.t}"`, 'x'.repeat(5000), formatLogLine({ ...record, action: 'warned' }).trim()].join('\n');
  const records = parseRecent(text, 10);
  assert.deepEqual(
    records.map((r) => r.action),
    ['neutralized', 'warned'],
  );
  assert.deepEqual(parseRecent(text, 1).map((r) => r.action), ['warned']);
  assert.deepEqual(parseRecent(text, 0), []);
});
