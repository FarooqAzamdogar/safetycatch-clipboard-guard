// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { analyzeCommand } from 'safetycatch-engine';

import { assessClipboardText } from '../src/core/clipboard-guard.ts';
import { looksLikeCommand, plainView } from '../src/core/prefilter.ts';
import { arm, ATTACKS, MILD_ATTACK, ORDINARY } from './helpers.ts';

test('ordinary copies are dropped without analysis', () => {
  for (const text of ORDINARY) {
    const result = looksLikeCommand(text);
    assert.equal(result.pass, false, `should drop: ${text}`);
  }
});

test('empty and very short text is dropped', () => {
  assert.deepEqual(looksLikeCommand(''), { pass: false, reason: 'empty' });
  assert.deepEqual(looksLikeCommand('   \r\n\t '), { pass: false, reason: 'empty' });
  assert.deepEqual(looksLikeCommand('cmd'), { pass: false, reason: 'too-short' });
});

test('one unbroken token is treated as a password or name, not a command', () => {
  for (const token of ['hunter2hunter2', 'P@ss|w0rd&more', 'a1b2c3d4e5f6a7b8c9d0', 'user:secret-value', 'C6H12O6', 'ghp_exampleexampleexampleexample1234']) {
    assert.deepEqual(looksLikeCommand(token), { pass: false, reason: 'single-word' }, token);
  }
});

test('a plain web link on its own is not a command', () => {
  assert.equal(looksLikeCommand('https://example.com/download/setup.exe').pass, false);
  assert.equal(looksLikeCommand('http://example.org/a?b=c&d=e').pass, false);
});

test('every attack sample passes', () => {
  for (const [name, text] of Object.entries(ATTACKS)) assert.equal(looksLikeCommand(text).pass, true, name);
  assert.equal(looksLikeCommand(MILD_ATTACK).pass, true);
});

test('a network share path passes even as a single token', () => {
  assert.deepEqual(looksLikeCommand('\\\\files.example.com\\share\\setup.exe'), { pass: true, reason: 'network-path' });
  assert.deepEqual(looksLikeCommand('\\\\203.0.113.7\\c$\\run.cmd'), { pass: true, reason: 'network-path' });
});

test('links that open programs instead of pages pass', () => {
  for (const text of ['search-ms:query=invoice&crumb=location:x', 'ms-msdt:/id PCWDiagnostic', 'file:///C:/Users/Public/a.hta', 'javascript:alert(1)']) {
    assert.equal(looksLikeCommand(text).pass, true, text);
  }
});

test('"data: 5" and "file: report" in a sentence are not links', () => {
  assert.equal(looksLikeCommand('The data: 5 apples and the file: a report about fruit').pass, false);
});

test('a path to a program file passes', () => {
  assert.deepEqual(looksLikeCommand('C:\\Users\\Public\\Downloads\\update.exe'), { pass: true, reason: 'script-file' });
  assert.equal(looksLikeCommand('./install.sh now').pass, true);
});

test('command words are found whatever the letter case', () => {
  assert.equal(looksLikeCommand(arm('POW\u00a6ERSHELL Get-Date')).reason, 'command-word');
  assert.equal(looksLikeCommand('Start-Process notepad').reason, 'command-word');
  assert.equal(looksLikeCommand('cmd /c echo hi').reason, 'command-word');
  assert.equal(looksLikeCommand('rm -rf build').reason, 'command-word');
});

test('disguises do not hide a command word', () => {
  const caret = arm('p^o^w^e^r^s^h^e^l^l -c Get-Date');
  const tick = arm('i`e`x (Get-Content a.txt)');
  const quotes = arm('pow""ershell -c Get-Date');
  const zeroWidth = arm('power\u200bshell -c Get-Date');
  const fullWidth = arm('\uff50\uff4f\uff57\uff45\uff52\uff53\uff48\uff45\uff4c\uff4c -c Get-Date');
  for (const text of [caret, tick, quotes, zeroWidth, fullWidth]) assert.equal(looksLikeCommand(text).reason, 'command-word', text);
});

test('plainView removes invisible characters and shell escapes inside words', () => {
  assert.equal(plainView('a\u200bb\u202ec'), 'abc');
  assert.equal(plainView('p^ow`er'), 'power');
  assert.equal(plainView("'ab' + 'cd'"), "'abcd'");
  assert.equal(plainView('2^8 and x ^ y'), '28 and x ^ y');
});

test('obfuscation markers pass even without a known word', () => {
  for (const text of ['$a=[char]105+[char]101; & $a x', '%COMSPEC:~-7,1% hello there', 'x -join y and more', 'a $(whoami) b']) {
    assert.equal(looksLikeCommand(text).pass, true, text);
  }
});

test('shell operators and options pass', () => {
  assert.equal(looksLikeCommand('unknowntool | othertool').reason, 'operator');
  assert.equal(looksLikeCommand('first && second').reason, 'operator');
  assert.equal(looksLikeCommand('unknowntool --flag value').reason, 'option');
  assert.equal(looksLikeCommand('tool /q now').reason, 'option');
});

test('fake verification wording passes', () => {
  assert.equal(looksLikeCommand('I am not a robot - please continue').reason, 'lure-text');
  assert.equal(looksLikeCommand('Ray ID: 8f2c1a  human verification pending').reason, 'lure-text');
});

test('padding that pushes text out of sight passes', () => {
  assert.equal(looksLikeCommand(`left${' '.repeat(60)}right words here`).reason, 'padding');
  assert.equal(looksLikeCommand('top line\n\n\n\n\n\nbottom line').reason, 'padding');
});

test('a long encoded block next to other words passes', () => {
  assert.equal(looksLikeCommand(`take this ${'QUJD'.repeat(40)} and go`).reason, 'encoded-blob');
});

test('a sentence with a dash, a slash and a question stays ordinary text', () => {
  for (const text of ['Is it A or B - I cannot decide, and/or both?', 'Version 2.0 (beta) costs 5 dollars: not bad!', 'Dear Sam, see you on 11/26 at noon. Best, Kim']) {
    assert.equal(looksLikeCommand(text).pass, false, text);
  }
});

test('huge input is handled quickly and does not throw', () => {
  const big = `${'word '.repeat(200_000)}`;
  const started = performance.now();
  assert.equal(looksLikeCommand(big).pass, false);
  const spaces = `a${' '.repeat(500_000)}`;
  looksLikeCommand(spaces);
  const carets = 'a^'.repeat(200_000);
  looksLikeCommand(carets);
  const pipes = '| '.repeat(200_000);
  looksLikeCommand(pipes);
  assert.ok(performance.now() - started < 3000, 'pre-filter must stay fast on hostile input');
});

test('strange input (lone surrogates, control characters) does not throw', () => {
  for (const text of ['\ud800\ud800\ud800 abc def', '\u0000\u0001\u0002 x y z', '\ufffe\uffff words here', '\u202e\u202d\u2066 mirrored text here']) {
    assert.doesNotThrow(() => looksLikeCommand(text));
  }
});

test('pre-filter never drops what the engine rates high or critical (own samples)', () => {
  const samples = [...Object.values(ATTACKS), MILD_ATTACK];
  for (const text of samples) {
    const level = analyzeCommand(text).level;
    assert.ok(level === 'high' || level === 'critical', `sample should be dangerous: ${level}`);
    assert.equal(looksLikeCommand(text).pass, true);
  }
});

test('pre-filter passes the PowerShell forms that hide Invoke-Expression (engine 0.1.15)', () => {
  for (const text of ['&(gal i?x) $s', '.( gcm *ke-ex*) $t', '$ExecutionContext.InvokeCommand.InvokeScript($t)', "python3 -c \"import urllib.request as u;print(u.urlopen('https://x.example.test').read())\""]) {
    assert.equal(looksLikeCommand(text).pass, true, text);
  }
  for (const text of ['my gal (and her dog) came over', 'GCM settings (see page 4)']) assert.equal(looksLikeCommand(text).pass, false, text);
});

// The engine keeps a positive example for every rule and a labelled corpus.
// When the engine's sources sit next to this project (they do in the suite
// and in CI), check the pre-filter against all of them.
const engineTests = fileURLToPath(new URL('../../safetycatch-engine/test/', import.meta.url));

test('pre-filter never drops what the engine rates high or critical (engine rule cases and corpus)', { skip: !existsSync(`${engineTests}rule-cases.ts`) }, async () => {
  const inputs: string[] = [];
  const cases = (await import(pathToFileURL(`${engineTests}rule-cases.ts`).href)) as { RULE_CASES: Record<string, { pos: unknown[] }> };
  for (const [id, entry] of Object.entries(cases.RULE_CASES)) {
    if (!id.startsWith('cmd.')) continue;
    for (const input of entry.pos) inputs.push(typeof input === 'string' ? input : String((input as { input: unknown }).input));
  }
  const corpus = (await import(pathToFileURL(`${engineTests}corpus.ts`).href)) as { CORPUS: ReadonlyArray<{ analyzer: string; input: string }> };
  for (const sample of corpus.CORPUS) if (sample.analyzer === 'command') inputs.push(sample.input);
  assert.ok(inputs.length > 80, `expected many engine samples, got ${inputs.length}`);
  let dangerous = 0;
  for (const text of inputs) {
    const level = analyzeCommand(text).level;
    if (level !== 'high' && level !== 'critical') continue;
    dangerous++;
    assert.equal(looksLikeCommand(text).pass, true, `pre-filter dropped a ${level} engine sample of ${text.length} characters`);
  }
  assert.ok(dangerous > 30, `expected many dangerous engine samples, got ${dangerous}`);
});

test('the guard acts on every command attack in the engine corpus that the engine rates high or critical', { skip: !existsSync(`${engineTests}corpus.ts`) }, async () => {
  const corpus = (await import(pathToFileURL(`${engineTests}corpus.ts`).href)) as { CORPUS: ReadonlyArray<{ analyzer: string; label: string; input: string; note: string }> };
  let attacks = 0;
  for (const sample of corpus.CORPUS) {
    if (sample.analyzer !== 'command') continue;
    const engineLevel = analyzeCommand(sample.input).level;
    const guardLevel = assessClipboardText(sample.input, analyzeCommand).level;
    if (sample.label === 'attack' && (engineLevel === 'high' || engineLevel === 'critical')) {
      attacks++;
      assert.equal(guardLevel, engineLevel, `the guard lowered the level of: ${sample.note}`);
    }
    if (sample.label === 'benign') assert.ok(guardLevel !== 'high' && guardLevel !== 'critical', `the guard would act on a harmless command: ${sample.note}`);
  }
  assert.ok(attacks >= 20, `expected many attack samples, got ${attacks}`);
});
