// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { decodeText, encodeRequest, encodeText, LineDecoder, MAX_LINE_CHARS, parseClipboard, parseHelperLine } from '../src/platform/windows/protocol.ts';
import { CLIPBOARD_TEXT_CAP } from '../src/product.ts';

const b = encodeText;
const line = (o: unknown): string => JSON.stringify(o);
const clipLine = (over: Record<string, unknown> = {}): string => line({ ev: 'clip', kind: 'text', n: 3, formats: ['UnicodeText', 'Text'], hist: null, cloud: null, text: b('hello'), chars: 5, truncated: false, ...over });
const procItem = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ pid: 10, ppid: 4, name: b('chrome.exe'), path: b('C:\\x\\chrome.exe'), cmd: b('chrome.exe --a'), created: 1795433331735, anc: [], ...over });

test('hello is parsed', () => {
  assert.deepEqual(parseHelperLine(line({ ev: 'hello', proto: 1, pid: 1234, ps: '5.1.26100.1', sta: true, mode: 'FullLanguage' })), { type: 'hello', proto: 1, pid: 1234, powershell: '5.1.26100.1', sta: true, languageMode: 'FullLanguage' });
});

test('a clipboard event is parsed and its text decoded', () => {
  const message = parseHelperLine(clipLine({ text: b('caf\u00e9 \u4e2d\u6587 \ud83d\ude00\nline two') }));
  assert.equal(message.type, 'clipboard');
  if (message.type !== 'clipboard') return;
  assert.equal(message.event.text, 'caf\u00e9 \u4e2d\u6587 \ud83d\ude00\nline two');
  assert.deepEqual({ seq: message.event.seq, kind: message.event.kind, historyAllowed: message.event.historyAllowed, cloudAllowed: message.event.cloudAllowed }, { seq: 3, kind: 'text', historyAllowed: null, cloudAllowed: null });
});

test('privacy markers are mapped: 0 means "no", 1 means "yes", absent means null', () => {
  const m = parseHelperLine(clipLine({ kind: 'private', text: null, chars: 0, hist: 0, cloud: 1 }));
  assert.equal(m.type, 'clipboard');
  if (m.type !== 'clipboard') return;
  assert.deepEqual([m.event.kind, m.event.historyAllowed, m.event.cloudAllowed, m.event.text], ['private', false, true, null]);
});

test('PRIVACY: a "private" event that carries text is rejected outright', () => {
  assert.deepEqual(parseHelperLine(clipLine({ kind: 'private', text: b('password') })), { type: 'invalid', reason: 'bad-clip' });
  assert.deepEqual(parseHelperLine(clipLine({ kind: 'none', text: b('x') })), { type: 'invalid', reason: 'bad-clip' });
});

test('malformed clipboard events are rejected', () => {
  const bad: Array<Record<string, unknown>> = [
    { kind: 'image' },
    { n: -1 },
    { n: 1.5 },
    { n: '3' },
    { chars: null },
    { truncated: 'no' },
    { formats: 'UnicodeText' },
    { formats: [1, 2] },
    { formats: Array.from({ length: 65 }, () => 'f') },
    { formats: ['x'.repeat(129)] },
    { hist: 2 },
    { cloud: 'yes' },
    { text: 'not base64!' },
    { text: 'YQ' },
    { text: 12 },
    { text: null },
    { text: '' },
    { text: b('x'.repeat(CLIPBOARD_TEXT_CAP + 1)) },
  ];
  for (const over of bad) assert.deepEqual(parseHelperLine(clipLine(over)), { type: 'invalid', reason: 'bad-clip' }, JSON.stringify(over).slice(0, 60));
});

test('text at exactly the cap is accepted', () => {
  const m = parseHelperLine(clipLine({ text: b('y'.repeat(CLIPBOARD_TEXT_CAP)), chars: CLIPBOARD_TEXT_CAP + 5, truncated: true }));
  assert.equal(m.type, 'clipboard');
});

test('process events are parsed with their ancestors; empty path and command line become null', () => {
  const m = parseHelperLine(line({ ev: 'procs', items: [procItem({ anc: [procItem({ pid: 4, ppid: 1, name: b('explorer.exe'), path: b(''), cmd: b(''), created: null })] })] }));
  assert.equal(m.type, 'processes');
  if (m.type !== 'processes') return;
  assert.deepEqual(m.events[0]!.process, { pid: 10, parentPid: 4, name: 'chrome.exe', path: 'C:\\x\\chrome.exe', commandLine: 'chrome.exe --a', createdMs: 1795433331735 });
  assert.deepEqual(m.events[0]!.ancestors[0], { pid: 4, parentPid: 1, name: 'explorer.exe', path: null, commandLine: null, createdMs: null });
});

test('malformed process events are rejected', () => {
  const bad: unknown[] = [
    { ev: 'procs' },
    { ev: 'procs', items: {} },
    { ev: 'procs', items: [null] },
    { ev: 'procs', items: [procItem({ pid: '10' })] },
    { ev: 'procs', items: [procItem({ pid: -5 })] },
    { ev: 'procs', items: [procItem({ name: 'chrome.exe' })] },
    { ev: 'procs', items: [procItem({ name: b('') })] },
    { ev: 'procs', items: [procItem({ cmd: b('x'.repeat(40_000)) })] },
    { ev: 'procs', items: [procItem({ created: 'yesterday' })] },
    { ev: 'procs', items: [procItem({ created: -1 })] },
    { ev: 'procs', items: [procItem({ anc: 'none' })] },
    { ev: 'procs', items: [procItem({ anc: [1] })] },
    { ev: 'procs', items: [procItem({ anc: Array.from({ length: 5 }, () => procItem()) })] },
    { ev: 'procs', items: Array.from({ length: 65 }, () => procItem()) },
  ];
  for (const o of bad) assert.deepEqual(parseHelperLine(line(o)), { type: 'invalid', reason: 'bad-procs' }, JSON.stringify(o).slice(0, 70));
});

test('responses are parsed; a failure carries a short code, never free text', () => {
  assert.deepEqual(parseHelperLine('{"id":7,"ok":true,"replaced":true}'), { type: 'response', id: 7, ok: true, error: null, fields: { id: 7, ok: true, replaced: true } });
  const failed = parseHelperLine(line({ id: 8, ok: false, err: 'exception', type: 'ExternalException' }));
  assert.equal(failed.type === 'response' && failed.error, 'exception:ExternalException');
  const odd = parseHelperLine(line({ id: 9, ok: false, err: 'some long message with spaces and "quotes" <tags>' }));
  assert.equal(odd.type === 'response' && odd.error, 'error');
  const noCode = parseHelperLine(line({ id: 9, ok: false }));
  assert.equal(noCode.type === 'response' && noCode.error, 'error');
});

test('lines that are not valid messages are rejected with a fixed reason', () => {
  const cases: Array<[string, string]> = [
    ['', 'empty'],
    ['not json', 'not-json'],
    ['{"id":1,"ok":tru', 'not-json'],
    ['[1,2,3]', 'not-object'],
    ['null', 'not-object'],
    ['"text"', 'not-object'],
    ['42', 'not-object'],
    ['{}', 'bad-response'],
    ['{"id":"1","ok":true}', 'bad-response'],
    ['{"id":1,"ok":"yes"}', 'bad-response'],
    ['{"id":-1,"ok":true}', 'bad-response'],
    ['{"id":1.5,"ok":true}', 'bad-response'],
    ['{"ev":5}', 'bad-event'],
    ['{"ev":"hello","proto":"1","pid":1,"ps":"5","sta":true,"mode":"x"}', 'bad-hello'],
    ['{"ev":"hello","proto":1,"pid":1,"ps":"5","sta":"true","mode":"x"}', 'bad-hello'],
    [`{"ev":"hello","proto":1,"pid":1,"ps":"${'5'.repeat(50)}","sta":true,"mode":"x"}`, 'bad-hello'],
    ['{"ev":"error","code":"has spaces and <b>"}', 'bad-error'],
    ['{"ev":"error"}', 'bad-error'],
  ];
  for (const [input, reason] of cases) assert.deepEqual(parseHelperLine(input), { type: 'invalid', reason }, input.slice(0, 50));
});

test('an event of an unknown kind is ignored, not an error', () => {
  assert.deepEqual(parseHelperLine('{"ev":"future-thing","x":1}'), { type: 'unknown' });
});

test('helper error events carry a code only', () => {
  assert.deepEqual(parseHelperLine('{"ev":"error","code":"bad-json"}'), { type: 'helper-error', code: 'bad-json' });
});

test('"__proto__" and friends in a line cannot change anything', () => {
  const m = parseHelperLine('{"id":1,"ok":true,"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}}}');
  assert.equal(m.type, 'response');
  assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
});

test('an over-long line is rejected without being parsed', () => {
  assert.deepEqual(parseHelperLine(`{"id":1,"ok":true,"pad":"${'x'.repeat(MAX_LINE_CHARS)}"}`), { type: 'invalid', reason: 'too-long' });
});

test('parseHelperLine never throws on random input', () => {
  const junk = ['\u0000\u0001', '{{{{', '}', '{"ev":"clip","kind":"text","n":1e400}', '{"id":9007199254740993,"ok":true}', '\ud800', '{"ev":"procs","items":[[[[[]]]]]}', ' '.repeat(1000), '{"a":'.repeat(3000)];
  for (const input of junk) assert.doesNotThrow(() => parseHelperLine(input));
});

test('base64 text decoding is strict', () => {
  assert.equal(decodeText(b('ok'), 10), 'ok');
  assert.equal(decodeText('', 10), '');
  for (const bad of ['a', 'ab', 'abc', 'ab=d', 'a b=', 'YQ==YQ==', '*YQ=', 5, null, undefined, {}]) assert.equal(decodeText(bad, 10), undefined, String(bad));
  assert.equal(decodeText(b('too long'), 3), undefined);
});

test('parseClipboard is also used for "read-clip" replies', () => {
  assert.equal(parseClipboard({ kind: 'none', n: 0, formats: [], hist: null, cloud: null, text: null, chars: 0, truncated: false, ok: true, id: 3 })?.kind, 'none');
  assert.equal(parseClipboard({ kind: 'text' }), undefined);
});

test('requests are one JSON line, with id and op last so the payload cannot override them', () => {
  const text = encodeRequest(5, 'set-clip', { text: 'YQ==', private: true, id: 99, op: 'evil' });
  assert.ok(text.endsWith('\n') && !text.slice(0, -1).includes('\n'));
  assert.deepEqual(JSON.parse(text), { text: 'YQ==', private: true, id: 5, op: 'set-clip' });
});

const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);

test('LineDecoder joins lines split across chunks, also inside a multi-byte character', () => {
  const decoder = new LineDecoder();
  const data = bytes('{"a":"caf\u00e9 \ud83d\ude00"}\r\n{"b":2}\n\n{"c":3}');
  const lines: string[] = [];
  for (let i = 0; i < data.length; i += 3) lines.push(...decoder.push(data.subarray(i, i + 3)));
  assert.deepEqual(lines, ['{"a":"caf\u00e9 \ud83d\ude00"}', '{"b":2}']);
  assert.deepEqual(decoder.push(bytes('\n')), ['{"c":3}']);
});

test('LineDecoder drops a runaway line and recovers at the next line break', () => {
  const decoder = new LineDecoder();
  const chunk = bytes('x'.repeat(1_000_000));
  for (let i = 0; i < 6; i++) assert.deepEqual(decoder.push(chunk), []);
  assert.equal(decoder.dropped, 1);
  assert.deepEqual(decoder.push(bytes('tail of the long line\n{"ok":1}\n')), ['{"ok":1}']);
  assert.deepEqual(decoder.push(bytes('{"next":2}\n')), ['{"next":2}']);
});
