// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';

import { allowedValues, CONFIG_KEYS, DEFAULT_CONFIG, displayValue, findKey, parseConfig, parseConfigText, serializeConfig, setConfigValue, weakens } from '../src/config.ts';
import type { AlertRecord } from '../src/core/alert-log.ts';
import { dataDir, FILES } from '../src/paths.ts';
import { CONTROL_MAX_AGE_MS, isAlive, MAX_ALERT_LOG_BYTES, parseStatus, STALE_AFTER_MS, Store, type StatusFile } from '../src/store.ts';
import { config, tempDir } from './helpers.ts';

// ---------------------------------------------------------------- settings

test('the default mode is "neutralize": remove and warn', () => {
  assert.deepEqual({ ...DEFAULT_CONFIG }, { mode: 'neutralize', browserWatch: true, notify: 'toast', language: 'auto', clipboardIntervalMs: 250, browserIntervalMs: 3000, restoreMinutes: 10 });
  assert.deepEqual(parseConfig(undefined), { config: { ...DEFAULT_CONFIG }, problems: [] });
});

test('valid settings are read; invalid ones fall back to the default and are reported', () => {
  const parsed = parseConfig({ mode: 'warn', browserWatch: 'off', notify: 'both', language: 'UR', clipboardIntervalMs: 50, restoreMinutes: '5', surprise: 1 });
  assert.deepEqual(parsed.config, { ...DEFAULT_CONFIG, mode: 'warn', browserWatch: false, notify: 'both', language: 'ur', restoreMinutes: 5 });
  assert.deepEqual(parsed.problems, ['clipboardIntervalMs', 'surprise']);
});

test('a settings file that is not an object, not JSON or too large gives the defaults and a problem', () => {
  for (const text of ['[]', 'null', '"x"', '{not json', 'x'.repeat(20_000)]) {
    assert.deepEqual(parseConfigText(text), { config: { ...DEFAULT_CONFIG }, problems: ['file'] }, text.slice(0, 20));
  }
  assert.deepEqual(parseConfigText(undefined).problems, []);
});

test('hostile values cannot break parsing', () => {
  const parsed = parseConfigText('{"mode":{"toString":1},"language":["en"],"restoreMinutes":1e99,"browserIntervalMs":-5,"__proto__":{"mode":"off"},"<script>":1}');
  assert.equal(parsed.config.mode, 'neutralize');
  assert.equal(parsed.config.language, 'auto');
  assert.ok(parsed.problems.includes('mode') && parsed.problems.includes('restoreMinutes'));
  assert.ok(parsed.problems.every((p) => /^[A-Za-z0-9_.-]+$/.test(p)));
});

test('settings can be changed by name without regard to case, and round-trip through the file format', () => {
  const result = setConfigValue(config(), 'BROWSERWATCH', 'OFF');
  assert.ok(result.ok);
  assert.equal(result.config.browserWatch, false);
  assert.deepEqual(parseConfigText(serializeConfig(result.config)), { config: result.config, problems: [] });
  assert.equal(displayValue(result.config, 'browserWatch'), 'off');
  assert.equal(findKey('restoreminutes'), 'restoreMinutes');
});

test('unknown names and invalid values are refused with the allowed values', () => {
  assert.deepEqual(setConfigValue(config(), 'colour', 'red'), { ok: false, reason: 'unknown-key' });
  assert.deepEqual(setConfigValue(config(), 'mode', 'maybe'), { ok: false, reason: 'invalid-value', key: 'mode' });
  assert.deepEqual(setConfigValue(config(), 'clipboardIntervalMs', '5'), { ok: false, reason: 'invalid-value', key: 'clipboardIntervalMs' });
  assert.deepEqual(setConfigValue(config(), 'restoreMinutes', '10; rm -rf'), { ok: false, reason: 'invalid-value', key: 'restoreMinutes' });
  assert.equal(allowedValues('mode'), 'neutralize | warn | off');
  for (const key of CONFIG_KEYS) assert.ok(allowedValues(key).length > 0);
});

test('changes that lower protection are recognised (they need a typed confirmation)', () => {
  assert.equal(weakens(config(), config({ mode: 'warn' })), true);
  assert.equal(weakens(config(), config({ mode: 'off' })), true);
  assert.equal(weakens(config({ mode: 'warn' }), config({ mode: 'off' })), true);
  assert.equal(weakens(config(), config({ browserWatch: false })), true);
  assert.equal(weakens(config({ mode: 'off' }), config({ mode: 'neutralize' })), false);
  assert.equal(weakens(config(), config({ notify: 'window', restoreMinutes: 1 })), false);
});

// ---------------------------------------------------------------- data folder

test('the data folder is per user and needs no administrator rights', () => {
  assert.equal(dataDir({ APPDATA: 'C:\\Users\\Sam\\AppData\\Roaming' }, 'win32'), 'C:\\Users\\Sam\\AppData\\Roaming\\ActionGuard\\desktop');
  assert.equal(dataDir({ USERPROFILE: 'C:\\Users\\Sam' }, 'win32'), 'C:\\Users\\Sam\\AppData\\Roaming\\ActionGuard\\desktop');
  assert.equal(dataDir({ HOME: '/Users/sam' }, 'darwin'), '/Users/sam/Library/Application Support/ActionGuard/desktop');
  assert.equal(dataDir({ HOME: '/home/sam' }, 'linux'), '/home/sam/.config/actionguard/desktop');
  assert.equal(dataDir({ HOME: '/home/sam', XDG_CONFIG_HOME: '/cfg' }, 'linux'), '/cfg/actionguard/desktop');
  assert.throws(() => dataDir({}, 'win32'));
});

test('the override variable moves the data folder only when it is an absolute path', () => {
  const abs = path.resolve('some', 'dir');
  assert.equal(dataDir({ ACTIONGUARD_DESKTOP_HOME: abs, APPDATA: 'C:\\x' }, 'win32'), abs);
  assert.equal(dataDir({ ACTIONGUARD_DESKTOP_HOME: 'relative\\dir', APPDATA: 'C:\\x' }, 'win32'), 'C:\\x\\ActionGuard\\desktop');
});

// ---------------------------------------------------------------- store

const record = (over: Partial<AlertRecord> = {}): AlertRecord => ({ t: '2026-11-26T12:00:00.000Z', kind: 'clipboard', level: 'high', rules: ['cmd.x'], action: 'neutralized', ...over });

function withStore(run: (store: Store, dir: string) => void): void {
  const { dir, remove } = tempDir();
  try {
    const store = new Store(path.join(dir, 'ActionGuard', 'desktop'));
    store.ensure();
    run(store, store.dir);
  } finally {
    remove();
  }
}

test('settings are saved and read back; a damaged file gives defaults plus a problem', () => {
  withStore((store, dir) => {
    assert.deepEqual(store.readConfig(), { config: { ...DEFAULT_CONFIG }, problems: [] });
    const before = store.configStamp();
    store.writeConfig(config({ mode: 'warn' }));
    assert.equal(store.readConfig().config.mode, 'warn');
    assert.notEqual(store.configStamp(), before);
    writeFileSync(path.join(dir, FILES.config), '{broken');
    assert.deepEqual(store.readConfig(), { config: { ...DEFAULT_CONFIG }, problems: ['file'] });
    writeFileSync(path.join(dir, FILES.config), 'x'.repeat(100_000));
    assert.deepEqual(store.readConfig().problems, ['file']);
    assert.ok(!readdirSync(dir).some((n) => n.endsWith('.tmp')), 'no temporary file is left behind');
  });
});

test('alerts are appended and read back newest last', () => {
  withStore((store) => {
    assert.deepEqual(store.readAlerts(5), []);
    for (let i = 0; i < 5; i++) store.appendAlert(record({ t: `2026-11-26T12:00:0${i}.000Z` }));
    assert.deepEqual(
      store.readAlerts(3).map((r) => r.t.slice(17, 19)),
      ['02', '03', '04'],
    );
    assert.equal(store.readAlerts(50).length, 5);
  });
});

test('the alert log is capped: it rolls over to one older file and never grows without limit', () => {
  withStore((store, dir) => {
    const line = JSON.stringify(record()).length + 1;
    const count = Math.ceil((MAX_ALERT_LOG_BYTES * 2.2) / line);
    for (let i = 0; i < count; i++) store.appendAlert(record());
    const names = readdirSync(dir).filter((n) => n.startsWith(FILES.alerts)).sort();
    assert.deepEqual(names, [FILES.alerts, `${FILES.alerts}.1`]);
    for (const name of names) assert.ok(readFileSync(path.join(dir, name)).length <= MAX_ALERT_LOG_BYTES);
    assert.equal(store.readAlerts(20).length, 20, 'recent alerts span both files');
  });
});

test('lines someone edited into the log are skipped when reading', () => {
  withStore((store, dir) => {
    store.appendAlert(record());
    writeFileSync(path.join(dir, FILES.alerts), `${readFileSync(path.join(dir, FILES.alerts), 'utf8')}garbage\n{"t":"x"}\n`);
    store.appendAlert(record({ action: 'warned' }));
    assert.deepEqual(
      store.readAlerts(10).map((r) => r.action),
      ['neutralized', 'warned'],
    );
  });
});

test('the operational log takes fixed words only: anything else is cleaned', () => {
  withStore((store, dir) => {
    store.appendService('2026-11-26T12:00:00.000Z', 'helper-restart', 'count=2 in=2000');
    store.appendService('2026-11-26T12:00:01.000Z', 'odd<event>\n"x"', 'C:\\path\\with secrets?');
    const text = readFileSync(path.join(dir, FILES.service), 'utf8');
    assert.equal(text.split('\n').filter(Boolean).length, 2);
    assert.ok(!/[<>"\\?]/.test(text));
  });
});

const status = (over: Partial<StatusFile> = {}): StatusFile => ({
  v: 1,
  version: '0.1.0',
  pid: process.pid,
  state: 'running',
  startedAt: '2026-11-26T11:00:00.000Z',
  heartbeatAt: '2026-11-26T12:00:00.000Z',
  helper: 'running',
  helperRestarts: 0,
  mode: 'neutralize',
  browserWatch: true,
  clipboardReadable: true,
  counters: { copies: 3, private: 1, dropped: 2, checked: 1, alerts: 1, neutralized: 1, browserAlerts: 0 },
  lastAlertAt: null,
  blocked: null,
  ...over,
});
const NOW = Date.parse('2026-11-26T12:00:05.000Z');

test('the status file round-trips and has no room for text', () => {
  withStore((store) => {
    const s = status({ lastAlertAt: '2026-11-26T11:59:00.000Z', blocked: { at: '2026-11-26T11:59:00.000Z', until: '2026-11-26T12:09:00.000Z', level: 'critical', rules: ['cmd.combo.lure'] } });
    store.writeStatus(s);
    assert.deepEqual(store.readStatus(), s);
  });
});

test('a status file with anything unexpected in it is not believed', () => {
  const good = JSON.stringify(status());
  assert.ok(parseStatus(good));
  const bad: Array<Partial<Record<keyof StatusFile, unknown>>> = [
    { v: 2 },
    { pid: 'x' },
    { pid: -1 },
    { state: 'paused' },
    { startedAt: 'now' },
    { heartbeatAt: 5 },
    { helper: 'running; rm -rf' },
    { mode: 'A MODE' },
    { browserWatch: 'yes' },
    { clipboardReadable: 1 },
    { counters: null },
    { counters: { copies: -1 } },
    { lastAlertAt: 'soon' },
    { blocked: 'text' },
    { blocked: { at: 'x', until: 'y', level: 'high', rules: [] } },
    { version: '<b>' },
  ];
  for (const over of bad) assert.equal(parseStatus(JSON.stringify({ ...status(), ...over })), null, JSON.stringify(over));
  for (const text of ['', 'nope', '[]', 'null', 'x'.repeat(10_000)]) assert.equal(parseStatus(text), null);
});

test('rule ids in a status file are cleaned like everywhere else', () => {
  const parsed = parseStatus(JSON.stringify(status({ blocked: { at: '2026-11-26T11:59:00.000Z', until: '2026-11-26T12:09:00.000Z', level: 'high', rules: ['cmd.ok', 'the clipboard text'] } })));
  assert.deepEqual(parsed?.blocked?.rules, ['cmd.ok']);
});

test('a guard is alive only with a fresh heartbeat and an existing process', () => {
  const yes = (): boolean => true;
  const no = (): boolean => false;
  assert.equal(isAlive(status(), NOW, yes), true);
  assert.equal(isAlive(status(), NOW + STALE_AFTER_MS, yes), false, 'stale heartbeat');
  assert.equal(isAlive(status(), NOW, no), false, 'process is gone');
  assert.equal(isAlive(status({ state: 'stopped' }), NOW, yes), false);
  assert.equal(isAlive(null, NOW, yes), false);
  assert.equal(isAlive(status({ heartbeatAt: '2027-01-01T00:00:00.000Z' }), NOW, yes), false, 'a heartbeat from the future is not trusted');
});

test('only one guard per user: the lock is refused while another one is alive and taken over when it is gone', () => {
  withStore((store) => {
    assert.equal(store.acquireLock(NOW), null);
    // Our own lock with no status yet: can be re-taken (left over from a crash).
    assert.equal(store.acquireLock(NOW), null);
    store.writeStatus(status({ pid: 424242 }));
    assert.equal(store.acquireLock(NOW, () => true), 424242, 'another guard is running');
    assert.equal(store.acquireLock(NOW, () => false), null, 'that process is gone: take over');
    store.writeStatus(status({ pid: 424242 }));
    assert.equal(store.acquireLock(NOW + 60_000, () => true), null, 'its heartbeat is stale: take over');
    store.releaseLock();
    assert.equal(existsSync(path.join(store.dir, FILES.lock)), false);
  });
});

test('requests from the command line reach the guard once and are answered', () => {
  withStore((store) => {
    const id = store.submitControl('restore', NOW);
    assert.match(id, /^[0-9a-f]{16}$/);
    assert.equal(store.takeControlResponse(id), null);
    assert.deepEqual(store.takeControlRequests(NOW + 500), [{ id, cmd: 'restore' }]);
    assert.deepEqual(store.takeControlRequests(NOW + 600), [], 'a request is taken only once');
    store.respondControl(id, { ok: true, code: 'restored' });
    assert.deepEqual(store.takeControlResponse(id), { ok: true, code: 'restored' });
    assert.equal(store.takeControlResponse(id), null);
  });
});

test('SAFETY: an old request is never carried out late', () => {
  withStore((store) => {
    store.submitControl('restore', NOW);
    store.submitControl('stop', NOW);
    assert.deepEqual(store.takeControlRequests(NOW + CONTROL_MAX_AGE_MS + 1), []);
    assert.deepEqual(store.takeControlRequests(NOW + 100), [], 'and it was removed, not kept for later');
  });
});

test('files in the request folder that are not requests are ignored or discarded', () => {
  withStore((store, dir) => {
    const control = path.join(dir, FILES.control);
    writeFileSync(path.join(control, 'req-0123456789abcdef.json'), '{"v":1,"cmd":"format-disk","at":"2026-11-26T12:00:05.000Z"}');
    writeFileSync(path.join(control, 'req-1123456789abcdef.json'), 'not json');
    writeFileSync(path.join(control, 'req-2123456789abcdef.json'), 'x'.repeat(5000));
    writeFileSync(path.join(control, 'req-3123456789abcdef.json'), '{"v":1,"cmd":"stop","at":"whenever"}');
    writeFileSync(path.join(control, 'req-..-evil.json'), '{"v":1,"cmd":"stop","at":"2026-11-26T12:00:05.000Z"}');
    writeFileSync(path.join(control, 'notes.txt'), 'hello');
    assert.deepEqual(store.takeControlRequests(NOW), []);
    assert.deepEqual(readdirSync(control).sort(), ['notes.txt', 'req-..-evil.json']);
    store.respondControl('../../evil', { ok: true, code: 'x' });
    assert.equal(store.takeControlResponse('../../evil'), null);
  });
});

test('starting a guard throws away requests and answers left from before', () => {
  withStore((store, dir) => {
    const id = store.submitControl('stop', NOW);
    store.respondControl(id, { ok: true, code: 'stopping' });
    store.submitControl('restore', NOW);
    store.purgeControl();
    assert.deepEqual(readdirSync(path.join(dir, FILES.control)), []);
    const withdrawn = store.submitControl('stop', NOW);
    store.withdrawControl(withdrawn);
    assert.deepEqual(store.takeControlRequests(NOW), []);
  });
});

test('SAFETY: deleting the data removes only our own files, never a folder with other content', () => {
  withStore((store, dir) => {
    store.writeConfig(config());
    store.appendAlert(record());
    store.appendService('2026-11-26T12:00:00.000Z', 'start');
    store.writeStatus(status());
    store.acquireLock(NOW);
    store.submitControl('stop', NOW);
    writeFileSync(path.join(dir, 'my-notes.txt'), 'keep me');
    mkdirSync(path.join(dir, 'photos'));
    store.removeAll();
    assert.deepEqual(readdirSync(dir).sort(), ['my-notes.txt', 'photos']);
  });
  withStore((store, dir) => {
    store.writeConfig(config());
    store.removeAll();
    assert.equal(existsSync(dir), false, 'an empty data folder is removed');
    assert.equal(existsSync(path.dirname(dir)), true, 'its parent is left alone');
  });
});
