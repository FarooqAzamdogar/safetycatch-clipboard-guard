// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';

import { analyzeCommand } from 'safetycatch-engine';

import type { Config } from '../src/config.ts';
import { BrowserWatcher, NOTIFY_GAP_MS, type ProfileInspector } from '../src/core/browser-watcher.ts';
import { envInfoFrom } from '../src/core/browsers.ts';
import type { ProfileFacts } from '../src/core/launch-score.ts';
import { createProfileInspector } from '../src/platform/profile-inspector.ts';
import { config, FakeClock, launch, proc, Recorder, tempDir } from './helpers.ts';

const HOME = 'C:\\Users\\Sam';
const TMP = `${HOME}\\AppData\\Local\\Temp`;
const ENV = envInfoFrom({ TEMP: TMP, USERPROFILE: HOME });
const NO_FACTS: ProfileFacts = { canonical: null, exists: false, createdMs: null, cookieBytes: null, loginsFile: false };

function setup(overrides: Partial<Config> = {}, inspector?: ProfileInspector) {
  const clock = new FakeClock();
  const rec = new Recorder();
  const inspected: string[] = [];
  const reports: unknown[] = [];
  const watcher = new BrowserWatcher({
    inspector: inspector ?? {
      inspect: (directory) => {
        inspected.push(directory);
        return Promise.resolve(NO_FACTS);
      },
    },
    rateCommand: (c) => analyzeCommand(c).level,
    notify: rec.notify,
    log: rec.log,
    now: clock.now,
    config: () => config(overrides),
    locale: () => 'en',
    env: ENV,
    report: (a) => reports.push(a),
  });
  return { clock, rec, watcher, inspected, reports };
}

const thief = (pid = 5000) => launch(proc('chrome.exe', 'chrome.exe --remote-debugging-port=9222 --headless', { pid, parentPid: 4444 }), [proc('upd.exe', 'upd.exe --silent', { pid: 4444, path: `${TMP}\\upd.exe`, createdMs: Date.UTC(2026, 10, 26, 11, 59, 0) })]);

test('a remote-control launch on the real profile from Temp: notification, log line, status report', async () => {
  const { watcher, rec, reports } = setup();
  const alerts = await watcher.handle([thief()]);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0]!.level, 'critical');
  assert.equal(alerts[0]!.notified, true);
  assert.equal(rec.notifications.length, 1);
  assert.match(rec.notifications[0]!.body, /remote-control mode that malware uses to copy your logins/);
  assert.match(rec.notifications[0]!.title, /Google Chrome/);
  assert.deepEqual(rec.logs[0], {
    t: '2026-11-26T12:00:00.000Z',
    kind: 'browser',
    level: 'critical',
    rules: ['proc.debug-port', 'proc.headless', 'ctx.profile-real', 'ctx.parent-risky-path'],
    action: 'reported',
    browser: 'chrome',
    pid: 5000,
    parent: 'upd.exe',
  });
  assert.equal(reports.length, 1);
  assert.deepEqual({ ...watcher.counters }, { processes: 1, browsers: 1, flagged: 1, alerts: 1 });
});

test('PRIVACY: command lines and paths never reach the log or the notification', async () => {
  const { watcher, rec } = setup();
  const secretUrl = 'https://intranet.example.test/reset?token=SECRET-TOKEN-991';
  const event = launch(proc('chrome.exe', `chrome.exe --remote-debugging-port=9222 ${secretUrl}`, { pid: 5001 }), [proc('upd.exe', `upd.exe --key SECRET-KEY-17`, { path: `${TMP}\\SECRET-DIR\\upd.exe` })]);
  await watcher.handle([event]);
  const written = rec.everythingWritten();
  for (const leaked of ['SECRET-TOKEN-991', 'SECRET-KEY-17', 'SECRET-DIR', 'intranet.example.test', '--remote-debugging-port']) assert.ok(!written.includes(leaked), leaked);
});

test('each launch is judged once, however often it is reported', async () => {
  const { watcher, rec } = setup();
  await watcher.handle([thief()]);
  await watcher.handle([thief()]);
  await watcher.handle([thief(), thief()]);
  assert.equal(rec.logs.length, 1);
  assert.equal(rec.notifications.length, 1);
});

test('helper processes of the browser and ordinary launches are ignored', async () => {
  const { watcher, rec, inspected } = setup();
  await watcher.handle([
    launch(proc('chrome.exe', 'chrome.exe --type=renderer --remote-debugging-port=9222', { pid: 1 })),
    launch(proc('chrome.exe', 'chrome.exe --profile-directory=Default', { pid: 2 })),
    launch(proc('msedge.exe', 'msedge.exe --no-startup-window', { pid: 3 })),
    launch(proc('notepad.exe', 'notepad.exe --remote-debugging-port=9222', { pid: 4 })),
    launch(proc('chrome.exe', null, { pid: 5 })),
  ]);
  assert.equal(rec.logs.length + rec.notifications.length, 0);
  assert.equal(inspected.length, 0);
  assert.equal(watcher.counters.browsers, 2);
});

test('a developer test run is neither logged nor notified', async () => {
  const { watcher, rec } = setup();
  const dev = launch(proc('chrome.exe', `chrome.exe --remote-debugging-pipe --user-data-dir=${TMP}\\playwright_chromiumdev_profile-x --headless`, { pid: 10, path: `${HOME}\\AppData\\Local\\ms-playwright\\chromium-1140\\chrome-win\\chrome.exe` }), [
    proc('node.exe', 'node node_modules\\@playwright\\test\\cli.js test', { path: 'C:\\Program Files\\nodejs\\node.exe', createdMs: Date.UTC(2026, 10, 26, 11, 59, 0) }),
  ]);
  const alerts = await watcher.handle([dev]);
  assert.deepEqual(alerts, []);
  assert.equal(rec.logs.length + rec.notifications.length, 0);
});

test('a medium launch is logged but does not notify', async () => {
  const { watcher, rec } = setup();
  const event = launch(proc('chrome.exe', `chrome.exe --remote-debugging-port=9222 --user-data-dir=${TMP}\\zz`, { pid: 20 }));
  const alerts = await watcher.handle([event]);
  assert.equal(alerts[0]!.level, 'medium');
  assert.equal(alerts[0]!.notified, false);
  assert.equal(rec.logs.length, 1);
  assert.equal(rec.notifications.length, 0);
  assert.equal(rec.logs[0]!.parent, undefined, 'no parent name when the launcher is gone');
});

test('at most one notification per browser in a short time, but every launch is logged', async () => {
  const { watcher, rec, clock } = setup();
  await watcher.handle([thief(5000)]);
  clock.advance(1000);
  await watcher.handle([thief(5001)]);
  clock.advance(NOTIFY_GAP_MS);
  await watcher.handle([thief(5002)]);
  assert.equal(rec.notifications.length, 2);
  assert.equal(rec.logs.length, 3);
});

test('a flood of flagged launches cannot flood the log', async () => {
  const { watcher, rec } = setup();
  await watcher.handle(Array.from({ length: 100 }, (_, i) => thief(6000 + i)));
  assert.equal(rec.logs.length, 30);
  assert.equal(watcher.counters.flagged, 100);
});

test('with the browser watch switched off nothing is judged', async () => {
  const { watcher, rec } = setup({ browserWatch: false });
  assert.deepEqual(await watcher.handle([thief()]), []);
  assert.equal(rec.logs.length + rec.notifications.length, 0);
});

test('a launch by another process of the same browser is recognised whatever the order in the batch', async () => {
  const { watcher } = setup();
  const child = launch(proc('chrome.exe', 'chrome.exe --remote-debugging-port=9222', { pid: 71, parentPid: 70 }));
  const parent = launch(proc('chrome.exe', 'chrome.exe', { pid: 70, parentPid: 1 }));
  const alerts = await watcher.handle([child, parent]);
  assert.equal(alerts[0]!.parent, 'browser');
  assert.equal(alerts[0]!.level, 'high');
});

test('only local profile folders are inspected, and a failing inspection does not hide the launch', async () => {
  const { watcher, inspected } = setup();
  await watcher.handle([launch(proc('chrome.exe', 'chrome.exe --remote-debugging-port=9222 --user-data-dir=\\\\attacker.example\\share\\p --user-data-dir=D:\\ok', { pid: 80 }))]);
  assert.deepEqual(inspected, ['D:\\ok']);
  const failing = setup({}, { inspect: () => Promise.reject(new Error('disk')) });
  const alerts = await failing.watcher.handle([launch(proc('chrome.exe', `chrome.exe --remote-debugging-port=9222 --user-data-dir=${TMP}\\q`, { pid: 81 }))]);
  assert.equal(alerts[0]!.level, 'medium');
});

test('a failing notification or log does not stop the watcher', async () => {
  const { watcher, rec } = setup();
  rec.notifyError = new Error('helper down');
  const alerts = await watcher.handle([thief()]);
  assert.equal(alerts[0]!.notified, false);
  assert.equal(rec.logs.length, 1);
});

test('the real inspector reads sizes and dates only, and refuses network paths', async () => {
  const { dir, remove } = tempDir();
  try {
    const profile = path.join(dir, 'profile');
    mkdirSync(path.join(profile, 'Default', 'Network'), { recursive: true });
    mkdirSync(path.join(profile, 'Profile 2', 'Network'), { recursive: true });
    writeFileSync(path.join(profile, 'Default', 'Network', 'Cookies'), Buffer.alloc(30_000));
    writeFileSync(path.join(profile, 'Profile 2', 'Network', 'Cookies'), Buffer.alloc(90_000));
    const inspector = createProfileInspector();
    const facts = await inspector.inspect(profile, 'chromium');
    assert.equal(facts.exists, true);
    assert.equal(facts.cookieBytes, 90_000);
    assert.ok(facts.createdMs !== null && Math.abs(facts.createdMs - Date.now()) < 120_000);
    assert.ok(facts.canonical !== null);

    const gecko = path.join(dir, 'ff');
    mkdirSync(gecko);
    writeFileSync(path.join(gecko, 'cookies.sqlite'), Buffer.alloc(300_000));
    writeFileSync(path.join(gecko, 'logins.json'), Buffer.alloc(900));
    assert.deepEqual({ ...(await inspector.inspect(gecko, 'gecko')), canonical: null, createdMs: null }, { canonical: null, exists: true, createdMs: null, cookieBytes: 300_000, loginsFile: true });

    for (const bad of ['\\\\attacker.example\\share\\p', '//attacker.example/share', path.join(dir, 'missing'), '', 'relative\\x', `${profile}\0x`]) {
      assert.equal((await inspector.inspect(bad, 'chromium')).exists, false, JSON.stringify(bad));
    }
    // A file is not a profile folder.
    assert.equal((await inspector.inspect(path.join(gecko, 'logins.json'), 'gecko')).exists, false);
  } finally {
    remove();
  }
});
