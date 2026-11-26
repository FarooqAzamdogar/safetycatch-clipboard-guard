// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The running guard and the command line, with a pretend platform.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';

import { analyzeCommand } from 'safetycatch-engine';

import { EXIT, formatTime, runCli, type CliIo } from '../src/cli.ts';
import { FORMAT_EXCLUDE } from '../src/core/clipboard-policy.ts';
import { neutralText } from '../src/i18n/index.ts';
import { FILES } from '../src/paths.ts';
import { AdapterError } from '../src/platform/adapter.ts';
import { PRODUCT } from '../src/product.ts';
import { GuardService } from '../src/service.ts';
import { Store } from '../src/store.ts';
import { ATTACKS, clip, config, FakeAdapter, FakeClock, flush, launch, proc, tempDir } from './helpers.ts';

const NO_FACTS = { canonical: null, exists: false, createdMs: null, cookieBytes: null, loginsFile: false };

function service() {
  const temp = tempDir();
  const clock = new FakeClock();
  const adapter = new FakeAdapter();
  const store = new Store(path.join(temp.dir, 'data'));
  const lines: string[] = [];
  const tasks: Array<{ ms: number; task: () => void; stopped: boolean }> = [];
  const svc = new GuardService({
    adapter,
    store,
    analyze: analyzeCommand,
    inspector: { inspect: () => Promise.resolve(NO_FACTS) },
    env: { TEMP: 'C:\\Users\\Sam\\AppData\\Local\\Temp', LANG: 'en_US' },
    now: clock.now,
    print: (line) => lines.push(line),
    every: (ms, task) => {
      const entry = { ms, task, stopped: false };
      tasks.push(entry);
      return () => {
        entry.stopped = true;
      };
    },
    language: 'en',
    pid: process.pid,
  });
  /** Deliver a clipboard event the way the adapter would and wait until it is handled. */
  const copy = async (text: string | null, extra = {}): Promise<void> => {
    adapter.handlers!.onClipboard(clip(text, extra));
    await flush(40);
  };
  const dataFiles = (): string => readdirSync(store.dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => readFileSync(path.join(e.parentPath, e.name), 'utf8'))
    .join('\n');
  return { temp, clock, adapter, store, lines, tasks, svc, copy, dataFiles };
}

test('starting: the lock is taken, watching is switched on, the status file says "running"', async () => {
  const s = service();
  try {
    assert.deepEqual(await s.svc.start(), { started: true });
    assert.deepEqual(s.adapter.watchCalls.at(-1), { clipboard: true, clipboardIntervalMs: 250, browsers: true, browserIntervalMs: 3000, browserProcessNames: ['chrome', 'msedge', 'brave', 'vivaldi', 'opera', 'firefox'] });
    const status = s.store.readStatus();
    assert.equal(status?.state, 'running');
    assert.equal(status?.pid, process.pid);
    assert.equal(status?.helper, 'running');
    assert.match(s.lines[0]!, /SafetyCatch Desktop 0\.1\.0 is running/);
    assert.deepEqual(s.tasks.map((t) => t.ms).sort((a, b) => a - b), [1000, 5000]);
    await s.svc.stop();
    assert.equal(s.store.readStatus()?.state, 'stopped');
    assert.equal(s.adapter.stopped, 1);
    assert.ok(s.tasks.every((t) => t.stopped), 'no repeating task is left running');
    assert.ok(!readdirSync(s.store.dir).includes(FILES.lock), 'the lock is released');
    await s.svc.done;
  } finally {
    s.temp.remove();
  }
});

test('a second guard for the same user refuses to start', async () => {
  const s = service();
  try {
    await s.svc.start();
    const other = new GuardService({ adapter: new FakeAdapter(), store: s.store, analyze: analyzeCommand, inspector: { inspect: () => Promise.resolve(NO_FACTS) }, env: {}, now: s.clock.now, print: () => undefined, every: () => () => undefined, pid: 999_999 });
    assert.deepEqual(await other.start(), { started: false, runningPid: process.pid });
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

test('END TO END: a dangerous copy is replaced, announced, logged, and shown in the status', async () => {
  const s = service();
  try {
    await s.svc.start();
    await s.copy(ATTACKS['classic']!, { seq: 4 });
    assert.deepEqual(s.adapter.clipboardWrites, [{ text: neutralText('en'), options: { markPrivate: true, ifSeq: 4 } }]);
    assert.equal(s.adapter.notifications.length, 1);
    assert.match(s.lines.at(-1)!, /BLOCKED a dangerous command on the clipboard \(critical\)/);
    const alerts = s.store.readAlerts(5);
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0]!.action, 'neutralized');
    const status = s.store.readStatus()!;
    assert.equal(status.counters.alerts, 1);
    assert.equal(status.counters.neutralized, 1);
    assert.ok(status.lastAlertAt);
    assert.equal(status.blocked?.level, 'critical');
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

test('PRIVACY END TO END: nothing from the clipboard is in any file or status line', async () => {
  const s = service();
  try {
    await s.svc.start();
    const secret = 'QQ-MARKER-55102';
    await s.copy(`${ATTACKS['classic']!} ; echo ${secret} https://${secret}.example.test/x`);
    await s.copy(`my password is ${secret}`);
    await s.copy(secret);
    await s.copy(null, { kind: 'private', formats: [FORMAT_EXCLUDE] });
    await s.svc.tick();
    await s.svc.stop();
    const everything = s.dataFiles() + s.lines.join('\n') + JSON.stringify(s.adapter.notifications);
    assert.ok(everything.length > 200);
    assert.ok(!everything.includes(secret), 'the marker leaked to disk, a status line or a notification');
    assert.ok(!everything.includes('MARKER'));
    assert.ok(!everything.includes('cdn.example.test'));
  } finally {
    s.temp.remove();
  }
});

test('a blocked text can be restored on request, and the request is answered', async () => {
  const s = service();
  try {
    await s.svc.start();
    await s.copy(ATTACKS['pipeToShell']!);
    const id = s.store.submitControl('restore', s.clock.now());
    await s.svc.pollControl();
    assert.deepEqual(s.store.takeControlResponse(id), { ok: true, code: 'restored' });
    assert.deepEqual(s.adapter.clipboardWrites.at(-1), { text: ATTACKS['pipeToShell']!, options: { markPrivate: false } });
    assert.equal(s.store.readStatus()?.blocked, null);
    assert.match(s.lines.at(-1)!, /put back on the clipboard because you asked/);
    const again = s.store.submitControl('restore', s.clock.now());
    await s.svc.pollControl();
    assert.deepEqual(s.store.takeControlResponse(again), { ok: false, code: 'nothing' });
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

test('the blocked text is forgotten after its time and when the guard stops', async () => {
  const s = service();
  try {
    await s.svc.start();
    await s.copy(ATTACKS['classic']!);
    s.clock.advance(10 * 60_000 + 1);
    await s.svc.tick();
    assert.equal(s.store.readStatus()?.blocked, null);
    assert.equal(await s.svc.guard.restore(), 'nothing');
    await s.copy(ATTACKS['mshta']!);
    assert.ok(s.svc.guard.blockedInfo());
    await s.svc.stop();
    assert.equal(s.svc.guard.blockedInfo(), null);
  } finally {
    s.temp.remove();
  }
});

test('a stop request from the command line stops the guard', async () => {
  const s = service();
  try {
    await s.svc.start();
    const id = s.store.submitControl('stop', s.clock.now());
    await s.svc.pollControl();
    await s.svc.done;
    assert.deepEqual(s.store.takeControlResponse(id), { ok: true, code: 'stopping' });
    assert.equal(s.store.readStatus()?.state, 'stopped');
    assert.equal(s.adapter.stopped, 1);
  } finally {
    s.temp.remove();
  }
});

test('changed settings are picked up while running', async () => {
  const s = service();
  try {
    await s.svc.start();
    s.store.writeConfig(config({ mode: 'off', browserWatch: false }));
    await s.svc.tick();
    assert.deepEqual([s.adapter.watchCalls.at(-1)!.clipboard, s.adapter.watchCalls.at(-1)!.browsers], [false, false]);
    assert.match(s.lines.at(-1)!, /Settings changed/);
    await s.copy(ATTACKS['classic']!);
    assert.equal(s.adapter.clipboardWrites.length, 0, 'switched off: nothing is touched');
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

test('a browser alert reaches the notification, the log and the status line', async () => {
  const s = service();
  try {
    await s.svc.start();
    s.adapter.handlers!.onBrowserProcesses([launch(proc('chrome.exe', 'chrome.exe --remote-debugging-port=9222', { pid: 77 }), [proc('grab.exe', 'grab.exe', { path: 'C:\\Users\\Sam\\Downloads\\grab.exe', createdMs: s.clock.now() - 5000 })])]);
    await flush(40);
    assert.equal(s.adapter.notifications.at(-1)!.tag, 'browser');
    assert.match(s.lines.at(-1)!, /Browser alert \(critical\): Google Chrome was started in remote-control mode by grab\.exe/);
    assert.deepEqual(s.store.readAlerts(1)[0]!.browser, 'chrome');
    assert.equal(s.store.readStatus()?.counters.browserAlerts, 1);
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

test('helper trouble is reported in plain words and recorded', async () => {
  const s = service();
  try {
    await s.svc.start();
    s.adapter.handlers!.onState({ state: 'restarting', retryInMs: 2000, restarts: 2 });
    assert.match(s.lines.at(-1)!, /Restarting in 2 s \(restart number 2\)/);
    assert.equal(s.store.readStatus()?.helper, 'restarting');
    assert.equal(s.store.readStatus()?.helperRestarts, 2);
    s.adapter.handlers!.onState({ state: 'running' });
    assert.match(s.lines.at(-1)!, /helper is running/);
    s.adapter.handlers!.onState({ state: 'blocked', reason: 'integrity', retryInMs: 60000 });
    assert.match(s.lines.at(-1)!, /does not match.*NOT running/);
    assert.match(readFileSync(path.join(s.store.dir, FILES.service), 'utf8'), /helper-restart count=2 in=2000\n.*helper-running\n.*helper-blocked integrity/);
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

test('a helper that must not be used stops the start with a clear result', async () => {
  const s = service();
  try {
    s.adapter.startError = new AdapterError('integrity');
    assert.deepEqual(await s.svc.start(), { started: false, blocked: 'integrity' });
    assert.ok(!readdirSync(s.store.dir).includes(FILES.lock));
    await s.svc.done;
  } finally {
    s.temp.remove();
  }
});

test('FAIL SAFE: a clipboard that cannot be read is reported, not hidden', async () => {
  const s = service();
  try {
    await s.svc.start();
    await s.svc.tick();
    assert.equal(s.store.readStatus()?.clipboardReadable, true);
    // The helper reports read errors on two checks in a row: another program holds the clipboard.
    s.adapter.clipboardErrors = 3;
    await s.svc.tick();
    assert.ok(!s.lines.some((l) => /cannot be read/.test(l)), 'one failed look is not worth a message');
    s.adapter.clipboardErrors = 7;
    await s.svc.tick();
    assert.match(s.lines.at(-1)!, /clipboard cannot be read right now.*NOT checked/);
    assert.equal(s.store.readStatus()?.clipboardReadable, false);
    s.adapter.clipboardErrors = 11;
    await s.svc.tick();
    assert.equal(s.lines.filter((l) => /cannot be read right now/.test(l)).length, 1, 'said once');
    // No new errors: readable again.
    await s.svc.tick();
    assert.match(s.lines.at(-1)!, /can be read again/);
    assert.equal(s.store.readStatus()?.clipboardReadable, true);
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

test('upkeep that is still waiting for the helper when the guard stops does not write "running" over "stopped"', async () => {
  const s = service();
  try {
    await s.svc.start();
    let release: () => void = () => undefined;
    s.adapter.health = () => new Promise((resolve) => (release = () => resolve({ uptimeMs: 1, cpuMs: 1, memoryMb: 1, clipboardErrors: 0, processErrors: 0 })));
    const ticking = s.svc.tick();
    await flush();
    await s.svc.stop();
    assert.equal(s.store.readStatus()?.state, 'stopped');
    release();
    await ticking;
    assert.equal(s.store.readStatus()?.state, 'stopped');
  } finally {
    s.temp.remove();
  }
});

test('when notifications are off and a window was used instead, that is said once', async () => {
  const s = service();
  try {
    await s.svc.start();
    s.adapter.notifyResult = { delivered: true, method: 'window', fellBack: true };
    await s.copy(ATTACKS['classic']!);
    s.clock.advance(60_000);
    await s.copy(ATTACKS['mshta']!);
    assert.equal(s.lines.filter((l) => /alerts open in a window instead/.test(l)).length, 1);
    await s.svc.stop();
  } finally {
    s.temp.remove();
  }
});

// ---------------------------------------------------------------- command line

function cli(over: Partial<CliIo> = {}) {
  const temp = tempDir();
  const out: string[] = [];
  const err: string[] = [];
  const adapter = new FakeAdapter();
  const asked: string[] = [];
  const clock = new FakeClock();
  const state = { answer: null as string | null | ((code: string) => string), code: '4821', stopHandler: null as (() => void) | null };
  const io: CliIo = {
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    ask: (q) => {
      asked.push(q);
      return Promise.resolve(typeof state.answer === 'function' ? state.answer(state.code) : state.answer);
    },
    env: { SAFETYCATCH_DESKTOP_HOME: path.join(temp.dir, 'data'), LANG: 'en_US', SystemRoot: 'C:\\Windows' },
    platform: 'win32',
    now: clock.now,
    code: () => state.code,
    sleep: () => {
      clock.advance(200);
      return Promise.resolve();
    },
    every: () => () => undefined,
    createAdapter: () => adapter,
    onStopSignal: (h) => {
      state.stopHandler = h;
    },
    pid: process.pid,
    execPath: 'C:\\Program Files\\nodejs\\node.exe',
    cliPath: 'C:\\Tools\\SafetyCatch\\dist\\safetycatch-desktop.mjs',
    helperDirectory: path.join(temp.dir, 'helper'),
    ...over,
  };
  const store = new Store(path.join(temp.dir, 'data'));
  return { temp, out, err, adapter, asked, clock, state, io, store, run: (...argv: string[]) => runCli(argv, io) };
}

test('--version and --help', async () => {
  const c = cli();
  try {
    assert.equal(await c.run('--version'), EXIT.ok);
    assert.equal(c.out[0], `safetycatch-desktop ${PRODUCT.version}`);
    assert.equal(await c.run('--help'), EXIT.ok);
    for (const word of ['start', 'check-clipboard', 'status', 'log', 'config', 'install-startup', 'uninstall-startup', 'restore']) assert.ok(c.out.join('\n').includes(word), word);
    assert.equal(await c.run(), EXIT.usage);
    assert.equal(await c.run('frobnicate'), EXIT.usage);
    assert.equal(await c.run('status', '--no-such-flag'), EXIT.usage);
    assert.match(c.err.at(-1)!, /Unknown command or option/);
  } finally {
    c.temp.remove();
  }
});

test('the version in the program matches package.json', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string; name: string; bin: Record<string, string> };
  assert.equal(pkg.version, PRODUCT.version);
  assert.ok(pkg.bin[PRODUCT.cli]);
});

test('status when nothing is running, and as JSON', async () => {
  const c = cli();
  try {
    assert.equal(await c.run('status'), EXIT.ok);
    assert.match(c.out[0]!, /is not running/);
    assert.ok(c.out.some((l) => /Starts when you sign in: no/.test(l)));
    c.out.length = 0;
    assert.equal(await c.run('status', '--json'), EXIT.ok);
    const json = JSON.parse(c.out.join('\n')) as { running: boolean; config: { mode: string } };
    assert.equal(json.running, false);
    assert.equal(json.config.mode, 'neutralize');
  } finally {
    c.temp.remove();
  }
});

test('config get and set', async () => {
  const c = cli();
  try {
    assert.equal(await c.run('config', 'get'), EXIT.ok);
    assert.ok(c.out.includes('mode = neutralize') && c.out.includes('browserWatch = on'));
    assert.equal(await c.run('config', 'set', 'notify', 'both'), EXIT.ok);
    assert.equal(c.store.readConfig().config.notify, 'both');
    c.out.length = 0;
    assert.equal(await c.run('config', 'get', 'notify'), EXIT.ok);
    assert.deepEqual(c.out, ['both']);
    assert.equal(await c.run('config', 'set', 'mode', 'sometimes'), EXIT.usage);
    assert.match(c.err.at(-1)!, /Allowed: neutralize \| warn \| off/);
    assert.equal(await c.run('config', 'set', 'nope', '1'), EXIT.usage);
    assert.equal(await c.run('config', 'set', 'mode'), EXIT.usage);
    assert.equal(await c.run('config', 'frob'), EXIT.usage);
  } finally {
    c.temp.remove();
  }
});

test('FRICTION: lowering protection needs the freshly generated code typed in', async () => {
  const c = cli();
  try {
    // No terminal: refused.
    c.state.answer = null;
    assert.equal(await c.run('config', 'set', 'mode', 'off'), EXIT.cancelled);
    assert.match(c.err.at(-1)!, /confirm by typing/);
    assert.equal(c.store.readConfig().config.mode, 'neutralize');
    // Wrong answer (for example the next line of a pasted block): cancelled.
    c.state.answer = 'yes';
    assert.equal(await c.run('config', 'set', 'mode', 'off'), EXIT.cancelled);
    assert.equal(c.store.readConfig().config.mode, 'neutralize');
    // The right code.
    c.state.answer = (code) => ` ${code} `;
    assert.equal(await c.run('config', 'set', 'mode', 'warn'), EXIT.ok);
    assert.equal(c.store.readConfig().config.mode, 'warn');
    assert.ok(c.asked.every((q) => q.includes('4821')));
    assert.ok(c.out.some((l) => /dangerous commands stay on the clipboard/.test(l)));
    // Raising protection needs no confirmation.
    const before = c.asked.length;
    assert.equal(await c.run('config', 'set', 'mode', 'neutralize'), EXIT.ok);
    assert.equal(c.asked.length, before);
    // Switching the browser watch off is lowering protection too.
    c.state.answer = 'no';
    assert.equal(await c.run('config', 'set', 'browserWatch', 'off'), EXIT.cancelled);
  } finally {
    c.temp.remove();
  }
});

test('check-clipboard: private, empty, ordinary, harmless and dangerous content', async () => {
  const c = cli();
  try {
    c.adapter.clipboard = clip(null, { kind: 'private', formats: [FORMAT_EXCLUDE] });
    assert.equal(await c.run('check-clipboard'), EXIT.ok);
    assert.match(c.out.at(-1)!, /marked private.*It was not read/);
    c.adapter.clipboard = clip(null);
    assert.equal(await c.run('check-clipboard'), EXIT.ok);
    assert.match(c.out.at(-1)!, /holds no text/);
    c.adapter.clipboard = clip('just an ordinary sentence here');
    assert.equal(await c.run('check-clipboard'), EXIT.ok);
    assert.match(c.out.at(-1)!, /does not look like a command/);
    c.adapter.clipboard = clip('ls -la | grep txt');
    assert.equal(await c.run('check-clipboard'), EXIT.ok);
    assert.match(c.out.at(-1)!, /not a guarantee/);
    c.out.length = 0;
    c.adapter.clipboard = clip(ATTACKS['classic']!);
    assert.equal(await c.run('check-clipboard'), EXIT.danger);
    assert.match(c.out[0]!, /Clipboard check: Critical/i);
    assert.ok(c.out.some((l) => l.includes('[cmd.combo.lure]')));
    assert.equal(c.adapter.clipboardWrites.length, 0, 'checking never changes the clipboard');
    assert.equal(c.adapter.notifications.length, 0);
    assert.equal(c.adapter.started, c.adapter.stopped, 'the helper is stopped after every check');
  } finally {
    c.temp.remove();
  }
});

test('check-clipboard --json gives level and rule ids only', async () => {
  const c = cli();
  try {
    c.adapter.clipboard = clip(ATTACKS['pipeToShell']!);
    assert.equal(await c.run('check-clipboard', '--json'), EXIT.danger);
    assert.deepEqual(JSON.parse(c.out[0]!), { state: 'checked', level: 'high', rules: ['cmd.unix.pipe-to-shell'], truncated: false });
    c.out.length = 0;
    c.adapter.clipboard = clip(ATTACKS['classic']!, { historyAllowed: false });
    assert.equal(await c.run('check-clipboard', '--json'), EXIT.ok);
    assert.deepEqual(JSON.parse(c.out[0]!), { state: 'private' });
  } finally {
    c.temp.remove();
  }
});

test('log shows recent alerts without any clipboard text', async () => {
  const c = cli();
  try {
    assert.equal(await c.run('log'), EXIT.ok);
    assert.match(c.out[0]!, /No alerts recorded yet/);
    c.store.ensure();
    c.store.appendAlert({ t: '2026-11-26T12:00:00.000Z', kind: 'clipboard', level: 'critical', rules: ['cmd.combo.lure'], action: 'neutralized' });
    c.store.appendAlert({ t: '2026-11-26T12:01:00.000Z', kind: 'browser', level: 'high', rules: ['proc.debug-port'], action: 'reported', browser: 'chrome', pid: 9, parent: 'x.exe' });
    c.out.length = 0;
    assert.equal(await c.run('log', '-n', '1'), EXIT.ok);
    assert.equal(c.out.length, 2);
    assert.match(c.out[1]!, /browser .*reported chrome <- x\.exe {2}proc\.debug-port/);
    c.out.length = 0;
    assert.equal(await c.run('log', '--json'), EXIT.ok);
    assert.equal((JSON.parse(c.out.join('\n')) as unknown[]).length, 2);
    assert.equal(await c.run('log', '-n', 'many'), EXIT.usage);
  } finally {
    c.temp.remove();
  }
});

test('restore and stop say so when no guard is running', async () => {
  const c = cli();
  try {
    assert.equal(await c.run('restore'), EXIT.state);
    assert.match(c.out.at(-1)!, /no blocked text to restore/);
    assert.equal(await c.run('stop'), EXIT.state);
    assert.match(c.out.at(-1)!, /is not running/);
    assert.equal(c.asked.length, 0);
  } finally {
    c.temp.remove();
  }
});

async function withRunningGuard(run: (c: ReturnType<typeof cli>, svc: GuardService, adapter: FakeAdapter) => Promise<void>): Promise<void> {
  const c = cli();
  const guardAdapter = new FakeAdapter();
  const svc = new GuardService({ adapter: guardAdapter, store: c.store, analyze: analyzeCommand, inspector: { inspect: () => Promise.resolve(NO_FACTS) }, env: {}, now: c.clock.now, print: () => undefined, every: () => () => undefined, language: 'en', pid: process.pid });
  // The command line "sleeps" while waiting for an answer: let the guard work then.
  c.io.sleep = async () => {
    c.clock.advance(200);
    await svc.pollControl();
    await svc.tick();
  };
  try {
    await svc.start();
    await run(c, svc, guardAdapter);
  } finally {
    await svc.stop();
    c.temp.remove();
  }
}

test('FRICTION: restore explains the risk, needs the typed code, and only then restores', async () => {
  await withRunningGuard(async (c, svc, guardAdapter) => {
    guardAdapter.handlers!.onClipboard(clip(ATTACKS['classic']!));
    await flush(40);
    await svc.tick();
    c.state.answer = 'RESTORE';
    assert.equal(await c.run('restore'), EXIT.cancelled);
    assert.equal(guardAdapter.clipboardWrites.length, 1, 'nothing was restored');
    assert.ok(c.out.some((l) => /looked like an attack/.test(l)));
    assert.ok(c.out.some((l) => /that is the attack/.test(l)));
    assert.ok(c.out.some((l) => /cmd\.combo\.lure/.test(l)));
    assert.ok(!c.out.join('\n').includes('cdn.example.test'), 'the blocked text itself is never printed');
    c.state.answer = (code) => code;
    assert.equal(await c.run('restore'), EXIT.ok);
    assert.equal(guardAdapter.clipboardWrites.at(-1)!.text, ATTACKS['classic']!);
    assert.match(c.out.at(-1)!, /back on your clipboard/);
    assert.equal(await c.run('restore'), EXIT.state);
  });
});

test('FRICTION: stop needs the typed code; status shows the running guard', async () => {
  await withRunningGuard(async (c, svc) => {
    assert.equal(await c.run('status'), EXIT.ok);
    assert.match(c.out[0]!, /is running \(process \d+/);
    assert.ok(c.out.some((l) => /Windows helper: running/.test(l)));
    assert.equal(await c.run('start'), EXIT.state);
    assert.match(c.err.at(-1)!, /already running/);
    assert.equal(await c.run('cleanup'), EXIT.state);
    c.state.answer = null;
    assert.equal(await c.run('stop'), EXIT.cancelled);
    assert.equal(c.store.readStatus()?.state, 'running');
    c.state.answer = (code) => code;
    assert.equal(await c.run('stop'), EXIT.ok);
    await svc.done;
    assert.match(c.out.at(-1)!, /has stopped/);
  });
});

test('start runs until asked to stop, then exits cleanly', async () => {
  const c = cli();
  try {
    const running = c.run('start');
    await flush(60);
    assert.ok(c.state.stopHandler, 'Ctrl+C is wired up');
    assert.ok(c.out.some((l) => /^\[\d\d:\d\d:\d\d\] SafetyCatch Desktop 0\.1\.0 is running/.test(l)));
    assert.ok(c.out.some((l) => /Press Ctrl\+C to stop/.test(l)));
    c.state.stopHandler!();
    assert.equal(await running, EXIT.ok);
    assert.equal(c.adapter.stopped, 1);
    assert.equal(c.store.readStatus()?.state, 'stopped');
  } finally {
    c.temp.remove();
  }
});

test('start refuses a helper that fails its check', async () => {
  const c = cli();
  try {
    c.adapter.startError = new AdapterError('integrity');
    assert.equal(await c.run('start'), EXIT.unavailable);
    assert.match(c.err.at(-1)!, /does not match.*NOT running/);
  } finally {
    c.temp.remove();
  }
});

test('on a system without an adapter the guard says so, while status and config still work', async () => {
  const c = cli({ platform: 'linux', createAdapter: () => null, env: { HOME: '/home/sam', SAFETYCATCH_DESKTOP_HOME: undefined } });
  c.io.env = { ...c.io.env, SAFETYCATCH_DESKTOP_HOME: path.join(c.temp.dir, 'data') };
  try {
    for (const command of ['start', 'check-clipboard', 'install-startup', 'uninstall-startup', 'cleanup']) {
      assert.equal(await c.run(command), EXIT.unavailable, command);
      assert.match(c.err.at(-1)!, /guards Windows only for now/);
    }
    assert.equal(await c.run('status'), EXIT.ok);
    assert.match(c.out[0]!, /only guards Windows/);
    assert.equal(await c.run('config', 'set', 'notify', 'window'), EXIT.ok);
  } finally {
    c.temp.remove();
  }
});

test('install-startup creates the shortcut only on request, and uninstall removes it', async () => {
  const c = cli();
  try {
    assert.equal(c.adapter.installed.length, 0);
    // Hidden start needs the launcher script to pass its check; here it is missing.
    assert.equal(await c.run('install-startup'), EXIT.unavailable);
    assert.equal(c.adapter.installed.length, 0);
    assert.equal(await c.run('install-startup', '--visible'), EXIT.ok);
    assert.deepEqual(c.adapter.installed[0]!.spec, {
      target: 'C:\\Program Files\\nodejs\\node.exe',
      args: '"C:\\Tools\\SafetyCatch\\dist\\safetycatch-desktop.mjs" start --background',
      workingDirectory: 'C:\\Tools\\SafetyCatch\\dist',
      description: 'SafetyCatch Desktop: clipboard and browser guard',
    });
    assert.equal(c.adapter.installed[0]!.directory, undefined, 'the real Startup folder unless a test redirects it');
    assert.match(c.out.join('\n'), /will start when you sign in/);
    assert.equal(await c.run('uninstall-startup'), EXIT.ok);
    assert.match(c.out.at(-1)!, /no longer start/);
    assert.equal(await c.run('uninstall-startup'), EXIT.ok);
    assert.match(c.out.at(-1)!, /no startup shortcut to remove/);
  } finally {
    c.temp.remove();
  }
});

test('cleanup removes what was added to Windows and keeps the data unless asked', async () => {
  const c = cli();
  try {
    c.store.writeConfig(config({ notify: 'both' }));
    assert.equal(await c.run('cleanup'), EXIT.ok);
    assert.equal(c.adapter.identityRemoved, 1);
    assert.equal(c.store.readConfig().config.notify, 'both');
    assert.equal(await c.run('cleanup', '--data'), EXIT.ok);
    assert.equal(c.store.readConfig().config.notify, 'toast', 'settings are gone: defaults again');
  } finally {
    c.temp.remove();
  }
});

test('messages follow the chosen language', async () => {
  const c = cli();
  try {
    assert.equal(await c.run('--lang', 'es', 'status'), EXIT.ok);
    assert.match(c.out[0]!, /no est\u00e1 en marcha/);
    c.out.length = 0;
    writeFileSync(path.join(c.temp.dir, 'x'), '');
    c.store.writeConfig(config({ language: 'fr' }));
    assert.equal(await c.run('status'), EXIT.ok);
    assert.match(c.out[0]!, /ne tourne pas/);
  } finally {
    c.temp.remove();
  }
});

test('an internal error is reported as "nothing was checked", never as safe', async () => {
  const c = cli({
    createAdapter: () => {
      throw new Error('boom');
    },
  });
  try {
    assert.equal(await c.run('check-clipboard'), EXIT.internal);
    assert.match(c.err.at(-1)!, /Nothing was checked/);
  } finally {
    c.temp.remove();
  }
});

test('formatTime has one fixed shape', () => {
  assert.match(formatTime(Date.UTC(2026, 10, 26, 12, 0, 0)), /^2026-11-2[67] \d\d:\d\d:00$/);
});
