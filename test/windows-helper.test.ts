// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The real PowerShell helper on Windows: it starts, answers, and above all
// never stays behind as an orphan process.
//
// These tests do NOT touch the clipboard, show no notification and change no
// setting: the helper is started idle, asked for its health and for a
// shortcut in a scratch folder, and stopped. The clipboard path is exercised
// by `npm run smoke`, which must be started on purpose.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { helperDir } from '../src/paths.ts';
import { AdapterError, type AdapterState } from '../src/platform/adapter.ts';
import { encodeRequest, LineDecoder, parseHelperLine, type HelperMessage } from '../src/platform/windows/protocol.ts';
import { powershellPath } from '../src/platform/windows/startup.ts';
import { HELPER_SCRIPT, LAUNCHER_SCRIPT, spawnPowerShellHelper, WindowsAdapter } from '../src/platform/windows/windows-adapter.ts';
import { tempDir } from './helpers.ts';

const powershell = powershellPath(process.env);
const skip = process.platform !== 'win32' || !existsSync(powershell) ? 'needs Windows PowerShell 5.1' : false;
const options = { skip, timeout: 120_000 };

const noHandlers = { onClipboard: () => undefined, onBrowserProcesses: () => undefined, onState: () => undefined };
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

function processExists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

async function waitUntilGone(pid: number, withinMs = 15_000): Promise<boolean> {
  for (let waited = 0; waited < withinMs; waited += 100) {
    if (!processExists(pid)) return true;
    await sleep(100);
  }
  return !processExists(pid);
}

test('NO ORPHAN: start, ask for health, stop: the helper process is gone', options, async () => {
  const adapter = new WindowsAdapter();
  await adapter.start(noHandlers);
  const pid = adapter.helperPid;
  assert.ok(typeof pid === 'number' && processExists(pid));
  const health = await adapter.health();
  assert.ok(health.uptimeMs >= 0 && health.memoryMb > 0);
  assert.equal(health.clipboardErrors, 0);
  await adapter.stop();
  assert.equal(adapter.helperPid, undefined);
  assert.ok(await waitUntilGone(pid, 5_000), 'the helper is still running after stop()');
  // Stopping again is harmless.
  await adapter.stop();
});

test('NO ORPHAN: when its input closes (the service died), the helper exits by itself', options, async () => {
  const child = spawnPowerShellHelper(powershell, path.join(helperDir(), HELPER_SCRIPT));
  const decoder = new LineDecoder();
  const messages: HelperMessage[] = [];
  child.onData((chunk) => {
    for (const line of decoder.push(chunk)) messages.push(parseHelperLine(line));
  });
  let exitCode: number | null | undefined;
  child.onExit((code) => {
    exitCode = code;
  });
  const waitFor = async (found: (m: HelperMessage) => boolean): Promise<HelperMessage> => {
    for (let waited = 0; waited < 60_000; waited += 50) {
      const hit = messages.find(found);
      if (hit) return hit;
      await sleep(50);
    }
    throw new Error('the helper did not answer in time');
  };
  const hello = await waitFor((m) => m.type === 'hello');
  assert.ok(hello.type === 'hello' && hello.proto === 1 && hello.sta && hello.languageMode === 'FullLanguage');
  const pid = child.pid!;

  // Junk on its input does not kill it and is never executed.
  child.write('this is not json\n');
  child.write('{"id":"x","op":7}\n');
  child.write('{"id":1,"op":"no-such-op"}\n');
  child.write('{"id":2,"op":"notify","appId":"../../evil","tag":"x","style":"toast"}\n');
  child.write('{"id":3,"op":"startup","action":"install","name":"..\\\\..\\\\evil"}\n');
  child.write('{"id":4,"op":"set-clip","text":"not base64 !!"}\n');
  child.write(encodeRequest(5, 'ping'));
  const pong = await waitFor((m) => m.type === 'response' && m.id === 5);
  assert.ok(pong.type === 'response' && pong.ok);
  assert.equal(messages.filter((m) => m.type === 'helper-error').length, 2);
  const errorOf = (id: number): string | null | undefined => {
    const m = messages.find((x) => x.type === 'response' && x.id === id);
    return m?.type === 'response' ? m.error : undefined;
  };
  assert.equal(errorOf(1), 'unknown-op');
  assert.equal(errorOf(2), 'bad-request');
  assert.equal(errorOf(3), 'bad-request');
  assert.ok(errorOf(4)?.startsWith('exception:'), 'a failure is reported as a type name, not a message');
  assert.ok(!messages.some((m) => m.type === 'invalid'), 'everything the helper wrote was valid protocol');

  child.endInput();
  assert.ok(await waitUntilGone(pid, 10_000), 'the helper did not exit after its input closed');
  await sleep(100);
  assert.equal(exitCode, 0);
});

test('NO ORPHAN: when the service is killed outright, the helper exits by itself', options, async () => {
  const fixture = fileURLToPath(new URL('./fixtures/orphan-parent.ts', import.meta.url));
  const parent = spawn(process.execPath, [fixture], { stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true });
  let output = '';
  parent.stdout.on('data', (chunk: Buffer) => {
    output += chunk.toString('utf8');
  });
  let helperPid = 0;
  for (let waited = 0; waited < 60_000 && helperPid === 0; waited += 100) {
    const match = /HELPER_PID=(\d+)/.exec(output);
    if (match) helperPid = Number(match[1]);
    else await sleep(100);
  }
  try {
    assert.ok(helperPid > 0, 'the fixture did not report a helper');
    assert.ok(processExists(helperPid));
  } finally {
    // The hard way: no exit handler of the parent gets to run.
    parent.kill('SIGKILL');
  }
  assert.ok(await waitUntilGone(helperPid, 15_000), 'the helper survived its parent');
});

test('RESTART: a helper that is killed is started again, and stop() leaves nothing behind', options, async () => {
  const states: AdapterState[] = [];
  const adapter = new WindowsAdapter({ backoff: { baseMs: 200, maxMs: 2_000, factor: 2, stableMs: 60_000 } });
  await adapter.start({ ...noHandlers, onState: (s) => states.push(s) });
  const first = adapter.helperPid!;
  process.kill(first);
  let second: number | undefined;
  for (let waited = 0; waited < 60_000; waited += 100) {
    second = adapter.helperPid;
    if (second !== undefined && second !== first && states.at(-1)?.state === 'running') break;
    await sleep(100);
  }
  assert.ok(second !== undefined && second !== first, 'no new helper was started');
  assert.deepEqual(states.find((s) => s.state === 'restarting'), { state: 'restarting', retryInMs: 200, restarts: 1 });
  assert.equal(adapter.restarts, 1);
  assert.ok((await adapter.health()).uptimeMs >= 0, 'the new helper answers');
  await adapter.stop();
  assert.ok(await waitUntilGone(first, 2_000));
  assert.ok(await waitUntilGone(second, 5_000), 'the restarted helper is still running after stop()');
});

test('INTEGRITY: a helper file that was changed is not started', options, async () => {
  const { dir, remove } = tempDir();
  try {
    writeFileSync(path.join(dir, HELPER_SCRIPT), `${readFileSync(path.join(helperDir(), HELPER_SCRIPT), 'utf8')}\n# changed after the build\n`);
    const states: AdapterState[] = [];
    const adapter = new WindowsAdapter({ helperDirectory: dir });
    await assert.rejects(adapter.start({ ...noHandlers, onState: (s) => states.push(s) }), (e: unknown) => e instanceof AdapterError && e.code === 'integrity');
    assert.equal(adapter.helperPid, undefined, 'no process was started');
    assert.deepEqual(states.at(-1), { state: 'blocked', reason: 'integrity', retryInMs: 60_000 });
    await adapter.stop();
    // The untouched copy is accepted.
    copyFileSync(path.join(helperDir(), HELPER_SCRIPT), path.join(dir, HELPER_SCRIPT));
    const good = new WindowsAdapter({ helperDirectory: dir });
    await good.start(noHandlers);
    const pid = good.helperPid!;
    await good.stop();
    assert.ok(await waitUntilGone(pid, 5_000));
  } finally {
    remove();
  }
});

test('the sign-in shortcut is created and removed in a scratch folder (never the real Startup folder here)', options, async () => {
  const { dir, remove } = tempDir();
  const adapter = new WindowsAdapter();
  try {
    await adapter.start(noHandlers);
    const before = await adapter.startupStatus(dir);
    assert.equal(before.installed, false);
    assert.equal(before.location, path.join(dir, 'SafetyCatch Desktop.lnk'));
    const spec = { target: process.execPath, args: `"${path.join(dir, 'my=project', 'safetycatch-desktop.mjs')}" start --background`, workingDirectory: dir, description: 'SafetyCatch Desktop: test' };
    const installed = await adapter.installStartup(spec, dir);
    assert.equal(installed.installed, true);
    assert.equal(installed.target?.toLowerCase(), process.execPath.toLowerCase());
    assert.equal(installed.args, spec.args);
    assert.ok(existsSync(installed.location));
    assert.deepEqual(await adapter.uninstallStartup(dir), { removed: true, location: installed.location });
    assert.equal(existsSync(installed.location), false);
    assert.deepEqual(await adapter.uninstallStartup(dir), { removed: false, location: installed.location });
    // A target that does not exist is refused.
    await assert.rejects(adapter.installStartup({ ...spec, target: path.join(dir, 'missing.exe') }, dir), (e: unknown) => e instanceof AdapterError && e.code === 'bad-target');
    assert.equal((await adapter.startupStatus(dir)).installed, false);
  } finally {
    await adapter.stop();
    remove();
  }
});

test('the launcher script refuses paths that do not exist and never runs anything else', options, async () => {
  const run = (args: string[]): Promise<number | null> =>
    new Promise((resolve) => {
      const child = spawn(powershell, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(helperDir(), LAUNCHER_SCRIPT), ...args], { windowsHide: true, stdio: 'ignore' });
      child.once('exit', (code) => resolve(code));
      child.once('error', () => resolve(null));
    });
  assert.equal(await run(['-Node', 'C:\\no\\such\\node.exe', '-Cli', 'C:\\no\\such\\cli.mjs']), 3);
  assert.equal(await run(['-Node', process.execPath, '-Cli', 'C:\\no\\such\\cli.mjs']), 4);
});
