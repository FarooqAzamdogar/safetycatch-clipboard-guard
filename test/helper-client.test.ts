// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The helper's lifecycle, tested with a pretend process and pretend time.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { DEFAULT_BACKOFF, restartDelay } from '../src/core/backoff.ts';
import { AdapterError, type AdapterState } from '../src/platform/adapter.ts';
import { DEFAULT_TIMING, HelperClient, type ChildLike } from '../src/platform/windows/helper-client.ts';
import { encodeText } from '../src/platform/windows/protocol.ts';
import { FakeClock, FakeTimers, flush } from './helpers.ts';

class FakeChild implements ChildLike {
  static nextPid = 5000;
  pid = FakeChild.nextPid++;
  written: string[] = [];
  inputEnded = false;
  killed = false;
  exited = false;
  /** Whether the pretend process dies when killed (a real one does). */
  diesWhenKilled = true;
  /** Whether it exits by itself when asked to quit or when its input closes. */
  obedient = true;
  #data: Array<(chunk: Uint8Array) => void> = [];
  #exit: Array<(code: number | null) => void> = [];

  write(data: string): void {
    if (this.exited) throw new Error('closed');
    this.written.push(data);
  }
  endInput(): void {
    this.inputEnded = true;
    if (this.obedient) this.exit(0);
  }
  kill(): void {
    this.killed = true;
    if (this.diesWhenKilled) this.exit(null);
  }
  onData(listener: (chunk: Uint8Array) => void): void {
    this.#data.push(listener);
  }
  onExit(listener: (code: number | null) => void): void {
    this.#exit.push(listener);
  }
  send(message: unknown): void {
    const bytes = new TextEncoder().encode(`${typeof message === 'string' ? message : JSON.stringify(message)}\n`);
    for (const listener of this.#data) listener(bytes);
  }
  hello(over: Record<string, unknown> = {}): void {
    this.send({ ev: 'hello', proto: 1, pid: this.pid, ps: '5.1.0', sta: true, mode: 'FullLanguage', ...over });
  }
  exit(code: number | null = 1): void {
    if (this.exited) return;
    this.exited = true;
    for (const listener of this.#exit) listener(code);
  }
  requests(): Array<Record<string, unknown>> {
    return this.written.map((w) => JSON.parse(w) as Record<string, unknown>);
  }
  lastRequest(): Record<string, unknown> {
    const all = this.requests();
    return all[all.length - 1]!;
  }
}

function harness(over: { verify?: () => Promise<void>; spawnError?: () => boolean } = {}) {
  const clock = new FakeClock();
  const timers = new FakeTimers(clock);
  const children: FakeChild[] = [];
  const states: AdapterState[] = [];
  const events: unknown[] = [];
  let ready = 0;
  let verifyCalls = 0;
  const client = new HelperClient({
    spawn: () => {
      if (over.spawnError?.()) throw new Error('cannot start');
      const child = new FakeChild();
      children.push(child);
      return child;
    },
    verify: () => {
      verifyCalls++;
      return over.verify ? over.verify() : Promise.resolve();
    },
    timers,
    now: clock.now,
    backoff: DEFAULT_BACKOFF,
    protocol: 1,
    ...DEFAULT_TIMING,
    onEvent: (m) => events.push(m),
    onState: (s) => states.push(s),
    onReady: () => {
      ready++;
    },
  });
  const current = (): FakeChild => children[children.length - 1]!;
  /** Start and bring the helper to "running". */
  const up = async (): Promise<FakeChild> => {
    const started = client.start();
    await flush();
    current().hello();
    await started;
    return current();
  };
  return { clock, timers, children, states, events, client, current, up, ready: () => ready, verifyCalls: () => verifyCalls };
}

test('start: the file is checked, the helper is started, and hello makes it ready', async () => {
  const h = harness();
  const started = h.client.start();
  assert.equal(h.client.state, 'starting');
  await flush();
  assert.equal(h.verifyCalls(), 1);
  assert.equal(h.children.length, 1);
  h.current().hello();
  await started;
  assert.equal(h.client.state, 'running');
  assert.equal(h.client.pid, h.current().pid);
  assert.equal(h.ready(), 1);
  assert.deepEqual(h.states, [{ state: 'starting' }, { state: 'running' }]);
});

test('a request gets its own answer, matched by id', async () => {
  const h = harness();
  const child = await h.up();
  const first = h.client.request('read-clip');
  const second = h.client.request('ping');
  const [a, b] = child.requests();
  assert.deepEqual([a!['op'], b!['op']], ['read-clip', 'ping']);
  assert.notEqual(a!['id'], b!['id']);
  child.send({ id: b!['id'], ok: true, up: 5 });
  child.send({ id: a!['id'], ok: true, kind: 'none' });
  assert.equal((await second)['up'], 5);
  assert.equal((await first)['kind'], 'none');
});

test('a failed request rejects with the helper’s short code', async () => {
  const h = harness();
  const child = await h.up();
  const request = h.client.request('set-clip', { text: encodeText('x') });
  child.send({ id: child.lastRequest()['id'], ok: false, err: 'exception', type: 'ExternalException' });
  await assert.rejects(request, (e: unknown) => e instanceof AdapterError && e.code === 'exception:ExternalException');
});

test('a request that is never answered times out', async () => {
  const h = harness();
  await h.up();
  const request = h.client.request('notify', {}, 2_000);
  const outcome = request.then(
    () => 'answered',
    (e: AdapterError) => e.code,
  );
  await h.timers.advance(1_999);
  await h.timers.advance(2);
  assert.equal(await outcome, 'timeout');
});

test('requests are refused while the helper is not running', async () => {
  const h = harness();
  await assert.rejects(h.client.request('ping'), (e: unknown) => e instanceof AdapterError && e.code === 'helper-not-running');
});

test('answers to unknown ids and junk lines are ignored and counted', async () => {
  const h = harness();
  const child = await h.up();
  child.send({ id: 999, ok: true });
  child.send('this is not json');
  child.send({ ev: 'error', code: 'bad-json' });
  child.send({ ev: 'something-new' });
  assert.equal(h.client.state, 'running');
  assert.equal(h.client.protocolErrors, 2);
});

test('clipboard and process events are passed on only while running', async () => {
  const h = harness();
  const started = h.client.start();
  await flush();
  const clipEvent = { ev: 'clip', kind: 'text', n: 1, formats: ['UnicodeText'], hist: null, cloud: null, text: encodeText('hi there'), chars: 8, truncated: false };
  h.current().send(clipEvent);
  assert.equal(h.events.length, 0, 'before hello: ignored');
  h.current().hello();
  await started;
  h.current().send(clipEvent);
  h.current().send({ ev: 'procs', items: [] });
  assert.equal(h.events.length, 2);
});

test('RESTART: when the helper dies, waiting requests fail and it is started again after one second', async () => {
  const h = harness();
  const child = await h.up();
  const pending = h.client.request('ping').catch((e: AdapterError) => e.code);
  child.exit(1);
  assert.equal(await pending, 'helper-exited');
  assert.equal(h.client.state, 'waiting');
  assert.deepEqual(h.states.at(-1), { state: 'restarting', retryInMs: 1000, restarts: 1 });
  await h.timers.advance(999);
  assert.equal(h.children.length, 1);
  await h.timers.advance(1);
  assert.equal(h.children.length, 2);
  h.current().hello();
  assert.equal(h.client.state, 'running');
  assert.equal(h.ready(), 2, 'watching is set up again after a restart');
  assert.equal(h.client.restarts, 1);
});

test('BACK-OFF: repeated failures wait 1, 2, 4, 8, 16, 32, 60, 60 seconds', async () => {
  const h = harness();
  void h.client.start().catch(() => undefined);
  await flush();
  const delays: number[] = [];
  for (let i = 0; i < 8; i++) {
    h.current().exit(1);
    const state = h.states.at(-1)!;
    assert.equal(state.state, 'restarting');
    if (state.state === 'restarting') delays.push(state.retryInMs);
    await h.timers.advance(state.state === 'restarting' ? state.retryInMs : 0);
  }
  assert.deepEqual(delays, [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000]);
  assert.equal(h.children.length, 9);
  assert.equal(h.client.restarts, 8);
});

test('BACK-OFF: a helper that ran for a minute is treated as healthy again', async () => {
  const h = harness();
  await h.up();
  h.current().exit(1);
  await h.timers.advance(1000);
  h.current().exit(1);
  assert.deepEqual(h.states.at(-1), { state: 'restarting', retryInMs: 2000, restarts: 2 });
  await h.timers.advance(2000);
  h.current().hello();
  // Keep answering pings for a minute.
  for (let i = 0; i < 5; i++) {
    await h.timers.advance(DEFAULT_TIMING.pingIntervalMs);
    h.current().send({ id: h.current().lastRequest()['id'], ok: true });
    await flush();
  }
  assert.equal(h.client.state, 'running');
  h.current().exit(1);
  assert.deepEqual(h.states.at(-1), { state: 'restarting', retryInMs: 1000, restarts: 3 });
});

test('restartDelay is bounded and never below the base', () => {
  assert.equal(restartDelay(DEFAULT_BACKOFF, 0), 1000);
  assert.equal(restartDelay(DEFAULT_BACKOFF, 1), 1000);
  assert.equal(restartDelay(DEFAULT_BACKOFF, 3), 4000);
  assert.equal(restartDelay(DEFAULT_BACKOFF, 7), 60000);
  assert.equal(restartDelay(DEFAULT_BACKOFF, 1e9), 60000);
  assert.equal(restartDelay(DEFAULT_BACKOFF, Number.NaN), 1000);
  assert.equal(restartDelay({ baseMs: 500, maxMs: 300, factor: 2, stableMs: 1 }, 1), 300);
});

test('no hello in time: the helper is killed and started again', async () => {
  const h = harness();
  void h.client.start().catch(() => undefined);
  await flush();
  const first = h.current();
  await h.timers.advance(DEFAULT_TIMING.helloTimeoutMs);
  assert.equal(first.killed, true);
  assert.equal(h.client.state, 'waiting');
  await h.timers.advance(1000);
  assert.equal(h.children.length, 2);
});

test('HEALTH: the helper is pinged regularly; an unanswered ping gets it killed and restarted', async () => {
  const h = harness();
  const child = await h.up();
  await h.timers.advance(DEFAULT_TIMING.pingIntervalMs);
  assert.equal(child.lastRequest()['op'], 'ping');
  child.send({ id: child.lastRequest()['id'], ok: true });
  await flush();
  await h.timers.advance(DEFAULT_TIMING.pingIntervalMs);
  assert.equal(child.requests().filter((r) => r['op'] === 'ping').length, 2);
  // This one is not answered.
  await h.timers.advance(DEFAULT_TIMING.pingTimeoutMs);
  assert.equal(child.killed, true);
  assert.equal(h.client.state, 'waiting');
  await h.timers.advance(1000);
  assert.equal(h.children.length, 2);
});

test('STOP: the helper is asked to quit, its input is closed, and stop() waits for it to be gone', async () => {
  const h = harness();
  const child = await h.up();
  const stopped = h.client.stop();
  assert.equal(child.lastRequest()['op'], 'quit');
  assert.equal(child.inputEnded, true);
  await stopped;
  assert.equal(child.exited, true);
  assert.equal(child.killed, false, 'it left by itself');
  assert.equal(h.client.state, 'stopped');
  assert.equal(h.client.pid, undefined);
  assert.equal(h.timers.pending, 0, 'no timer is left behind');
  assert.deepEqual(h.states.at(-1), { state: 'stopped' });
});

test('STOP: a helper that does not leave by itself is killed', async () => {
  const h = harness();
  const child = await h.up();
  child.obedient = false;
  let done = false;
  const stopped = h.client.stop().then(() => {
    done = true;
  });
  await h.timers.advance(DEFAULT_TIMING.quitTimeoutMs - 1);
  assert.equal(done, false);
  assert.equal(child.killed, false);
  await h.timers.advance(1);
  await stopped;
  assert.equal(child.killed, true);
  assert.equal(child.exited, true);
  assert.equal(h.timers.pending, 0);
});

test('STOP: stop() returns even if the kill is never confirmed', async () => {
  const h = harness();
  const child = await h.up();
  child.obedient = false;
  child.diesWhenKilled = false;
  const stopped = h.client.stop();
  await h.timers.advance(DEFAULT_TIMING.quitTimeoutMs * 2);
  await stopped;
  assert.equal(h.client.state, 'stopped');
  // A late exit of the old process changes nothing.
  child.exit(null);
  assert.equal(h.client.state, 'stopped');
});

test('STOP: stopping during the wait before a restart cancels the restart', async () => {
  const h = harness();
  await h.up();
  h.current().exit(1);
  assert.equal(h.client.state, 'waiting');
  await h.client.stop();
  await h.timers.advance(120_000);
  assert.equal(h.children.length, 1, 'nothing was started after stop()');
  assert.equal(h.timers.pending, 0);
});

test('STOP: stopping while the file is still being checked means nothing is started', async () => {
  let release: () => void = () => undefined;
  const h = harness({ verify: () => new Promise<void>((resolve) => (release = resolve)) });
  const started = h.client.start().catch((e: AdapterError) => e.code);
  await flush();
  await h.client.stop();
  release();
  await flush();
  assert.equal(h.children.length, 0);
  assert.equal(await started, 'stopped');
});

test('STOP: calling stop() twice, or before start, is harmless', async () => {
  const h = harness();
  await h.client.stop();
  await h.up();
  await Promise.all([h.client.stop(), h.client.stop()]);
  assert.equal(h.client.state, 'stopped');
});

test('a helper can be started again after a stop', async () => {
  const h = harness();
  await h.up();
  await h.client.stop();
  await h.up();
  assert.equal(h.children.length, 2);
  assert.equal(h.client.state, 'running');
  await h.client.stop();
});

test('INTEGRITY: a helper file that fails the check is never started', async () => {
  let good = false;
  const h = harness({ verify: () => (good ? Promise.resolve() : Promise.reject(new AdapterError('integrity'))) });
  await assert.rejects(h.client.start(), (e: unknown) => e instanceof AdapterError && e.code === 'integrity');
  assert.equal(h.children.length, 0);
  assert.equal(h.client.state, 'blocked');
  assert.deepEqual(h.states.at(-1), { state: 'blocked', reason: 'integrity', retryInMs: 60000 });
  // It is looked at again later, and still not started while the check fails.
  await h.timers.advance(60_000);
  assert.equal(h.verifyCalls(), 2);
  assert.equal(h.children.length, 0);
  // Once the file is right again, the helper starts.
  good = true;
  await h.timers.advance(60_000);
  assert.equal(h.children.length, 1);
  await h.client.stop();
});

test('a helper speaking another protocol version is refused', async () => {
  const h = harness();
  const started = h.client.start().catch((e: AdapterError) => e.code);
  await flush();
  h.current().hello({ proto: 2 });
  assert.equal(await started, 'incompatible');
  assert.equal(h.current().killed, true);
  assert.equal(h.client.state, 'blocked');
  await h.client.stop();
});

test('a helper in a restricted PowerShell mode, or not single-threaded, is refused', async () => {
  for (const over of [{ mode: 'ConstrainedLanguage' }, { sta: false }]) {
    const h = harness();
    const started = h.client.start().catch((e: AdapterError) => e.code);
    await flush();
    h.current().hello(over);
    assert.equal(await started, 'restricted');
    assert.deepEqual(h.states.at(-1), { state: 'blocked', reason: 'restricted', retryInMs: 60000 });
    await h.client.stop();
  }
});

test('if the helper cannot be started at all, that counts as a failure and is retried with back-off', async () => {
  let fail = true;
  const h = harness({ spawnError: () => fail });
  const started = h.client.start().catch((e: AdapterError) => e.code);
  await flush();
  assert.equal(await started, 'helper-exited');
  assert.deepEqual(h.states.at(-1), { state: 'restarting', retryInMs: 1000, restarts: 1 });
  await h.timers.advance(1000);
  assert.deepEqual(h.states.at(-1), { state: 'restarting', retryInMs: 2000, restarts: 2 });
  fail = false;
  await h.timers.advance(2000);
  h.current().hello();
  assert.equal(h.client.state, 'running');
  await h.client.stop();
});

test('output of a helper that was already replaced is ignored', async () => {
  const h = harness();
  const old = await h.up();
  old.diesWhenKilled = false;
  await h.timers.advance(DEFAULT_TIMING.pingIntervalMs + DEFAULT_TIMING.pingTimeoutMs);
  assert.equal(old.killed, true);
  // The old process lingers; nothing restarts until it is really gone.
  assert.equal(h.children.length, 1);
  old.exit(null);
  await h.timers.advance(1000);
  h.current().hello();
  const before = h.events.length;
  old.send({ ev: 'procs', items: [] });
  assert.equal(h.events.length, before);
  await h.client.stop();
});

test('killNow kills the running helper at once', async () => {
  const h = harness();
  const child = await h.up();
  h.client.killNow();
  assert.equal(child.killed, true);
  await h.client.stop();
});
