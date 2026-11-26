// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Keeps the platform helper process alive and talks to it.
//
// Lifecycle: verify the helper file, start it, wait for its hello, ping it
// regularly, and start it again with a growing delay when it stops. Stopping
// asks the helper to quit, closes its input (which also makes it exit) and,
// if it is still there after a moment, kills it. No orphan process is left.
//
// The process, the timers and the clock are passed in, so all of this is
// tested without starting PowerShell.

import { restartDelay, type BackoffPolicy } from '../../core/backoff.ts';
import { AdapterError, type AdapterState } from '../adapter.ts';
import { encodeRequest, LineDecoder, parseHelperLine, type HelperMessage } from './protocol.ts';

/** The running helper process, reduced to what the client needs. */
export interface ChildLike {
  readonly pid: number | undefined;
  /** Write to the helper's standard input. May throw when the pipe is closed. */
  write(data: string): void;
  /** Close the helper's standard input. */
  endInput(): void;
  kill(): void;
  onData(listener: (chunk: Uint8Array) => void): void;
  /** Called once, when the process is gone (or could not be started). */
  onExit(listener: (code: number | null) => void): void;
}

export interface Timers {
  set(callback: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

export type HelperState = 'stopped' | 'starting' | 'running' | 'waiting' | 'blocked' | 'stopping';

export type BlockReason = 'integrity' | 'restricted' | 'incompatible';

export interface HelperClientOptions {
  /** Start the helper process. May throw. */
  spawn(): ChildLike;
  /** Called before every start. Must reject when the helper file is not the expected one. */
  verify(): Promise<void>;
  timers: Timers;
  now(): number;
  backoff: BackoffPolicy;
  /** Protocol version the helper must announce. */
  protocol: number;
  helloTimeoutMs: number;
  pingIntervalMs: number;
  pingTimeoutMs: number;
  requestTimeoutMs: number;
  /** How long to wait for the helper to exit by itself before killing it. */
  quitTimeoutMs: number;
  onEvent(message: Extract<HelperMessage, { type: 'clipboard' | 'processes' }>): void;
  onState(state: AdapterState): void;
  /** Called every time the helper becomes ready (also after a restart). */
  onReady(): void;
}

export const DEFAULT_TIMING = Object.freeze({ helloTimeoutMs: 30_000, pingIntervalMs: 15_000, pingTimeoutMs: 10_000, requestTimeoutMs: 10_000, quitTimeoutMs: 3_000 });

interface Pending {
  resolve(fields: Readonly<Record<string, unknown>>): void;
  reject(error: Error): void;
  timer: unknown;
}

const MAX_ID = 2 ** 31 - 2;

export class HelperClient {
  state: HelperState = 'stopped';
  /** How many times the helper has been started again after stopping unexpectedly. */
  restarts = 0;
  /** Lines from the helper that were not valid. */
  protocolErrors = 0;
  #options: HelperClientOptions;
  #child: ChildLike | null = null;
  #generation = 0;
  #attempt = 0;
  #pending = new Map<number, Pending>();
  #nextId = 1;
  #failures = 0;
  #startedAt = 0;
  #blocked: BlockReason | null = null;
  #helloTimer: unknown;
  #pingTimer: unknown;
  #restartTimer: unknown;
  #killTimer: unknown;
  #firstOutcome: Array<(error: AdapterError | null) => void> = [];
  #stopWaiters: Array<() => void> = [];

  constructor(options: HelperClientOptions) {
    this.#options = options;
  }

  /** Process id of the running helper, if any. */
  get pid(): number | undefined {
    return this.#child?.pid;
  }

  /**
   * Begin the lifecycle. Resolves when the helper is ready for the first
   * time; rejects with the reason when the first attempt fails. Either way
   * the client keeps trying in the background until `stop()`.
   */
  start(): Promise<void> {
    if (this.state !== 'stopped') return Promise.resolve();
    const first = new Promise<void>((resolve, reject) => {
      this.#firstOutcome.push((error) => (error ? reject(error) : resolve()));
    });
    this.#failures = 0;
    void this.#launch();
    return first;
  }

  /** Send a request and wait for the helper's answer. Rejects with an {@link AdapterError}. */
  request(op: string, payload: Readonly<Record<string, unknown>> = {}, timeoutMs?: number): Promise<Readonly<Record<string, unknown>>> {
    const child = this.#child;
    if (this.state !== 'running' || !child) return Promise.reject(new AdapterError('helper-not-running'));
    const id = this.#nextId;
    this.#nextId = id >= MAX_ID ? 1 : id + 1;
    return new Promise((resolve, reject) => {
      const timer = this.#options.timers.set(() => {
        this.#pending.delete(id);
        reject(new AdapterError('timeout'));
      }, timeoutMs ?? this.#options.requestTimeoutMs);
      this.#pending.set(id, { resolve, reject, timer });
      try {
        child.write(encodeRequest(id, op, payload));
      } catch {
        this.#options.timers.clear(timer);
        this.#pending.delete(id);
        reject(new AdapterError('helper-not-running'));
      }
    });
  }

  /** Stop the helper and wait until its process is gone. Safe to call more than once. */
  stop(): Promise<void> {
    if (this.state === 'stopped') return Promise.resolve();
    const { timers } = this.#options;
    const done = new Promise<void>((resolve) => this.#stopWaiters.push(resolve));
    if (this.state === 'stopping') return done;
    this.state = 'stopping';
    timers.clear(this.#restartTimer);
    timers.clear(this.#helloTimer);
    timers.clear(this.#pingTimer);
    const child = this.#child;
    if (!child) {
      this.#finishStop();
      return done;
    }
    // The timers are set before anything is sent: the helper may be gone by
    // the time a call returns, and its exit clears whatever timer is current.
    this.#killTimer = timers.set(() => {
      // If even a kill is not confirmed, do not hang the caller for ever.
      this.#killTimer = timers.set(() => this.#finishStop(), this.#options.quitTimeoutMs);
      try {
        child.kill();
      } catch {
        // Already gone.
      }
    }, this.#options.quitTimeoutMs);
    try {
      child.write(encodeRequest(0, 'quit'));
    } catch {
      // The pipe may already be closed.
    }
    try {
      child.endInput();
    } catch {
      // Same.
    }
    return done;
  }

  /** Kill the helper at once, without waiting (last resort when this process is exiting). */
  killNow(): void {
    try {
      this.#child?.kill();
    } catch {
      // Nothing more can be done.
    }
  }

  async #launch(): Promise<void> {
    const { timers } = this.#options;
    const attempt = ++this.#attempt;
    this.state = 'starting';
    this.#blocked = null;
    this.#options.onState({ state: 'starting' });
    // `stop()` (and a later `start()`) may happen while the file is being
    // checked; only the newest attempt may go on to start a process.
    const current = (): boolean => attempt === this.#attempt && this.state === 'starting';
    try {
      await this.#options.verify();
    } catch {
      if (current()) this.#block('integrity');
      return;
    }
    if (!current()) return;

    let child: ChildLike;
    try {
      child = this.#options.spawn();
    } catch {
      this.#afterExit();
      return;
    }
    const generation = ++this.#generation;
    this.#child = child;
    this.#startedAt = 0;
    const decoder = new LineDecoder();
    child.onData((chunk) => {
      if (generation !== this.#generation) return;
      for (const line of decoder.push(chunk)) this.#onLine(parseHelperLine(line));
    });
    child.onExit(() => {
      if (generation !== this.#generation) return;
      this.#child = null;
      this.#afterExit();
    });
    this.#helloTimer = timers.set(() => {
      // No hello: treat it like a crash.
      try {
        child.kill();
      } catch {
        // Already gone.
      }
    }, this.#options.helloTimeoutMs);
  }

  #onLine(message: HelperMessage): void {
    switch (message.type) {
      case 'hello': {
        if (this.state !== 'starting') return;
        this.#options.timers.clear(this.#helloTimer);
        const reason: BlockReason | null = message.proto !== this.#options.protocol ? 'incompatible' : !message.sta || message.languageMode !== 'FullLanguage' ? 'restricted' : null;
        if (reason) {
          this.#blocked = reason;
          this.killNow();
          return;
        }
        this.state = 'running';
        this.#startedAt = this.#options.now();
        this.#options.onState({ state: 'running' });
        this.#schedulePing();
        this.#settleFirst(null);
        this.#options.onReady();
        return;
      }
      case 'response': {
        const pending = this.#pending.get(message.id);
        if (!pending) return;
        this.#pending.delete(message.id);
        this.#options.timers.clear(pending.timer);
        if (message.ok) pending.resolve(message.fields);
        else pending.reject(new AdapterError(message.error ?? 'error'));
        return;
      }
      case 'clipboard':
      case 'processes':
        if (this.state === 'running') this.#options.onEvent(message);
        return;
      case 'invalid':
      case 'helper-error':
        this.protocolErrors++;
        return;
      default:
        return;
    }
  }

  #schedulePing(): void {
    const { timers } = this.#options;
    this.#pingTimer = timers.set(() => {
      if (this.state !== 'running') return;
      this.request('ping', {}, this.#options.pingTimeoutMs).then(
        () => {
          if (this.state === 'running') this.#schedulePing();
        },
        () => {
          // No answer in time: the helper is stuck. Kill it; the exit starts a new one.
          if (this.state === 'running') this.killNow();
        },
      );
    }, this.#options.pingIntervalMs);
  }

  #afterExit(): void {
    const { timers, backoff } = this.#options;
    timers.clear(this.#helloTimer);
    timers.clear(this.#pingTimer);
    for (const pending of this.#pending.values()) {
      timers.clear(pending.timer);
      pending.reject(new AdapterError('helper-exited'));
    }
    this.#pending.clear();
    if (this.state === 'stopping') {
      this.#finishStop();
      return;
    }
    if (this.state === 'stopped') return;
    if (this.#blocked) {
      this.#block(this.#blocked);
      return;
    }
    if (this.#startedAt > 0 && this.#options.now() - this.#startedAt >= backoff.stableMs) this.#failures = 0;
    this.#failures++;
    this.restarts++;
    const delay = restartDelay(backoff, this.#failures);
    this.state = 'waiting';
    this.#options.onState({ state: 'restarting', retryInMs: delay, restarts: this.restarts });
    this.#settleFirst(new AdapterError('helper-exited'));
    this.#restartTimer = timers.set(() => void this.#launch(), delay);
  }

  /** The helper must not or cannot be used as it is. Look again later (the files may have been repaired). */
  #block(reason: BlockReason): void {
    const delay = this.#options.backoff.maxMs;
    this.state = 'blocked';
    this.#blocked = null;
    this.#options.onState({ state: 'blocked', reason, retryInMs: delay });
    this.#settleFirst(new AdapterError(reason));
    this.#restartTimer = this.#options.timers.set(() => void this.#launch(), delay);
  }

  #finishStop(): void {
    const { timers } = this.#options;
    timers.clear(this.#killTimer);
    timers.clear(this.#restartTimer);
    this.#generation++;
    this.#child = null;
    const wasStopped = this.state === 'stopped';
    this.state = 'stopped';
    if (!wasStopped) this.#options.onState({ state: 'stopped' });
    this.#settleFirst(new AdapterError('stopped'));
    for (const resolve of this.#stopWaiters.splice(0)) resolve();
  }

  #settleFirst(error: AdapterError | null): void {
    for (const settle of this.#firstOutcome.splice(0)) settle(error);
  }
}
