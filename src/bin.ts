// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Entry point of `safetycatch-desktop`: connects the command line (cli.ts) to the real
// terminal, clock and platform.

import { randomInt } from 'node:crypto';
import readline from 'node:readline';

import { runCli, type CliIo } from './cli.ts';
import { cliEntry, helperDir } from './paths.ts';
import { createPlatformAdapter } from './platform/windows/windows-adapter.ts';

const debug = process.env['SAFETYCATCH_DESKTOP_DEBUG'] === '1';

const io: CliIo = {
  out: (line) => void process.stdout.write(`${line}\n`),
  err: (line) => void process.stderr.write(`${line}\n`),
  ask: (question) => {
    // Without a terminal on both ends there is nobody to ask.
    if (!process.stdin.isTTY || !process.stdout.isTTY) return Promise.resolve(null);
    return new Promise((resolve) => {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      let answered = false;
      rl.question(question, (answer) => {
        answered = true;
        rl.close();
        resolve(answer);
      });
      rl.once('close', () => {
        if (!answered) resolve(null);
      });
    });
  },
  env: process.env,
  platform: process.platform,
  now: () => Date.now(),
  code: () => String(randomInt(1000, 10000)),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  every: (ms, task) => {
    const handle = setInterval(task, ms);
    return () => clearInterval(handle);
  },
  createAdapter: () => createPlatformAdapter(process.platform, debug ? { onDiagnostics: (text) => void process.stderr.write(`[helper] ${text}\n`) } : {}),
  onStopSignal: (handler) => {
    for (const signal of ['SIGINT', 'SIGTERM', 'SIGBREAK', 'SIGHUP'] as const) process.on(signal, handler);
  },
  pid: process.pid,
  execPath: process.execPath,
  cliPath: cliEntry(),
  helperDirectory: helperDir(),
};

process.on('uncaughtException', (error) => {
  // The adapter's exit hook takes the helper down with us.
  process.stderr.write(`safetycatch-desktop: unexpected error (${error instanceof Error ? error.name : 'error'})\n`);
  process.exit(70);
});

process.exitCode = await runCli(process.argv.slice(2), io);
