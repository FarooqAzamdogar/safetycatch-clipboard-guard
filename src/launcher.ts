// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Entry point of the built `ag-desktop` command (dist/ag-desktop.mjs). It
// turns on Node's on-disk compile cache, so every start after the first (at
// sign-in, and every `ag-desktop status` or `alerts`) reuses the compiled
// program instead of compiling it again, and then loads the program
// (src/bin.ts). The build keeps the program in a separate file next to this
// one so that it is compiled after the cache is on. If the cache cannot be
// used (for example a read-only temp folder, or NODE_DISABLE_COMPILE_CACHE=1),
// the program simply starts without it. The cache holds compiled code only,
// never clipboard text or settings.
import module from 'node:module';

try {
  module.enableCompileCache?.();
} catch {
  /* start without the cache */
}
await import('./bin.ts');
