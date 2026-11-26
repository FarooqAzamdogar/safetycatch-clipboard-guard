// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Used by test/windows-helper.test.ts: starts the real helper, prints its
// process id and then just sits there until the test kills this process the
// hard way. The helper must then go away by itself.

import { WindowsAdapter } from '../../src/platform/windows/windows-adapter.ts';

const adapter = new WindowsAdapter();
await adapter.start({ onClipboard: () => undefined, onBrowserProcesses: () => undefined, onState: () => undefined });
process.stdout.write(`HELPER_PID=${adapter.helperPid}\n`);
setInterval(() => undefined, 1_000);
