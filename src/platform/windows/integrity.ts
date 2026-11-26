// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// The helper scripts are started with "-ExecutionPolicy Bypass". To make sure
// the only script that ever gets that treatment is the one this program was
// built with, each file's SHA-256 is compared with a value compiled into the
// program before every start.
//
// What this does and does not give (see THREAT_MODEL.md): it catches a
// damaged, half-updated or swapped helper file. It does not stop someone who
// can also change this program, and there is a short gap between the check
// and PowerShell reading the file.

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

import { AdapterError } from '../adapter.ts';
import { PINNED_HELPERS } from './pinned.ts';

/** Largest helper file that is read for hashing. */
const MAX_HELPER_BYTES = 1_000_000;

export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export type FileReader = (file: string) => Promise<Uint8Array>;

/**
 * Check one helper file against its pinned hash. Rejects with
 * `AdapterError('integrity')` when the file is missing, too large, unknown or
 * different.
 */
export async function verifyHelperFile(directory: string, name: string, pinned: Readonly<Record<string, string>> = PINNED_HELPERS, read: FileReader = readFile): Promise<void> {
  const expected = Object.hasOwn(pinned, name) ? pinned[name] : undefined;
  if (typeof expected !== 'string' || !/^[0-9a-f]{64}$/.test(expected)) throw new AdapterError('integrity');
  let bytes: Uint8Array;
  try {
    bytes = await read(path.join(directory, name));
  } catch {
    throw new AdapterError('integrity');
  }
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_HELPER_BYTES || sha256Hex(bytes) !== expected) throw new AdapterError('integrity');
}
