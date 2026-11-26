// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Looks at a browser profile folder named on a command line. Only sizes and
// dates are read; no file is opened. The folder name comes from another
// program's command line, so:
//   - only paths on this computer's own drives are touched (a network path
//     could make Windows send the person's sign-in hash to a stranger);
//   - only a few fixed file names under the folder are looked at;
//   - every step has a time limit.

import { readdir, realpath, stat } from 'node:fs/promises';
import path from 'node:path';

import { isLocalPath } from '../core/browsers.ts';
import type { ProfileInspector } from '../core/browser-watcher.ts';
import type { BrowserEngine } from '../core/cmdline.ts';
import type { ProfileFacts } from '../core/launch-score.ts';

const TIME_LIMIT_MS = 1_500;
const MAX_SUBPROFILES = 8;

const EMPTY: ProfileFacts = { canonical: null, exists: false, createdMs: null, cookieBytes: null, loginsFile: false };

async function sizeOf(file: string): Promise<number | null> {
  try {
    const s = await stat(file);
    return s.isFile() ? s.size : null;
  } catch {
    return null;
  }
}

async function inspect(directory: string, engine: BrowserEngine): Promise<ProfileFacts> {
  const cleaned = directory.trim().replace(/^"+|"+$/g, '');
  if (cleaned.length === 0 || cleaned.length > 1024 || cleaned.includes('\0') || !isLocalPath(cleaned)) return { ...EMPTY };
  let canonical: string;
  let createdMs: number | null = null;
  try {
    canonical = await realpath(cleaned);
    if (!isLocalPath(canonical)) return { ...EMPTY };
    const s = await stat(canonical);
    if (!s.isDirectory()) return { ...EMPTY };
    createdMs = Number.isFinite(s.birthtimeMs) && s.birthtimeMs > 0 ? Math.round(s.birthtimeMs) : null;
  } catch {
    return { ...EMPTY };
  }

  let cookieBytes: number | null = null;
  let loginsFile = false;
  const note = (size: number | null): void => {
    if (size !== null && (cookieBytes === null || size > cookieBytes)) cookieBytes = size;
  };
  if (engine === 'gecko') {
    note(await sizeOf(path.join(canonical, 'cookies.sqlite')));
    const logins = await sizeOf(path.join(canonical, 'logins.json'));
    loginsFile = logins !== null && logins > 200;
  } else {
    const subfolders = ['Default'];
    try {
      const entries = await readdir(canonical, { withFileTypes: true });
      for (const entry of entries) {
        if (subfolders.length > MAX_SUBPROFILES) break;
        if (entry.isDirectory() && /^Profile \d{1,4}$/.test(entry.name)) subfolders.push(entry.name);
      }
    } catch {
      // Listing is optional.
    }
    for (const sub of subfolders) {
      note(await sizeOf(path.join(canonical, sub, 'Network', 'Cookies')));
      note(await sizeOf(path.join(canonical, sub, 'Cookies')));
    }
  }
  return { canonical, exists: true, createdMs, cookieBytes, loginsFile };
}

/** A profile inspector backed by the file system. */
export function createProfileInspector(): ProfileInspector {
  return {
    inspect(directory, engine) {
      let timer: NodeJS.Timeout | undefined;
      const limit = new Promise<ProfileFacts>((resolve) => {
        timer = setTimeout(() => resolve({ ...EMPTY }), TIME_LIMIT_MS);
        timer.unref();
      });
      return Promise.race([inspect(directory, engine), limit]).finally(() => clearTimeout(timer));
    },
  };
}
