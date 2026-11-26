// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Build the distributable program:
//   dist/safetycatch-desktop.mjs             a small launcher (src/launcher.ts) that turns
//                                   on Node's compile cache, then loads...
//   dist/safetycatch-desktop-bin-<hash>.mjs  ...the program itself (the engine is bundled in)
//   dist/helper/safetycatch-helper.ps1       the Windows helper, copied byte for byte
//   dist/helper/safetycatch-launch.ps1       the sign-in launcher, copied byte for byte
// The build fails when a helper script does not match the hash compiled into
// the program, so a release can never ship a helper it would refuse to start.

import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { PROGRAM_FILE } from '../src/paths.ts';
import { PINNED_HELPERS } from '../src/platform/windows/pinned.ts';

const root = fileURLToPath(new URL('..', import.meta.url));

for (const [name, expected] of Object.entries(PINNED_HELPERS)) {
  const actual = createHash('sha256').update(readFileSync(`${root}helper/${name}`)).digest('hex');
  if (actual !== expected) throw new Error(`helper/${name} does not match its pinned hash. Run: pnpm run pin-helper`);
}

if (existsSync(`${root}dist`)) rmSync(`${root}dist`, { recursive: true, force: true });

await build({
  entryPoints: { [PROGRAM_FILE.replace(/\.mjs$/, '')]: `${root}src/launcher.ts` },
  outdir: `${root}dist`,
  outExtension: { '.js': '.mjs' },
  // The program goes into its own file next to the launcher, so it is compiled after the cache is on.
  splitting: true,
  chunkNames: 'safetycatch-desktop-[name]-[hash]',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  sourcemap: false,
  legalComments: 'none',
  banner: { js: '#!/usr/bin/env node\n// safetycatch-clipboard-guard. Copyright 2026 The SafetyCatch Authors. Apache-2.0.\n// Bundles safetycatch-engine (Apache-2.0, rules CC-BY-4.0) and tldts (MIT) with Public Suffix List data (MPL-2.0). See NOTICE.' },
  logLevel: 'info',
});

mkdirSync(`${root}dist/helper`, { recursive: true });
for (const name of Object.keys(PINNED_HELPERS)) copyFileSync(`${root}helper/${name}`, `${root}dist/helper/${name}`);
console.log('copied helper scripts to dist/helper');
