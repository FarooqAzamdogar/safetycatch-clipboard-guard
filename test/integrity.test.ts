// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The helper scripts: their pinned hashes, the rules they must keep, and the
// sign-in shortcut that may start one of them.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { cliEntry, helperDir } from '../src/paths.ts';
import { AdapterError } from '../src/platform/adapter.ts';
import { sha256Hex, verifyHelperFile } from '../src/platform/windows/integrity.ts';
import { PINNED_HELPERS } from '../src/platform/windows/pinned.ts';
import { helperArgs, isQuotablePath, powershellPath, startupSpec } from '../src/platform/windows/startup.ts';
import { HELPER_SCRIPT, LAUNCHER_SCRIPT } from '../src/platform/windows/windows-adapter.ts';
import { tempDir } from './helpers.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const helperFolder = path.join(root, 'helper');
const read = (name: string): Buffer => readFileSync(path.join(helperFolder, name));

test('the pinned hashes match the helper scripts in this checkout (run "npm run pin-helper" after editing them)', () => {
  assert.deepEqual(Object.keys(PINNED_HELPERS).sort(), [HELPER_SCRIPT, LAUNCHER_SCRIPT].sort());
  for (const [name, expected] of Object.entries(PINNED_HELPERS)) assert.equal(sha256Hex(read(name)), expected, name);
});

test('the helper scripts are plain ASCII with LF line endings, so every checkout has the same bytes', () => {
  for (const name of Object.keys(PINNED_HELPERS)) {
    const bytes = read(name);
    assert.ok(!bytes.includes(13), `${name} contains a carriage return`);
    assert.ok(bytes.every((b) => b === 10 || (b >= 32 && b <= 126)), `${name} contains a non-ASCII or control byte`);
  }
  assert.match(readFileSync(path.join(root, '.gitattributes'), 'utf8'), /helper\/\*\.ps1 text eol=lf/);
});

/** The one piece of compiled code the helper may contain: a constant declaration of one Windows function. */
const SEQUENCE_DECLARATION = `Add-Type -Namespace 'SafetyCatch' -Name 'ClipboardSequence' -MemberDefinition '[DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();'`;

test('the helper keeps its rules: no compiled code beyond one fixed declaration, no code built from data, no network, no writing content to disk', () => {
  // Comments are stripped first: the rules are described in them.
  const lines = read(HELPER_SCRIPT)
    .toString('latin1')
    .split('\n')
    .filter((l) => !l.trim().startsWith('#'));
  // The clipboard change counter is declared once, as a constant, and nothing else is compiled.
  assert.equal(lines.filter((l) => l.trim() === SEQUENCE_DECLARATION).length, 1, 'the GetClipboardSequenceNumber declaration is present exactly once, unchanged');
  const code = lines.filter((l) => l.trim() !== SEQUENCE_DECLARATION).join('\n');
  const forbidden: Array<[RegExp, string]> = [
    [/-TypeDefinition|-MemberDefinition|-ReferencedAssemblies|DllImport|extern\b|GetDelegateForFunctionPointer|GetProcAddress|Reflection\.Emit/i, 'compiled or native code'],
    [/Invoke-Expression|\biex\b|\[scriptblock\]::Create|ExecutionContext\.InvokeCommand|Invoke-Command/i, 'running text as code'],
    [/Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|Net\.Http|Net\.Sockets|Start-BitsTransfer|DownloadString|DownloadFile/i, 'network access'],
    [/Set-Content|Add-Content|Out-File|Export-Csv|Export-Clixml|Start-Transcript|WriteAllText|WriteAllBytes|Write-EventLog|> *\$/i, 'writing to disk or logs'],
    [/Start-Process|Diagnostics\.Process\]::Start|Register-ScheduledTask|schtasks|New-Service/i, 'starting other programs'],
    [/Set-MpPreference|Add-MpPreference|AmsiUtils|ExecutionPolicy|Unblock-File/i, 'touching protection settings'],
    [/\.Message\b/, 'exception messages in replies'],
  ];
  for (const [pattern, what] of forbidden) assert.ok(!pattern.test(code), `the helper must not contain ${what}: ${String(pattern.exec(code)?.[0])}`);
  // The only assemblies loaded are signed parts of the .NET Framework.
  const loaded = [...code.matchAll(/Add-Type\s+-AssemblyName\s+(\S+)/g)].map((m) => m[1]).sort();
  assert.deepEqual([...new Set(loaded)], ['System.Drawing', 'System.Management', 'System.Windows.Forms']);
  assert.equal([...code.matchAll(/Add-Type\b/g)].length, loaded.length, 'every Add-Type loads an existing assembly by name');
  // The only registry location written is the per-user application identity (and its notification settings on removal).
  const keys = [...code.matchAll(/HKCU:[^']+|HKLM:[^']+/g)].map((m) => m[0]).sort();
  assert.deepEqual(keys, ['HKCU:\\Software\\Classes\\AppUserModelId\\', 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings\\']);
});

test('the helper never reads the clipboard text before checking the privacy markers', () => {
  const code = read(HELPER_SCRIPT).toString('latin1');
  const start = code.indexOf('function Get-ClipboardSnapshot');
  const body = code.slice(start, code.indexOf('\nfunction ', start + 10));
  const marker = body.indexOf("$snapshot.kind = 'private'");
  const readText = body.indexOf('GetData([System.Windows.Forms.DataFormats]::UnicodeText');
  assert.ok(marker > 0 && readText > marker, 'the private check and its early return come before the text is read');
  assert.equal([...code.matchAll(/DataFormats\]::UnicodeText, \$true\)/g)].length, 2, 'text is read in exactly one place (presence check + read)');
  for (const format of ['ExcludeClipboardContentFromMonitorProcessing', 'CanIncludeInClipboardHistory', 'CanUploadToCloudClipboard', 'ClipboardHistoryItemId']) assert.ok(code.includes(`'${format}'`), format);
});

test('the launcher only starts the program it is given, hidden, with both paths as data', () => {
  const code = read(LAUNCHER_SCRIPT).toString('latin1');
  assert.match(code, /param\(\s*\[Parameter\(Mandatory = \$true\)\]\[string\]\$Node,\s*\[Parameter\(Mandatory = \$true\)\]\[string\]\$Cli\s*\)/);
  assert.match(code, /Start-Process -FilePath \$Node -ArgumentList \('"' \+ \$Cli \+ '" start --background'\) -WindowStyle Hidden/);
  assert.ok(!/Invoke-Expression|\biex\b|Invoke-WebRequest|DownloadString|-EncodedCommand/i.test(code));
});

test('verification accepts the real files and refuses anything else', async () => {
  await verifyHelperFile(helperFolder, HELPER_SCRIPT);
  await verifyHelperFile(helperFolder, LAUNCHER_SCRIPT);
  const integrity = (e: unknown): boolean => e instanceof AdapterError && e.code === 'integrity';
  const { dir, remove } = tempDir();
  try {
    await assert.rejects(verifyHelperFile(dir, HELPER_SCRIPT), integrity, 'missing file');
    await assert.rejects(verifyHelperFile(helperFolder, 'other.ps1'), integrity, 'a file that is not pinned');
    await assert.rejects(verifyHelperFile(helperFolder, '../package.json'), integrity, 'a path outside the helper folder');
    await assert.rejects(verifyHelperFile(helperFolder, '__proto__'), integrity);
    const original = read(HELPER_SCRIPT);
    const tampered = Buffer.concat([original, Buffer.from('\n# one more line\n')]);
    await assert.rejects(verifyHelperFile(dir, HELPER_SCRIPT, PINNED_HELPERS, () => Promise.resolve(tampered)), integrity, 'changed content');
    const flipped = Buffer.from(original);
    flipped[100] = flipped[100]! ^ 1;
    await assert.rejects(verifyHelperFile(dir, HELPER_SCRIPT, PINNED_HELPERS, () => Promise.resolve(flipped)), integrity, 'one flipped bit');
    await assert.rejects(verifyHelperFile(dir, HELPER_SCRIPT, PINNED_HELPERS, () => Promise.resolve(new Uint8Array(0))), integrity, 'empty file');
    await assert.rejects(verifyHelperFile(dir, HELPER_SCRIPT, PINNED_HELPERS, () => Promise.resolve(new Uint8Array(2_000_000))), integrity, 'oversized file');
    await assert.rejects(verifyHelperFile(dir, HELPER_SCRIPT, { [HELPER_SCRIPT]: 'not-a-hash' }, () => Promise.resolve(original)), integrity, 'a malformed pin');
    await verifyHelperFile(dir, HELPER_SCRIPT, PINNED_HELPERS, () => Promise.resolve(original));
  } finally {
    remove();
  }
});

test('the helper is started without a shell, without a profile, by file', () => {
  assert.deepEqual(helperArgs('C:\\x y\\safetycatch-helper.ps1'), ['-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass', '-File', 'C:\\x y\\safetycatch-helper.ps1']);
});

test('PowerShell is taken from the Windows folder, never from PATH', () => {
  assert.equal(powershellPath({ SystemRoot: 'C:\\Windows' }), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.equal(powershellPath({ windir: 'D:\\WinNT' }), 'D:\\WinNT\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.equal(powershellPath({}), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.equal(powershellPath({ SystemRoot: 'relative\\dir', PATH: 'C:\\evil' }), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.equal(powershellPath({ SystemRoot: 'C:\\Win"dows' }), 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
});

const input = {
  nodePath: 'C:\\Program Files\\nodejs\\node.exe',
  cliPath: 'C:\\Users\\Sam Example\\my=project\\dist\\safetycatch-desktop.mjs',
  launcherPath: 'C:\\Users\\Sam Example\\my=project\\dist\\helper\\safetycatch-launch.ps1',
  powershellPath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  visible: false,
};

test('the hidden sign-in shortcut runs the launcher by file and passes both paths as quoted arguments', () => {
  assert.deepEqual(startupSpec(input), {
    target: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    args: '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\\Users\\Sam Example\\my=project\\dist\\helper\\safetycatch-launch.ps1" -Node "C:\\Program Files\\nodejs\\node.exe" -Cli "C:\\Users\\Sam Example\\my=project\\dist\\safetycatch-desktop.mjs"',
    workingDirectory: 'C:\\Users\\Sam Example\\my=project\\dist',
    description: 'SafetyCatch Desktop: clipboard and browser guard',
  });
});

test('the visible sign-in shortcut starts the program directly', () => {
  const spec = startupSpec({ ...input, visible: true });
  assert.equal(spec.target, input.nodePath);
  assert.equal(spec.args, '"C:\\Users\\Sam Example\\my=project\\dist\\safetycatch-desktop.mjs" start --background');
});

test('paths that cannot be quoted safely are refused, not escaped', () => {
  for (const bad of ['C:\\a"b\\node.exe', 'C:\\a\nb\\node.exe', 'C:\\%TEMP%\\node.exe', 'relative\\node.exe', 'C:\\dir\\', '', `C:\\${'x'.repeat(1200)}`]) {
    assert.equal(isQuotablePath(bad), false, JSON.stringify(bad.slice(0, 30)));
    assert.throws(() => startupSpec({ ...input, nodePath: bad }));
    assert.throws(() => startupSpec({ ...input, cliPath: bad, visible: true }));
  }
  assert.equal(isQuotablePath('C:\\Users\\Sam Example\\Desktop\\my=project\\x.mjs'), true);
});

test('the helper folder and the entry file are found from a source checkout', () => {
  assert.equal(path.normalize(helperDir()), path.normalize(helperFolder));
  assert.equal(path.basename(cliEntry()), 'bin.ts');
});

test('in the build, the entry file is the launcher next to the program file (the sign-in shortcut starts it)', () => {
  const dist = path.join(root, 'dist');
  assert.equal(cliEntry(pathToFileURL(path.join(dist, 'safetycatch-desktop-bin-ABC123.mjs')).href), path.join(dist, 'safetycatch-desktop.mjs'));
});
