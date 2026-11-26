// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Cheap "does this look like a command?" check. Most things people copy are
// names, passwords, links and sentences. Those are dropped here, immediately,
// and never reach the detection engine. Only text with some sign of being a
// command line goes on.
//
// The filter errs on the side of passing: a false pass costs one in-memory
// analysis that finds nothing; a false drop is a missed attack. The test
// suite checks it against every command the engine rates high or critical.
//
// All patterns are linear (no nested quantifiers) and the input is capped.

export type PrefilterReason =
  | 'empty'
  | 'too-short'
  | 'single-word'
  | 'plain-text'
  | 'command-word'
  | 'network-path'
  | 'obfuscation'
  | 'script-file'
  | 'lure-text'
  | 'operator'
  | 'option'
  | 'encoded-blob'
  | 'padding';

export interface PrefilterResult {
  /** True when the text should be analysed. */
  pass: boolean;
  reason: PrefilterReason;
}

const MAX_SCAN = 400_000;

// Invisible and direction-changing characters that are used to split words.
const INVISIBLE_RE = /[­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]|\udb40[\udc00-\udc7f]/g;

/** Program names, shell words and PowerShell verbs that rarely appear in ordinary writing. */
const COMMAND_WORDS = [
  // Windows shells and "living off the land" programs
  'powershell', 'pwsh', 'cmd\\.exe', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin', 'msiexec', 'wscript', 'cscript',
  'conhost', 'forfiles', 'schtasks', 'wmic', 'msbuild', 'installutil', 'regasm', 'regsvcs', 'odbcconf', 'mavinject',
  'presentationhost', 'ieexec', 'msdt', 'cmstp', 'pcalua', 'finger', 'nslookup', 'tftp', 'vssadmin', 'bcdedit', 'wevtutil',
  'taskkill', 'icacls', 'takeown', 'diskpart', 'netsh', 'pushd', 'curl', 'wget', 'winget', 'scriptrunner', 'syncappvpublishingserver',
  'bash\\.exe', 'wsl\\.exe', 'explorer\\.exe', 'control\\.exe', 'hh\\.exe', 'ftp\\.exe', 'ssh\\.exe', 'scp\\.exe',
  // PowerShell
  'iex', 'irm', 'iwr', 'saps', 'invoke-[a-z]{3,30}', 'start-process', 'start-bitstransfer', 'start-job', 'new-object',
  'add-type', 'add-mppreference', 'set-mppreference', 'set-executionpolicy', 'set-itemproperty', 'new-itemproperty',
  'register-scheduledtask', 'new-service', 'frombase64string', 'downloadstring', 'downloadfile', 'downloaddata', 'webclient',
  'scriptblock', 'encodedcommand', 'executionpolicy', 'windowstyle', 'amsiutils', 'amsi', 'reflection\\.assembly',
  'io\\.compression', 'net\\.sockets', 'bypass',
  // macOS and Linux
  'bash', 'zsh', 'sudo', 'osascript', 'xattr', 'spctl', 'chmod', 'chown', 'base64', 'eval', 'exec', 'ncat', 'netcat', 'socat', 'mkfifo',
  'launchctl', 'crontab', 'systemctl', 'dscl', 'killall', 'csrutil', 'tccutil', 'mkfs', 'authorized_keys', 'histfile', 'keychain',
  'openssl', 'gunzip', 'nohup', 'setsid', 'telnet',
  // remote-control tools and other things the engine has rules for
  'anydesk', 'teamviewer', 'screenconnect', 'rustdesk', 'ngrok', 'eth_call', 'pastebin',
  // this program: a pasted command that weakens the guard is itself suspicious
  'ag-desktop',
];

const COMMAND_WORD_RE = new RegExp(`(?<![a-z0-9])(?:${COMMAND_WORDS.join('|')})(?![a-z0-9])`, 'i');

/** Two-word forms of short, common words that only mean something as a pair. */
const COMMAND_PHRASE_RE =
  /(?<![a-z0-9])(?:cmd\s{0,3}\/[ckr]|sh\s{1,3}-c|start\s{1,3}(?:\/|"|https?:|\\\\|[a-z]:\\)|reg(?:\.exe)?\s{1,3}(?:add|delete|import|export|save)|net1?\s{1,3}(?:use|user|localgroup|share|start|stop)|sc\s{1,3}(?:create|config|start|stop|delete)|rm\s{1,3}-[a-z]{0,6}[rf]|dd\s{1,3}if=|del\s{1,3}\/|rd\s{1,3}\/s|rmdir\s{1,3}\/s|format\s{1,3}[a-z]:|cipher\s{1,3}\/w|attrib\s{1,3}[+-]|nc\s{1,3}-|defaults\s{1,3}write|security\s{1,3}(?:find|dump|unlock|add)|history\s{1,3}-c|open\s{1,3}-a|\/dev\/(?:tcp|udp)\/|\/etc\/(?:passwd|shadow|sudoers)|~\/\.(?:ssh|bashrc|zshrc|profile|bash_profile))/i;

/** Paths to other computers and link types that open programs instead of pages. */
const NETWORK_PATH_RE =
  /\\\\[a-z0-9.@-]{1,253}\\|\\\\[?.]\\|(?<![a-z0-9])(?:search-ms|ms-[a-z0-9-]{2,30}|file|javascript|vbscript|data|shell|smb|davs?|webdavs?|ldaps?|tftp|sftp|ftp):(?=\S)/i;

/** Tricks that hide a command from people and filters. */
const OBFUSCATION_RE =
  /[a-z0-9]\^[a-z0-9]\^?[a-z0-9]?\^|[a-z]`[a-z]|%[a-z0-9_()]{1,40}:~|\[char\]|\[char\[\]\]|\[convert\]|-join|-b?xor|-f\s{0,3}['"]|\{0\}|\$env:|\$\{|\$\(|['"]\s{0,3}\+\s{0,3}['"]|\\x[0-9a-f]{2}\\x/i;

const SCRIPT_FILE_RE =
  /\.(?:exe|dll|scr|pif|bat|cmd|ps1|psm1|psd1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|lnk|sct|cpl|jar|reg|inf|iso|img|vhdx?|appx|msix|appinstaller|sh|command|pkg|dmg|py|pl|rb|scpt|deb|rpm|apk|bin|run)(?![a-z0-9])/i;

/**
 * Wording that fake "prove you are human" pages put next to their command,
 * in the languages the engine knows ("robot" covers most of them).
 */
const LURE_RE = /captcha|rob[oô]t|not a bot|робот|روبوت|रोबोट|verification (?:u?id|code|hash|token)|verify(?:ing)? (?:that )?(?:you are|you're|i am)|human verification|ray id|cloudflare|✅|✔/i;

const OPERATOR_RE = /\|\s{0,3}[a-z.\/~$&%]|&&|\|\||[0-9]?>&[0-9]?|<<<|<\(|>\s{0,3}[\w%$~.\/\\]|`[^`\n]{1,200}`/i;

/** A word that looks like a command-line option: " -e", " --flag", " /c". */
const OPTION_RE = /(?:^|\s)(?:-{1,2}|\/)[a-z][a-z0-9-]{0,24}(?=$|[\s:="'])/i;

const BLOB_RE = /[A-Za-z0-9+\/]{120,}/;
const PADDING_RE = /\S[ \t  -   　]{40,}\S|\n[ \t\r]*\n[ \t\r]*\n[ \t\r]*\n[ \t\r]*\n/;

const pass = (reason: PrefilterReason): PrefilterResult => ({ pass: true, reason });
const drop = (reason: PrefilterReason): PrefilterResult => ({ pass: false, reason });

/**
 * A view of the text with the commonest disguises removed, used only to find
 * command words: invisible characters, full-width letters, and the carets,
 * backticks and empty quotes that Windows shells ignore inside a word.
 */
export function plainView(text: string): string {
  let view = text.replace(INVISIBLE_RE, '');
  if (/[^\x00-\x7f]/.test(view)) view = view.normalize('NFKC');
  return view
    .replace(/(?<=[A-Za-z0-9])[`^](?=[A-Za-z0-9])/g, '')
    .replace(/(?<=[A-Za-z0-9])""(?=[A-Za-z0-9])/g, '')
    .replace(/(['"])\s{0,3}\+\s{0,3}\1/g, '');
}

export interface PrefilterOptions {
  /**
   * Do not count "I am not a robot" wording as a sign of a command. Used to
   * ask: apart from that wording, is there anything command-like here?
   */
  ignoreLure?: boolean;
}

/** Decide whether clipboard text is worth analysing as a possible command. */
export function looksLikeCommand(input: string, options: PrefilterOptions = {}): PrefilterResult {
  const text = input.length > MAX_SCAN ? input.slice(0, MAX_SCAN) : input;
  const trimmed = text.trim();
  if (trimmed.length === 0) return drop('empty');
  if (trimmed.length < 5) return drop('too-short');

  const view = plainView(text);
  if (COMMAND_WORD_RE.test(view) || COMMAND_PHRASE_RE.test(view)) return pass('command-word');
  if (NETWORK_PATH_RE.test(view)) return pass('network-path');
  if (OBFUSCATION_RE.test(text)) return pass('obfuscation');
  if (!options.ignoreLure && LURE_RE.test(view)) return pass('lure-text');

  if (!/\s/.test(trimmed)) {
    // One unbroken token: a password, a name, a number, a link. A link to a
    // program file is still worth a look; everything else is not a command.
    if (!/^https?:\/\//i.test(trimmed) && SCRIPT_FILE_RE.test(view)) return pass('script-file');
    return drop('single-word');
  }

  if (SCRIPT_FILE_RE.test(view)) return pass('script-file');
  if (OPERATOR_RE.test(text)) return pass('operator');
  if (OPTION_RE.test(text)) return pass('option');
  if (BLOB_RE.test(text)) return pass('encoded-blob');
  if (PADDING_RE.test(text)) return pass('padding');
  return drop('plain-text');
}
