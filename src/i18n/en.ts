// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// English message catalog: the source language. Every other locale must have
// exactly these keys with the same {placeholders} (test/i18n.test.ts).
//
// Writing rules (CONVENTIONS.md): say what happened, why it is risky and what
// to do next, at about a 12-year-old's reading level. No jargon without an
// explanation, no fear-mongering.
//
// "clip.neutral" is the text that replaces a dangerous command on the
// clipboard. Someone may paste it into Run, PowerShell or a terminal, so it
// must stay harmless there: letters, digits, spaces, full stops and commas
// only, and it must not start with the name of a program.

export const EN = {
  // ---- clipboard alerts -------------------------------------------------
  'clip.title': 'Do not paste! Dangerous command found',
  'clip.body.neutralized':
    'Something just put a dangerous command on your clipboard. SafetyCatch removed it. Do not paste anything into Run, PowerShell or Terminal because a web page, email or chat told you to.',
  'clip.body.warned':
    'Something just put a dangerous command on your clipboard. It is still there. Do not paste it into Run, PowerShell or Terminal. Copy something else to replace it.',
  'clip.body.failed':
    'Something just put a dangerous command on your clipboard and SafetyCatch could not remove it. Do not paste it into Run, PowerShell or Terminal. Copy something else to replace it.',
  'clip.why': 'Why: {reason}',
  'clip.why.generic': 'Why: it looks like a "paste this to fix or verify" trick that installs malware.',
  'clip.why.self': 'Why: the command would switch off or weaken SafetyCatch.',
  'clip.long.happened': 'What happened: a web page, email or chat message put a command on your clipboard and probably asked you to paste it somewhere.',
  'clip.long.risk': 'Why it is risky: pasted into Run, PowerShell or Terminal, the command can run programs on your computer, for example malware that steals your passwords.',
  'clip.long.do': 'What to do: close the page or message that asked for this. Real websites never ask you to paste commands to prove you are human or to fix a problem.',
  'clip.long.ran': 'If you already pasted and ran it: disconnect from the internet, run a virus scan, and change your passwords from another device.',
  'clip.long.restore': 'If you copied this text yourself on purpose, you can get it back for {minutes} minutes: open a terminal and type "safetycatch-desktop restore".',
  'clip.neutral': 'WARNING from SafetyCatch. A dangerous command was removed from your clipboard. Do not paste commands that a web page, email or chat message gave you.',

  // ---- browser alerts ---------------------------------------------------
  'browser.title': 'Warning: {browser} was started in remote-control mode',
  'browser.body': 'Your browser was started in a remote-control mode that malware uses to copy your logins. If you did not do this yourself, close {browser} now.',
  'browser.why.real': 'It was opened on your real profile, where your sign-ins are stored.',
  'browser.why.copy': 'It was opened on a new copy of a browser profile that already holds sign-in data.',
  'browser.why.other': 'It was opened on a separate profile folder.',
  'browser.long.happened': 'What happened: {browser} was started with settings that let another program control it and read its data, including the cookies that keep you signed in.',
  'browser.long.parent': 'Started by a program named "{parent}". A name can be faked, so do not trust it on its own.',
  'browser.long.parent.unknown': 'Started by: a program that is no longer running.',
  'browser.long.do': 'If this was not you: close the browser, run a full virus scan, then sign out of your important accounts everywhere (email, bank, social media) and change those passwords from another device. Signing out everywhere makes stolen sign-in cookies useless.',
  'browser.long.dev': 'If you are a developer and started it yourself, you can ignore this. To stop these alerts, type "safetycatch-desktop config set browserWatch off".',
  'browser.long.limit': 'This alert is a tripwire. It cannot tell you whether anything was actually copied.',

  'alert.close': 'OK, I understand',

  // ---- service status lines --------------------------------------------
  'svc.started': '{name} {version} is running. Clipboard guard: {mode}. Browser watch: {browsers}.',
  'svc.stop.hint': 'Press Ctrl+C to stop.',
  'svc.stopping': 'Stopping...',
  'svc.stopped': 'Stopped. Nothing is watching the clipboard now.',
  'svc.already': 'SafetyCatch Desktop is already running (process {pid}). Stop it first with "safetycatch-desktop stop".',
  'svc.clip.blocked': 'BLOCKED a dangerous command on the clipboard ({level}). The clipboard now holds a warning instead. Rules: {rules}',
  'svc.clip.warned': 'WARNING: a dangerous command is on the clipboard ({level}). It was left there because the mode is "warn". Rules: {rules}',
  'svc.clip.failed': 'WARNING: a dangerous command is on the clipboard ({level}) and it could not be removed. Rules: {rules}',
  'svc.clip.unchecked': 'Could not check the clipboard text this time. This does not mean it is safe.',
  'svc.clip.busy': 'The clipboard cannot be read right now: another program is holding it open. The guard keeps trying. Until then, copied commands are NOT checked.',
  'svc.clip.ok': 'The clipboard can be read again.',
  'svc.clip.restored': 'The blocked text was put back on the clipboard because you asked for it.',
  'svc.browser.alert': 'Browser alert ({level}): {browser} was started in remote-control mode by {parent}. Rules: {rules}',
  'svc.browser.note': 'Browser note ({level}): {browser} was started in remote-control mode by {parent}. Rules: {rules}',
  'svc.helper.down': 'The Windows helper stopped. Restarting in {seconds} s (restart number {count}). The guard is paused until then.',
  'svc.helper.up': 'The Windows helper is running.',
  'svc.helper.tampered': 'The helper script on disk does not match the one this program was built with, so it was not started. Reinstall SafetyCatch Desktop. The guard is NOT running.',
  'svc.helper.restricted': 'Windows runs PowerShell scripts in a restricted mode on this computer, so the helper cannot work. The guard is NOT running.',
  'svc.config.reloaded': 'Settings changed. Clipboard guard: {mode}. Browser watch: {browsers}.',
  'svc.notify.window': 'Windows notifications are turned off for SafetyCatch, so alerts open in a window instead.',

  // ---- words ------------------------------------------------------------
  'word.on': 'on',
  'word.off': 'off',
  'word.yes': 'yes',
  'word.no': 'no',
  'word.unknown': 'unknown',
  'mode.neutralize': 'remove dangerous commands and warn',
  'mode.warn': 'warn only',
  'mode.off': 'off',

  // ---- status command ---------------------------------------------------
  'status.running': 'SafetyCatch Desktop is running (process {pid}, started {since}).',
  'status.notrunning': 'SafetyCatch Desktop is not running. Start it with "safetycatch-desktop start".',
  'status.stale': 'SafetyCatch Desktop is not running (it stopped without saying goodbye; last sign of life {since}).',
  'status.mode': 'Clipboard guard: {mode}',
  'status.browsers': 'Browser watch: {browsers}',
  'status.helper': 'Windows helper: {state} (restarts: {restarts})',
  'status.counts': 'Since start: {copies} text copies seen, {private} skipped as private, {dropped} not command-like, {checked} checked, {alerts} alerts.',
  'status.clip.busy': 'Clipboard: cannot be read right now (another program is holding it open). Copied commands are NOT being checked.',
  'status.lastalert': 'Last alert: {when}',
  'status.noalert': 'Last alert: none',
  'status.blocked': 'A blocked text can be restored until {until} ("safetycatch-desktop restore").',
  'status.startup.yes': 'Starts when you sign in: yes',
  'status.startup.no': 'Starts when you sign in: no ("safetycatch-desktop install-startup" turns this on)',
  'status.datadir': 'Settings and logs: {dir}',
  'status.unsupported': 'This version only guards Windows. On this system the commands "status", "log" and "config" work, but nothing is watched.',

  // ---- check-clipboard --------------------------------------------------
  'check.empty': 'The clipboard holds no text.',
  'check.private': 'The clipboard content was marked private by the app that copied it (password managers do this). It was not read.',
  'check.plain': 'The clipboard text does not look like a command. Nothing to check.',
  'check.result': 'Clipboard check: {level}',
  'check.unchecked': 'The clipboard text could not be checked. This does not mean it is safe.',
  'check.safe': 'No warning signs found. This is not a guarantee that the text is safe.',
  'check.truncated': 'The text is very long; only the first part was checked.',
  'check.off': 'Note: the clipboard guard is switched off in the settings.',

  // ---- log command ------------------------------------------------------
  'log.empty': 'No alerts recorded yet.',
  'log.header': 'Most recent alerts (newest last). Clipboard text is never stored; only the time, the level and the rule names are.',
  'log.kind.clipboard': 'clipboard',
  'log.kind.browser': 'browser',
  'log.action.neutralized': 'removed',
  'log.action.warned': 'warned',
  'log.action.neutralize-failed': 'could not remove',
  'log.action.superseded': 'already replaced',
  'log.action.restored': 'restored by you',
  'log.action.reported': 'reported',
  'log.action.unchecked': 'could not check',

  // ---- config command ---------------------------------------------------
  'config.set.ok': 'Saved: {key} = {value}',
  'config.set.running': 'The running guard picks this up within a few seconds.',
  'config.unknown': 'Unknown setting "{key}". Settings: {keys}',
  'config.invalid': 'Invalid value for {key}. Allowed: {allowed}',
  'config.problems': 'Some settings in the file were not valid and the defaults are used for them: {keys}',
  'config.off.warn': 'This switches the clipboard guard off. Dangerous commands will no longer be removed or reported.',
  'config.weaker.warn': 'With "warn", dangerous commands stay on the clipboard. You only get a notification.',

  // ---- confirmation -----------------------------------------------------
  'confirm.type': 'To continue, type {code} and press Enter (anything else cancels): ',
  'confirm.cancelled': 'Cancelled. Nothing was changed.',
  'confirm.needtty': 'This needs you to confirm by typing. Run it yourself in a terminal window (it cannot be confirmed from a script or a pasted block).',

  // ---- restore ----------------------------------------------------------
  'restore.none': 'There is no blocked text to restore (it is only kept in memory for a few minutes, and only while the guard is running).',
  'restore.warn': 'SafetyCatch removed this text from your clipboard because it looked like an attack ({level}).',
  'restore.rules': 'Reasons: {rules}',
  'restore.advice': 'Only restore it if you wrote or copied it yourself and you understand what it does. If a web page, email, video or chat told you to do this, stop: that is the attack.',
  'restore.done': 'The text is back on your clipboard. It will not be removed again unless you copy it anew.',
  'restore.failed': 'The text could not be restored ({reason}).',
  'restore.timeout': 'The running guard did not answer. Check "safetycatch-desktop status".',

  // ---- stop -------------------------------------------------------------
  'stop.done': 'SafetyCatch Desktop has stopped.',
  'stop.notrunning': 'SafetyCatch Desktop is not running.',
  'stop.timeout': 'The running guard did not answer in time. If it is stuck, end the "node" process named in "safetycatch-desktop status" from Task Manager.',

  // ---- startup ----------------------------------------------------------
  'startup.installed': 'Done. SafetyCatch Desktop will start when you sign in to Windows. Shortcut: {path}',
  'startup.installed.note': 'It starts hidden. Check on it with "safetycatch-desktop status" and stop it with "safetycatch-desktop stop". To start it right now, run "safetycatch-desktop start".',
  'startup.installed.visible': 'It starts in a minimised window. Closing that window stops the guard.',
  'startup.removed': 'Done. SafetyCatch Desktop will no longer start when you sign in.',
  'startup.absent': 'There was no startup shortcut to remove.',
  'startup.failed': 'The startup shortcut could not be changed ({reason}).',
  'startup.source': 'Note: you are running from the source folder. Build first ("npm run build") so the shortcut points at the built program.',

  // ---- cleanup ----------------------------------------------------------
  'cleanup.done': 'Removed the startup shortcut (if any) and the notification entry SafetyCatch added to Windows.',
  'cleanup.data': 'Deleted settings and logs in {dir}',
  'cleanup.keepdata': 'Settings and logs were kept in {dir}. Add --data to delete them too.',
  'cleanup.running': 'Stop the running guard first ("safetycatch-desktop stop").',

  // ---- errors and help --------------------------------------------------
  'err.unsupported': 'SafetyCatch Desktop guards Windows only for now. macOS and Linux are on the roadmap.',
  'err.helper': 'The Windows helper could not be started ({reason}).',
  'err.usage': 'Unknown command or option. Run "safetycatch-desktop --help".',
  'err.internal': 'Something went wrong inside SafetyCatch Desktop ({reason}). Nothing was checked.',

  'help.text': [
    'SafetyCatch Desktop - guards the clipboard against paste-and-run attacks and',
    'watches for browsers started in remote-control mode.',
    '',
    'Usage: safetycatch-desktop <command>',
    '',
    '  start               Run the guard in this window (Ctrl+C stops it)',
    '  stop                Ask a running guard to stop',
    '  status              Show whether the guard is running and what it has seen',
    '  check-clipboard     Check what is on the clipboard right now (changes nothing)',
    '  log [-n 20]         Show recent alerts',
    '  config get [key]    Show settings',
    '  config set <key> <value>',
    '                      mode: neutralize | warn | off     browserWatch: on | off',
    '                      notify: toast | window | both    language: auto | en | es | ...',
    '  restore             Put the last blocked text back on the clipboard (asks first)',
    '  install-startup     Start the guard automatically when you sign in [--visible]',
    '  uninstall-startup   Stop starting it automatically',
    '  cleanup [--data]    Remove what SafetyCatch added to Windows',
    '',
    'Options: --json (status, log, check-clipboard, config get)  --lang <code>',
    '         --help  --version',
  ].join('\n'),
} as const;

export type MessageKey = keyof typeof EN;
