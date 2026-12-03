# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Built with detection engine 0.1.15. The guard now also steps in (high) when a copied command pipes a download into a shell through a wrapper (`| nohup bash &`, `| env bash`, `| timeout 60 sh`, `| tee x | sh`, the form newer macOS ClickFix pages use), saves a download and runs it in the next step, looks up a domain built from a command's output (DNS exfiltration), copies a Windows tool such as `finger.exe` out of System32 under a new name ("CrashFix", 2026), wipes a drive or the user folder, or runs Invoke-Expression without naming it (`$ExecutionContext.InvokeCommand.InvokeScript`, `&(gal i?x)`). Honest install commands that download to a file and then run it (`curl … -o install.sh && sh install.sh`) stay the medium question, as in 0.1.14.
- The pre-filter passes `ExecutionContext`, `NewScriptBlock`, `busybox`, `urlopen`, `urlretrieve`, `Resolve-DnsName` and `&(gal …` / `.(gcm …` to the engine, so these forms are not dropped as ordinary text before the engine sees them.
- Built with detection engine 0.1.14. Copying an install command from a developer tool's own website (`curl -fsSL https://get.<project>… | sh`, `irm https://<project>/install.ps1 | iex`) no longer makes the guard replace the clipboard when the project is not on the engine's list of known installers: the engine now rates such a command medium ("downloads and runs an install script from <host>") instead of high. On 50 honest install commands the engine had never seen, the guard would have stepped in on 13 instead of 47; on 399 real ClickFix payloads it steps in exactly as before (353). The command still has to have a plain install address and nothing else suspicious; an attacker who names a script `install.sh` on their own domain would get through as medium too (see the engine's `BENCHMARKS.md`).
- Switched from npm to pnpm 11 (`packageManager: pnpm@11.29.0`, `pnpm-lock.yaml`). pnpm keeps one shared copy of each package on disk and hard-links it into every project, which cut the suite's dependency footprint on a development PC. pnpm 11 is used because it is plain JavaScript; pnpm 12 ships an unsigned native executable. Dependency install scripts are not allowed to run (`pnpm-workspace.yaml`). Package scripts chain with `node --run`. The engine is now linked live (`link:../safetycatch-engine`) instead of copied.
- CI uses `pnpm/action-setup` and current pinned versions of `actions/checkout` and `actions/setup-node`.
- The helper reads the clipboard's change number (`GetClipboardSequenceNumber`) and opens the clipboard only when it changed, instead of reading and hashing its text four times a second. With the clipboard left alone this cuts the helper's CPU use from about 1.2-2.0 % to 0.4-0.9 % of one core (`docs/PERFORMANCE.md`). This needs one fixed line of C# that PowerShell compiles in memory; the helper's rules, its integrity test, the threat model and `docs/HOW_IT_WORKS.md` say so. Without it (for example under an application control policy) the helper reads the clipboard on every look, as before. Helper hashes re-pinned.
- `dist/safetycatch-desktop.mjs` is now a small launcher that turns on Node's compile cache and then loads the program file next to it: about 30-40 ms less per start of the command.
- Requires safetycatch-engine 0.1.1 or later. The guard no longer caps "I am not a robot" wording on its own (the engine rates it low). It still keeps link-only verdicts below "high", because the engine caps them only when one link finding is high, not when several medium ones add up.
- The smoke run accepts "critical" for the harmless test command (engine 0.1.1 rates the fake-verification combination critical).

### Removed

- Unused code: the prefilter's `ignoreLure` option and 10 exports only used inside their own module. `pnpm run knip` (Knip, run in CI on Linux) checks for unused files, exports and dependencies.

## [0.1.0] - 2026-11-26

First version. Windows only.

### Added
- **Clipboard paste-and-run guard.** Watches for new clipboard text, drops ordinary copies with a cheap pre-filter, analyses the rest with `safetycatch-engine` (`analyzeCommand`) and, for high and critical results, replaces the clipboard with a one-line warning (`neutralize`, the default), only warns (`warn`), or does nothing (`off`).
- Privacy rules: clipboard text is never written to disk or logs; content marked private by its owner (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0, `CanUploadToCloudClipboard` = 0) is never read; entries re-pasted from Windows clipboard history (`ClipboardHistoryItemId`) are checked.
- `safetycatch-desktop restore`: puts the last blocked text back (kept in memory for 10 minutes by default) after a typed, freshly generated confirmation code.
- Self-protection rule: a pasted command that would stop, switch off or weaken the guard is treated as dangerous.
- Honest failure states: "could not check" when analysis fails, and "the clipboard cannot be read right now" (in the guard's window, the status file and `safetycatch-desktop status`) when another program keeps the clipboard open.
- The guard acts on commands only: a risky link on its own, or "I am not a robot" wording with nothing command-like next to it, is not treated as a dangerous command.
- **Browser remote-control launch watcher** for Chrome, Edge, Brave, Vivaldi, Opera and Firefox: remote-debugging port or pipe, Marionette, the Firefox debugger server, and headless or extension-loading launches on a profile with sign-ins; scored with the profile folder (real, fresh copy, separate, temporary, test build) and the program that started the browser (test tools, a person at a prompt, unknown, script hosts, programs in Temp or Downloads).
- Notifications: Windows toast under a per-user application identity, with an always-on-top window as automatic fallback when notifications are turned off (`notify`: `toast`, `window`, `both`).
- CLI `safetycatch-desktop`: `start`, `stop`, `status`, `check-clipboard`, `log`, `config get|set`, `restore`, `install-startup` (hidden, or `--visible`), `uninstall-startup`, `cleanup`.
- PowerShell helper (`helper/safetycatch-helper.ps1`) as the only component touching Windows APIs: no compiled code, line protocol over stdin/stdout, SHA-256 pinned and verified before every start, restarted with back-off, exits when the service is gone.
- Message catalog in English with machine translations (flagged, need native review) for es, fr, pt, ar, hi, ur, id covering alerts, the replacement text and the confirmation prompts.
- `npm run smoke`: integration run on a real Windows desktop that saves and restores the clipboard text.
