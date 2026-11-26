# Threat model: SafetyCatch Desktop

SafetyCatch Desktop sits between a person and two attack steps: pasting a command that a web page put on the clipboard, and a browser being restarted so that its sign-in cookies can be copied. To do that it has to look at the clipboard, which is one of the most sensitive places on a computer. This document says what we protect, from whom, where the trust boundaries are, what the design does about each threat, and what it does not do.

## Assets

1. **The person's accounts and device.** The reason the tool exists. A pasted command installs an infostealer; a remote-controlled browser gives up session cookies that work without a password or a second factor.
2. **Clipboard content.** Passwords, one-time codes, private messages, card numbers, wallet seed phrases. Our own access to it must not become a leak.
3. **Trust in the warnings.** A false "all clear" is worse than no tool. Frequent false alarms teach people to click through.
4. **The integrity of the guard**: its program file, its helper script, its settings and its logs.
5. **The person's working state**: what they copied, their browser session. The guard must not destroy work (hence `restore`, and "only replace what you just told me about").

## Attackers

| | Attacker | Controls | Wants |
|---|---|---|---|
| A1 | **Lure operator** (ClickFix / FileFix page, email, chat message, shared AI chat) | Page content, the text it writes to the clipboard, the instructions shown to the person. Runs no code on the PC yet. | The person pastes and runs the command. |
| A2 | **Malware already running as the user** | Everything the user can do: read and write the clipboard, kill processes, edit files in the profile, start browsers. | Session cookies, passwords; to stay unnoticed. |
| A3 | **Another local user** of the same PC | Their own account only. | To read the first user's clipboard or alerts, or to disable the guard. |
| A4 | **Someone who reads this source code** | Knowledge of every rule and threshold. | To craft a lure or a launch that stays under them. |
| A5 | **A supply-chain attacker** | A dependency, a release artefact, a pull request. | To turn a tool that reads every clipboard into spyware. |

Out of scope: an attacker with administrator or kernel rights, physical access to an unlocked session, and attacks on Windows itself.

## Trust boundaries

```
 web page / email / chat ──(clipboard text: hostile)──▶ Windows clipboard
                                                             │ read (text only, privacy markers first)
                                                             ▼
   other processes ──(names, paths, command lines: hostile)─▶ helper/safetycatch-helper.ps1   ← only code touching Windows APIs
                                                             │ stdin/stdout, JSON lines, base64 text
                                                             ▼
   settings, status, request files (%APPDATA%, hostile) ───▶ Node service  ← all decisions
                                                             │
                                          alert log / status file (no content)      notifications (fixed sentences)
```

Everything that crosses a line into the service is validated (`src/platform/windows/protocol.ts`, `src/config.ts`, `src/store.ts`): types, lengths, character sets. Nothing from the clipboard, from a command line or from a file is ever executed, interpolated into PowerShell text, or used to build a file name.

## Threats and what the design does

### T1. The guard is a high-value target: it sees the clipboard

*Risk:* a bug, a log line or a crash dump turns the guard into a recorder of passwords.

- **Minimise what is read.** Text only. Content carrying the privacy markers password managers use (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0, `CanUploadToCloudClipboard` = 0) is not read: the helper checks the markers before it touches the text, and the service checks again and rejects a "private" message that carries text. (An entry re-pasted from Windows clipboard history carries the first marker plus `ClipboardHistoryItemId`; it was not private when first copied and is checked. See T4.)
- **Minimise what is analysed.** A pre-filter drops text that does not look like a command (names, passwords, links, prose) before the engine sees it.
- **Never store it.** No code path writes clipboard text to disk. The alert log record type has no text field and is rebuilt from validated parts (`toRecord`); rule ids must match a fixed alphabet. The status file and the operational log are built the same way. Tests plant a marker in the clipboard text and assert that it appears in no file, no status line and no notification, in unit tests and in the live smoke run.
- **Never display it.** Notifications are kept by Windows in its notification centre and can appear on the lock screen. They are built only from fixed catalog sentences; a rule title is used only if it has no placeholder.
- **Keep it briefly.** The helper remembers only a salted SHA-256 of the last text, to notice changes. The service keeps the text of a *blocked* command in memory for `restoreMinutes` and forgets it on expiry and on stop. (We cannot make the JavaScript or .NET runtime wipe freed memory.)
- **No network code at all**, in the service or the helper, so there is nowhere for content to go. A test fails if the helper gains a networking command.
- **Error replies carry codes, not messages.** The helper answers failures with a short code and an exception type name, never an exception message, which could quote data.
- *Residual risk:* a process running as the same user can read our memory, and can read the clipboard directly anyway. A supply-chain compromise (T9) defeats all of the above.

### T2. Malware kills, blinds or reconfigures the guard (A2)

*Risk:* malware that is already running stops the guard, edits `config.json` to `off`, swaps the helper, or deletes the logs.

- **This is not preventable for a per-user program**, and we say so in the README. The guard is meant for the moment *before* malware runs; an attacker who already executes code as the user does not need the clipboard trick.
- What we do: the helper is restarted with back-off if it dies; `safetycatch-desktop status` shows restarts, and a guard whose heartbeat stopped is reported as "stopped without saying goodbye"; the service's operational log records starts, stops and helper restarts.
- **The lure itself cannot turn the guard off.** A page that tells the person to paste `safetycatch-desktop stop`, `safetycatch-desktop restore` or `safetycatch-desktop config set mode off` hits the self-protection rule: that text is treated as a dangerous command. And those commands, typed, need a fresh code typed into a real terminal.
- *Residual risk:* silent tampering by local malware. The version 2 plan (a signed service running under a separate account, with protected files) addresses this.

### T3. Clipboard races: paste before the command is replaced (A1)

*Risk:* the person, or a script on the page, pastes within the window between "command copied" and "command replaced".

- The clipboard is polled every 250 ms (100 ms at the fastest setting); replacing happens before the notification, not after. Measured copy-to-replace time on the development machine: 0.29 to 0.34 s.
- A page that re-copies in a loop is replaced again each time; the alert is shown once per 30 seconds for the same text so that the loop cannot bury the person in notifications or fill the log.
- Replacement is conditional: the helper replaces only the text it reported, so a person who copied something else in the meantime keeps it (and the new content is checked on its own).
- Slow process lookups run on a second PowerShell runspace so that they never delay the clipboard loop.
- *Residual risk:* a person or program that pastes in under a third of a second wins. Entries chosen from clipboard history (Win+V) are pasted by Windows immediately (T4). An event-driven native listener (roadmap) shortens the window; watching for the Run box or a terminal gaining focus right after a suspicious copy (roadmap) would close more of it. Polling cannot close it fully.

### T4. Getting past the checks (A1, A4)

- **Hiding the command from the pre-filter or the engine**: carets, backticks, empty quotes, invisible characters and full-width letters are removed before words are matched; obfuscation markers pass the pre-filter by themselves; the test suite runs every engine rule example and corpus attack through the pre-filter and fails if one rated high or critical is dropped.
- **Padding**: a command pushed behind hundreds of thousands of blanks, empty lines or filler words. Long runs of blanks are shortened before analysis and long text is analysed in overlapping pieces, because the engine reads at most 100,000 characters per call. Text beyond 400,000 characters is not seen (stated as a limit).
- **Abusing the privacy markers**: a web page cannot set the opt-out clipboard formats (browsers expose only standard formats and wrapped "web custom formats"), so a lure cannot mark its command as private. Local programs can, but they do not need the clipboard.
- **Clipboard history (Win+V)**: Windows adds the "exclude" marker to an entry re-pasted from history. Treating that as private would let a removed command come back unseen, so such entries (recognised by `ClipboardHistoryItemId`) are checked. Windows pastes them at once, so the guard can only warn and clean up afterwards. Our own replacement text is marked so that it never enters the history.
- **ReDoS and size**: patterns are linear; inputs are capped (clipboard text 400,000 characters, command lines 32,767, protocol lines 4 MB, settings 16 KB); a test feeds hostile half-megabyte inputs and bounds the time.
- **Browser launches**: switches are recognised with `--`, `-` and `/` and in any letter case, as Chromium does on Windows; when a switch is repeated, the most serious occurrence counts; an empty `--type` does not make a browser look like a helper process; a profile folder is compared after resolving links and 8.3 short names; a "parent" that started after its child is treated as a reused process number.
- *Residual risk:* rules can be studied and avoided (A4). Detection gaps in command analysis belong to the engine and are tracked there.

### T5. Spoofed or abused notifications

*Risk:* a lure imitates an SafetyCatch alert to gain trust ("SafetyCatch says: paste this to finish the scan"), or another program shows toasts under our name; conversely our own alert is used to scare.

- An SafetyCatch alert **never asks the person to do anything risky**: it never says to paste anything, download, install, sign in or call anyone, has no button other than "close", and contains no link. What it asks for is the opposite (do not paste, close the browser). The only commands it ever mentions are this program's own `safetycatch-desktop restore` and `safetycatch-desktop config set browserWatch off`, in the alert window only, to be typed, and both then ask for a freshly generated code. So "SafetyCatch told me to paste this" is recognisable as fake.
- Alert text is fixed sentences only, so an attacker cannot inject wording through the clipboard or a process name. The one attacker-chosen string shown anywhere, the file name of the program that started a browser, appears only in the alert window, reduced to letters, digits, spaces, dots, hyphens and underscores, with the remark that a name can be faked.
- In right-to-left languages inserted values are wrapped in Unicode isolates so they cannot reorder the sentence.
- *Residual risk:* any program running as the user can show a notification under any application identity, including ours; Windows does not authenticate them for unpackaged programs. A web page can draw a look-alike inside its own window. A packaged, signed app identity (version 2) raises the bar for the first.

### T6. Helper tampering

*Risk:* the helper script is started with `-ExecutionPolicy Bypass`. If an attacker can replace it, the guard runs the attacker's PowerShell.

- **The hash of each helper script is compiled into the program** (`src/platform/windows/pinned.ts`) and checked before every start and restart. A missing, oversized or different file is not started; the state is reported ("The helper script on disk does not match... The guard is NOT running") and looked at again after a minute.
- The build fails if a helper does not match its pin; a unit test and a CI step check the same; `.gitattributes` fixes the scripts to LF so the bytes are identical on every checkout.
- The helper is started without a shell, by absolute path to Windows PowerShell under the Windows folder (not through `PATH`), with fixed arguments. Nothing is passed on its command line except the script path.
- The helper has no parameters and reads only JSON from standard input. It never builds PowerShell text from data, never uses `Invoke-Expression`, and loads only signed .NET Framework assemblies. The only code it compiles is one constant line that declares the Windows function `GetClipboardSequenceNumber` (compiled in memory by the signed .NET Framework compiler; nothing from outside goes into it). A test scans the script for these constructs and checks that this declaration is the only compiled code.
- *Residual risk:* (a) an attacker who can write to the installation folder can replace the program and the helper together; the check then proves nothing. (b) There is a short gap between hashing the file and PowerShell reading it. (c) The Startup shortcut runs `safetycatch-launch.ps1` directly, before the program can check it; `install-startup` checks its hash at install time only. All three need code signing to fix properly (version 2).

### T7. Local files as an attack surface (A2, A3)

- Settings, status and request files live under `%APPDATA%`, which other users cannot write. They are still parsed as hostile input: size caps, strict shapes, unknown fields ignored, invalid settings replaced by defaults and reported.
- The command line talks to the running guard through small request files (`stop`, `restore`). A same-user process can write such a file and thereby skip the typed confirmation. It could equally kill the guard or write the clipboard itself, so this gives it nothing new; a web page cannot write files there. Requests older than 30 seconds are discarded, and all are purged when a guard starts, so a stale `restore` can never fire later.
- `cleanup --data` deletes only the files this program creates, by name, and removes a folder only if that leaves it empty: a wrong data-folder setting cannot delete anything else.
- The profile inspector looks only at local-drive paths and only at sizes and dates. A network path named on a browser command line is never touched (it could make Windows send the person's sign-in hash to a server).

### T8. False alarms and alert fatigue

- Only high and critical clipboard verdicts act. "I am not a robot" wording without anything command-like next to it is not an alert. Official installer one-liners known to the engine are rated low.
- Browser launches by test tools, IDEs and web drivers on throw-away or separate profiles are rated low and produce nothing; medium launches are logged without a notification; notifications are limited to one per browser per 30 seconds and the log to 30 browser entries per 10 minutes.
- Every action is reversible or optional: `restore`, `warn` mode, `browserWatch off`, each behind a deliberate step.
- Fail safe: if analysis fails, the result is "could not check", logged as such, never "no warning signs".

### T9. Supply chain (A5)

- One runtime dependency (the engine, with `tldts` inside it), pinned versions, lockfile, `npm audit` in CI, GitHub Actions pinned to commit hashes, no install scripts of our own, no native add-ons, no network code to hide exfiltration behind.
- *Residual risk:* releases are not signed yet and there is no reproducible-build check. Both are on the roadmap, together with code signing.

## What is explicitly not protected

- A command the person types, or is told over the phone.
- A downloaded file that is opened; drive-by exploits.
- Cookie and password theft that does not start a browser in remote-control mode (memory reading, debugger attachment, the browser's elevation service, plain file copies of Firefox data).
- Anything once malware runs with the user's rights or higher.
- macOS and Linux (no adapter yet).
