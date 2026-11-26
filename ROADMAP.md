# Roadmap

Version 0.1 is a working guard built from parts that run on a locked-down Windows machine without compiling anything: a Node.js service and a PowerShell helper. That choice has costs (polling, two processes, an unsigned script, no protection against local malware). The roadmap is mostly about removing them.

## Next milestones

### 0.2: close the gaps found while building 0.1

- **Remove the blocked command from Windows clipboard history.** Today the command stays in the Win+V list after the clipboard was cleaned, and picking it there pastes it at once. The Windows Runtime has `Clipboard.GetHistoryItemsAsync` and `DeleteItemFromHistory`. Open questions to settle first: finding the right entry means reading the text of history entries (a privacy cost; compare by salted hash inside the helper and never send other entries to the service), and whether the API is available to a program that is not in the foreground.
- **Notice the paste target, not only the copy.** Detect the Run box (`#32770` with the "Run" title), File Explorer's address bar, or a terminal window gaining focus within a few seconds of a suspicious copy, and show the alert right there. Found during 0.1: `GetForegroundWindow`, `GetClassName` and `GetWindowThreadProcessId` are reachable from PowerShell through signed .NET Framework assemblies without compiled code, but only through internal classes; decide whether that is acceptable before the native service exists.
- **Do Not Disturb.** Detect that Windows is hiding notification banners and switch to the on-top window automatically for alerts.
- **Trust list with friction.** "Do not flag this exact text again" and "this program may start my browser with remote debugging", each stored as a salted hash or a signed-publisher name, each added only after the typed code.
- **Tray icon** with status (running, paused, last alert), a pause-for-10-minutes item behind a confirmation, and "open log". Needs a message loop of its own, which is another reason for the native service.
- **Session-revocation checklist after an infection.** A guided list that opens after a browser alert or on request: for each major service (Google, Microsoft, Apple, Facebook, Discord, Steam, banks, crypto exchanges) the official "sign out of all devices" page, password and second-factor reset order, what to check for (new forwarding rules, new passkeys, new app passwords), and a note on which sessions survive a password change. Offline, link-only, no account access by the tool.
- **A notification icon and a proper app identity** (a signed, packaged identity would also make our notifications harder to imitate).
- **Engine feedback** from this project (see below).

### 0.3: macOS and Linux adapters

The decision logic is pure and already runs on every platform in CI; only `PlatformAdapter` has to be implemented.

- **macOS:** clipboard through `pbpaste`/`NSPasteboard` change count (cheap change detection), privacy markers `org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType`, notifications through `osascript` or a small signed helper, processes through `ps`. Note: macOS 26.4 warns about pasted Terminal commands by itself, and BlockBlock has a paste-protection mode; our adapter should complement them (other terminals, right-click paste, non-Terminal targets) rather than duplicate them.
- **Linux:** `wl-paste --watch` on Wayland (event-driven), `xclip`/`xsel` polling on X11, the `x-kde-passwordManagerHint` marker, `notify-send`, `/proc` for processes (parent and command line are cheap there).
- Profile folders for both systems are already in the scoring tables.

### 1.0 (version 2 of the design): a native, signed service

Replace the PowerShell helper, and eventually the Node service, with one small native program:

- **Rust, code-signed** (SignPath Foundation offers free signing for open-source projects; reproducible builds and signed releases with provenance go with it). Signing is also what makes the tool usable where only signed code may run.
- **Event-driven clipboard listener** (`AddClipboardFormatListener`): no polling, reaction within milliseconds, no contention with other programs, and the owner window of the clipboard (which program copied this?) as an extra signal. (Since the clean-up after 0.1.0 the helper already reads `GetClipboardSequenceNumber` and opens the clipboard only when it changed; it still polls.)
- **Retire PowerShell without a native program?** Node 26 has an experimental built-in `node:ffi` module that can call `user32.dll` from inside the signed `node.exe`. It could poll the clipboard sequence number from the service itself and remove the 70 to 85 MB PowerShell process. Untested here (the development PC has Node 24), labelled unsafe and experimental; check it on target PCs first.
- **Process-creation events** instead of polling the process list, so short-lived launches are not missed.
- **File-access monitoring of browser cookie and password stores**: alert (and where the platform allows, block) when a program that is not the browser opens `Cookies`, `Login Data`, `Local State`, `Web Data`, `key4.db`, `logins.json`, wallet-extension folders, Discord/Telegram/Steam tokens, or AI-tool credentials. Mechanisms: ETW file and process providers or a minifilter on Windows, Endpoint Security on macOS, fanotify or eBPF LSM on Linux. The detection logic exists today only for experts (Fibratus rules, Sigma `file_access` rules, Elastic's rules, Santa's File Access Authorization `ChromeCookies` example); the missing piece is a plain-language prompt for ordinary people.
- **Run as a protected service** under its own account with protected files, so that malware running as the user cannot simply stop it or edit its settings; the user-session part only shows alerts.
- Keep the same decision core and message catalog; keep the "content never leaves memory" rules and their tests.

## Ideas (not scheduled)

- **Decoy "honey" cookies and passwords.** Plant a fake saved login and a fake session cookie that no real person or site ever uses, tied to a harmless endpoint the user controls (for example a Canarytokens-style URL). If they are ever used, the profile was stolen, whatever technique the stealer used. Canarytokens has no token type for browser stores today. Needs care: nothing that syncs to other devices or confuses the password manager.
- **Warn on browser-shortcut tampering**: scan the Desktop, Start Menu and taskbar shortcuts for browsers with added switches (`--remote-debugging-port`, `--load-extension`, `--proxy-server`), a persistence trick the launch watcher only catches after the fact.
- **Extension side-loading alerts** on their own: `--load-extension` and `--disable-extensions-except` on the real profile, with the folder checked against the browser's own extension store.
- **DevToolsActivePort tripwire**: Chromium writes this file into the profile folder when started with `--remote-debugging-port=0`; watching the real profile folders for it is event-driven and free. It only covers the "port 0" case, so it is an extra, not a replacement.
- **Explain the blocked command**: in the alert window, an optional "what would it have done?" view using the engine's decoded payloads, shown locally and never stored.
- **Cross-check with the browser extension**: the SafetyCatch browser extension can tell the desktop guard "this page just wrote to the clipboard" (a local, authenticated channel), which turns a heuristic into near-certainty and identifies the page.
- **Office and chat targets**: FileFix-style lures aim at File Explorer's address bar and at "paste into the search box"; watch those too once paste targets are visible.
- **Rate the launcher by signature**: a signed, known publisher as the parent of a remote-controlled browser is strong evidence of a legitimate tool. Needs Authenticode verification (native service).
- **Group-policy and settings advice** for people who never use the Run box: a one-page guide to turning it off, in plain language (Microsoft's advice exists but is written for administrators).
- **Independent evaluation**: a labelled set of real clipboard payloads and real stealer launch lines maintained with outside researchers, with false-alarm measurements from volunteers who are developers.

## Known gaps in 0.1

See README "Limitations". In short: polling race; clipboard history; text only; rules can be studied; the browser watch sees launches, not theft; no protection once malware runs as the user; Windows only; unsigned; translations unreviewed.

## Feedback for safetycatch-engine (found while building this)

- `analyzeCommand` rates text containing "I am not a robot" style wording as **high** even when the text is an ordinary sentence with no command in it (rule `cmd.fake-verification-text` alone). The desktop guard works around this by requiring something command-like next to the wording; a tag or a separate lower level in the engine would be cleaner.
- `translate(key, locale)` without parameters returns the title with its placeholders removed ("Official installer command for "), so a caller cannot tell from the result that the title needs parameters. The desktop guard uses `listRules()` to find titles without placeholders. An exported helper ("is this title static?") would help.
- A bare link is analysed as a command and can be rated on URL signals alone; consumers that look at clipboard text need to decide what to do with plain links (this guard drops them before analysis).
- Python and Node one-liners that download and execute are not covered yet (already listed in the engine's own limitations).

## Prior art looked at (from the suite's research notes, 26 Nov 2026)

- **macOS 26.4 Terminal paste protection** and **Objective-See BlockBlock "Paste Protection Mode"** (pauses the terminal on Cmd+V; misses right-click paste; needs Accessibility permission): the closest equivalents, macOS only. No Windows equivalent was found beyond Windows Terminal's multi-line paste warning and administrator-level advice to disable the Run box.
- **Fibratus** (Windows, ETW rule engine) ships ClickFix and browser-credential-store rules, and **Elastic** publishes "Browser Debugging from Unusual Parent"; both are for security teams, not for households. Our launch scoring follows the same idea (who started the browser, and how) with plain-language output.
- **Chrome 136** stopped honouring remote-debugging switches on the default profile; **App-Bound Encryption** and **Device Bound Session Credentials** raise the cost of cookie theft but are bypassed or partial (debugger attachment, memory reading; DBSC covers Google accounts only so far). This is why the roadmap goes on to file-access monitoring and decoys.
- **Santa** (macOS) shows that blocking non-browser access to cookie files works in practice.

What we do differently: one small tool for non-experts, private by construction, that explains itself in plain language and is honest about being a tripwire.
