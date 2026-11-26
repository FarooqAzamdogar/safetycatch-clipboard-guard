# How SafetyCatch Desktop works

This document explains the design to someone who wants to check it, change it or port it. For what the program protects against and where it stops, read the [README](../README.md) and the [threat model](../THREAT_MODEL.md) first.

## Two processes

```
┌────────────────────────── Node.js service (TypeScript) ──────────────────────────┐
│  cli.ts ── service.ts ──┬── core/clipboard-guard.ts ── core/prefilter.ts          │
│                         │        └── safetycatch-engine: analyzeCommand, localize │
│                         ├── core/browser-watcher.ts ── core/launch-score.ts       │
│                         ├── store.ts   settings, alert log, status, requests      │
│                         └── platform/adapter.ts  (interface)                      │
│                                   └── platform/windows/windows-adapter.ts         │
│                                         helper-client.ts  lifecycle, requests     │
│                                         protocol.ts       validation of every line│
│                                         integrity.ts      SHA-256 check           │
└───────────────────────────────────────────┬──────────────────────────────────────┘
                 stdin: requests (JSON lines) │ stdout: replies and events (JSON lines)
┌───────────────────────────────────────────▼──────────────────────────────────────┐
│  helper/safetycatch-helper.ps1   Windows PowerShell 5.1, single-threaded apartment         │
│  clipboard (System.Windows.Forms) · processes (.NET + WMI) · notifications        │
│  (Windows Runtime toast, or an on-top window) · Startup shortcut (WScript.Shell)  │
└──────────────────────────────────────────────────────────────────────────────────┘
```

**Why this split.** The development machines run Windows Smart App Control, which blocks newly compiled unsigned programs and DLL files: no Rust, no Go, no native Node add-on. What does run is signed software that is already there: `node.exe`, `powershell.exe` and the .NET Framework assemblies. So everything that needs a Windows API is done from a plain PowerShell script using what those assemblies offer, and everything that needs judgement is done in TypeScript where it can be unit-tested on any system. The one exception to "nothing compiled" is a fixed one-line declaration of `GetClipboardSequenceNumber` (see Clipboard below): PowerShell's `Add-Type` compiles it in memory with the .NET Framework's own signed C# compiler, and Smart App Control allows that because no new program file is started or loaded.

**What that costs.** No clipboard change notification and no process-creation events are available that way, so both are polled; there are two processes of 60 to 100 MB each; the script is unsigned. The roadmap's native service removes all three.

## The helper

`helper/safetycatch-helper.ps1` has no parameters. It prints a `hello` line, then loops:

1. wait (in the kernel, not spinning) for a request line on standard input or for the next timer, whichever comes first;
2. answer the request if there is one;
3. if clipboard watching is on and due: look at the clipboard;
4. if process watching is on and due: list process ids, and hand new ones to a background lookup;
5. if an alert window is open: let it process its messages.

When standard input closes (the service ended or was killed), the loop ends and the helper exits. That, plus `stop()` in the service (ask to quit, close its input, kill after three seconds if it is still there) and a last-resort kill when the Node process exits, is why no orphan PowerShell is left behind. Tests kill the service the hard way and check.

### Clipboard

Every `clipboardIntervalMs` (250 ms by default) the helper asks Windows for the clipboard's sequence number (`GetClipboardSequenceNumber`), which Windows increases on every change. If it is the same as at the last complete look, nothing was copied and the clipboard is not opened at all; this is what the helper does almost all of the time. Otherwise it asks Windows for the clipboard's data object and its list of format names. Then, in this order:

1. If the format `ExcludeClipboardContentFromMonitorProcessing` is present, or `CanIncludeInClipboardHistory` or `CanUploadToCloudClipboard` is present with the value 0 (or cannot be read), the content is **private**: the text is not read. One exception: if `ClipboardHistoryItemId` is present, the "exclude" format alone does not count. Windows adds both when the person picks an entry from clipboard history (Win+V); such an entry was allowed into the history when it was first copied, so it is not private, and skipping it would let a removed command come back unseen.
2. Otherwise, if there is text, it is read and a salted SHA-256 of it is compared with the previous one. Only that fingerprint is kept between looks, never the text.
3. If the fingerprint changed, one event goes to the service: format names, the two markers, and the text as base64 (cut at 400,000 characters, with a flag).

Text the helper wrote itself (the replacement warning, a restore) updates the fingerprint so that it is not reported back as a new copy.

Replacing text takes a condition: "only if the clipboard still holds what you reported as event number *n*". If the person has copied something else meanwhile, the helper leaves it alone.

If another program holds the clipboard open, Windows refuses every read (after retrying for about a second). The helper counts these failures and waits a second before the next look. Every five seconds the service asks the helper for its counters; when the count has grown on two checks in a row it prints "The clipboard cannot be read right now... copied commands are NOT checked", records `clipboard-busy` in the operational log and sets `clipboardReadable: false` in the status file, and reports the recovery the same way. A guard that cannot see must not look as if all were well.

The sequence number is not exposed by any public .NET Framework class, so the helper declares that one Windows function itself: `Add-Type` with the constant text `[DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();`, compiled in memory the first time the clipboard is watched (about a second, once). Nothing from outside goes into that text, the script is hash-pinned as a whole, and a test checks that this is the only compiled code in it. Where it cannot be compiled (for example under an application control policy that puts PowerShell in a restricted mode, which the service refuses anyway), or Windows answers 0, the helper falls back to reading the clipboard on every look, as version 0.1.0 did, and then looks less often (up to every two seconds) while a very large text sits on the clipboard. Measured cost, clipboard left alone: about 4 to 9 ms of CPU per second instead of 7 to 20 ms (see [PERFORMANCE.md](PERFORMANCE.md)).

### Processes

Every `browserIntervalMs` (3 s by default) the helper takes the list of process ids and names from .NET (about 8 ms). Ids of watched browsers that were not there last time are looked up in WMI (`Win32_Process`: parent id, executable path, command line, start time), together with up to three ancestors of any process whose parent is not itself a browser process. WMI needs 0.1 to 0.3 s per query, so the lookup runs in a second PowerShell runspace and the clipboard loop is never held up. One query at a time; new ids wait for the next one.

The helper does not judge anything. It sends every new browser process to the service, which decides what is a browser and what is one of its helper processes.

### Notifications

A Windows toast needs an application identity. For a program without an installer that is one per-user registry key (`HKCU\Software\Classes\AppUserModelId\SafetyCatch.Desktop`) holding the display name; the helper creates it at the first alert. The toast is built with the XML document API, text added as text nodes, so nothing in a message can be read as markup. It uses the "urgent" scenario where Windows supports it and falls back to an ordinary toast.

If Windows reports that notifications are disabled for the app or the account, or the toast call fails, the helper opens a small window that stays on top instead (also available on request with `notify window` or `both`). The window has a heading, the explanation in a read-only text box (so a screen reader can read it and the keyboard focus lands there), and one button. The button is not a default button: Enter and Space pressed by reflex do not dismiss the warning; Esc, Tab-then-Enter or a click do.

One thing cannot be detected without native code: Do Not Disturb, which hides banners while reporting the app as enabled. In the default mode the clipboard has been replaced anyway.

## The protocol

One JSON object per line, UTF-8. Free text travels as base64 of UTF-8.

| Direction | Message | Purpose |
|---|---|---|
| helper → service | `{"ev":"hello","proto":1,"pid":…,"ps":"5.1…","sta":true,"mode":"FullLanguage"}` | Ready. The service refuses a different protocol number, a multi-threaded apartment or a restricted language mode. |
| helper → service | `{"ev":"clip","kind":"text"\|"private","n":…,"formats":[…],"hist":0\|1\|null,"cloud":0\|1\|null,"text":"<b64>"\|null,"chars":…,"truncated":…}` | The clipboard changed. `private` never carries text; the service rejects a message that claims otherwise. |
| helper → service | `{"ev":"procs","items":[{"pid","ppid","name","path","cmd","created","anc":[…]}]}` | New browser processes with ancestors. |
| helper → service | `{"ev":"error","code":"bad-json"}` | The helper could not use a request line. |
| service → helper | `{"id":…,"op":"ping"}` | Health and counters (up time, CPU, memory, error counts). |
| service → helper | `{"id":…,"op":"watch","clip":…,"clipMs":…,"procs":…,"procMs":…,"names":[…]}` | What to watch. Sent again after every restart. |
| service → helper | `read-clip`, `set-clip {text, private, ifN}`, `clear-clip` | One-shot read; conditional replace; empty (smoke run only). |
| service → helper | `notify {appId, appName, tag, style, title, body, more, long, close, rtl}` | Show an alert. Reply says whether a toast was shown and whether a window was opened. |
| service → helper | `appid {action}`, `startup {action,…}`, `close-windows`, `quit` | Notification identity, Startup shortcut, housekeeping. |

Replies are `{"id":…,"ok":true,…}` or `{"id":…,"ok":false,"err":"<code>","type":"<exception type>"}`. Never an exception message.

`protocol.ts` validates every line before anything else sees it: JSON object, known shape, integer ranges, strict base64, length caps (a line may be at most 4 MB). Unknown event kinds are ignored; malformed lines are counted and dropped. The line splitter survives chunks cut anywhere, including inside a character, and drops a runaway line instead of buffering it.

## Lifecycle of the helper (`helper-client.ts`)

```
stopped ──start──▶ starting ──hello ok──▶ running ──exit──▶ waiting ──delay──▶ starting …
                      │ file check fails, wrong protocol,        ▲
                      ▼ restricted PowerShell                    │ 1 s, 2 s, 4 s … 60 s; back to 1 s after a minute of health
                   blocked ──── look again after 60 s ───────────┘
any state ──stop──▶ stopping ──(quit, close input, kill after 3 s)──▶ stopped
```

- Before **every** start the SHA-256 of `safetycatch-helper.ps1` is compared with the value compiled into the program. A mismatch means "blocked": nothing is started.
- No `hello` within 30 s, or no answer to a ping (every 15 s, 10 s allowed): the helper is killed and restarted.
- Waiting requests are failed the moment the helper exits, so nothing hangs.
- The process, the timers and the clock are injected; the whole state machine is tested with a pretend process and pretend time, and again on Windows with the real one.

## The clipboard guard, step by step (`clipboard-guard.ts`)

For every clipboard event, in order:

1. Mode `off`: stop.
2. Private (by the helper's word *or* by the service's own check of the markers): count it, stop.
3. No text: stop.
4. **Pre-filter** (`prefilter.ts`): is there any sign of a command? Program and shell words (after removing carets, backticks, empty quotes, invisible and full-width characters), network-share paths and program-launching link types, obfuscation markers, script file names, fake-verification wording, shell operators, option-like words, long encoded blocks, padding. A single unbroken token (a password, a name, a plain link) and ordinary sentences are **dropped here** and never analysed. The test suite runs every positive example of every engine command rule and the engine's corpus through the pre-filter and fails if one rated high or critical is dropped.
5. **Analysis**: long runs of blanks and empty lines are shortened (padding must not push a command out of the analysed part), the text is cut into overlapping pieces of at most 100,000 characters, each goes to the engine's `analyzeCommand`, and the most serious result counts. Three corrections on top of the engine:
   - a pasted `safetycatch-desktop` command that would stop or weaken the guard counts as high (`desktop.self-protect`);
   - if the only serious findings are about links (`url.*`), the text is a risky link, not a command: not acted on;
   - if the only command finding is fake-verification wording and nothing else in the text is command-like, it is a sentence: not acted on.
6. Below high: done ("could not check" is reported if the engine said its analysis was incomplete; never "safe").
7. High or critical:
   - `neutralize`: ask the helper to replace the text with the one-line warning, marked private so that clipboard history and other watchers skip it, on the condition that the clipboard still holds this text. Keep the removed text in memory for `restoreMinutes`.
   - `warn`: leave the clipboard alone, keep nothing.
   - Then notify, then log. Replacing comes first because it is the part that races the person's fingers.
   - The same text again within 30 seconds is replaced again but not announced or logged again.

The replacement sentence is chosen so that it does nothing wherever it is pasted: letters, digits, spaces, full stops and commas only, one line, and its first word is not a program. A test checks this for every language, and at run time a catalog entry that fails the check falls back to English.

## The browser watch (`launch-score.ts`)

For each new process named like a watched browser, the service splits the command line the way Windows does, reads the switches the way the browser does (Chromium on Windows accepts `--x`, `-x` and `/x` in any letter case; with repeated switches every occurrence is kept and the most serious one counts), and discards the browser's own helper processes (`--type=renderer` and the like; an empty `--type` is not a helper).

**1. Signals.** Remote control: `--remote-debugging-port`, `--remote-debugging-pipe`, Firefox `-marionette`, `-start-debugger-server`. Others: `--headless`, `--load-extension`, `--silent-debugger-extension-api`, a debugging address that is not this computer, a window placed far off screen, `--remote-allow-origins`, `--enable-automation`. A launch without remote control, headless or extension loading is not looked at further.

**2. Profile: whose sign-ins are reachable?**

| Kind | Meaning |
|---|---|
| `real` | No folder given, or the folder is a browser's real profile location (compared after resolving links and 8.3 short names) |
| `copy-suspected` | Another folder that was created less than 15 minutes before the launch and already holds a cookie file of 64 KB or more (256 KB or a saved-logins file for Firefox): probably a copy of a real profile |
| `separate` | Another folder outside the temporary folders |
| `temp` | A temporary folder or a folder name that test tools generate |
| `test-default` | The default profile of a browser build that a test tool downloaded (Playwright, Puppeteer, Chrome for Testing) |

Only folders on local drives are looked at, and only sizes and dates.

**3. Launcher: who started it?** The nearest ancestor decides, except that shells which only pass a command along (`cmd /c …`, `powershell -File …`) are looked through.

| Class | Examples |
|---|---|
| trusted | web drivers, IDEs, a script runtime whose command line names a test tool, installed software under Program Files |
| person | an interactive prompt, a terminal window, the desktop (a shortcut or the Run box) |
| unclear | a script runtime running something unknown, an unknown program, the browser itself, a launcher that has exited |
| hostile | a program in Temp, Downloads, Public, the recycle bin or the browser cache; script hosts and Windows tools attackers start things with; a scheduled task; a shell whose own command line the engine rates high |

**4. The table** (remote control on):

| Profile \ launcher | trusted | person | unclear | hostile |
|---|---|---|---|---|
| `real` | high | high | high | critical |
| `copy-suspected` | medium | high | high | critical |
| `separate`, `temp` | low | low | medium | high |
| `test-default` (and test builds on separate or temporary folders) | low | low | low | medium |

A debugging port reachable from other computers raises the result one step. Without remote control: headless on a profile with sign-ins gives low / medium / medium / high; extension loading on such a profile low / low / medium / high (one step more with the silent-debugger switch); anything else is not reported unless the launcher is hostile (medium).

Medium and above is logged; high and critical also notify (once per browser per 30 seconds). Low is silent: that is where developers live.

The real profile is high even with a trusted launcher on purpose. A launcher's name proves little, remote control of the profile that holds a person's sign-ins is the theft technique itself, and since Chrome 136 ordinary development no longer works that way.

## Files and the command line

`store.ts` owns `%APPDATA%\SafetyCatch\desktop\`. Writes are atomic (temporary file, then rename); logs are capped and roll over once; every file is parsed as untrusted input.

The command line never talks to the helper of a running guard. `status` and `log` read files. `config set` writes the settings file, which the running guard notices within five seconds. `stop` and `restore` leave a small request file that the guard picks up within a second and answers with another file; requests older than 30 seconds are thrown away.

Only one guard runs per user: a lock file plus the heartbeat in the status file (rewritten every five seconds) decide whether another one is alive.

## Performance (measured, one 8-core Windows 11 machine)

| | Result |
|---|---|
| Copy to replaced clipboard | 0.29 to 0.34 s in the smoke run (poll interval 250 ms) |
| Engine analysis of a typical command | under 1 ms |
| Helper, clipboard watch only, clipboard left alone | 0.4 to 0.9 % of one core with the sequence number (0.7 to 2 % when the clipboard was read on every look, as in 0.1.0); see [PERFORMANCE.md](PERFORMANCE.md) |
| Helper, clipboard and browser watch, while other programs kept starting browsers | about 1.3 % of one core |
| Service (Node) | about 0.15 % of one core |
| Memory (private) | Node about 60 MB, PowerShell 70 to 85 MB |
| Helper start | 0.5 s warm, 3 to 4 s cold |

## Porting

`PlatformAdapter` in `src/platform/adapter.ts` is the whole surface: start, watch, read and replace clipboard text, notify, health, the sign-in launcher, stop. `src/core/` knows nothing about Windows except path shapes in `browsers.ts`, which already include the macOS and Linux profile locations. See ROADMAP for the planned macOS and Linux adapters.
