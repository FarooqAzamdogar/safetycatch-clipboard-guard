# SafetyCatch Desktop

A small background guard for your Windows PC. It protects against two tricks that install password-stealing malware or copy your sign-ins:

1. **Paste-and-run attacks ("ClickFix", "FileFix").** A web page, email or chat secretly puts a command on your clipboard and tells you to "press Win+R, then Ctrl+V, then Enter" to "prove you are human" or "fix a problem". SafetyCatch Desktop sees the command arrive on the clipboard, **replaces it with a harmless one-line warning**, and tells you in plain words not to paste it.
2. **Browser cookie-theft launches.** Malware can restart your browser in a hidden remote-control mode and copy the cookies that keep you signed in. SafetyCatch Desktop notices such a launch and warns you: *"Your browser was started in a remote-control mode that malware uses to copy your logins."*

Everything happens on your computer. Nothing is uploaded. There is no account and no telemetry.

- **Who it is for:** ordinary Windows users, and the people who look after their computers.
- **Status:** 0.1.0, first version. Windows 10 and 11. Part of the [SafetyCatch](../README.md) suite; detection of dangerous commands comes from [safetycatch-engine](../safetycatch-engine/).
- **What it is not:** an antivirus. It guards two specific moments. Keep Microsoft Defender (or your antivirus) on.

## Install and run

You need [Node.js](https://nodejs.org/) 22.18 or newer. Windows PowerShell 5.1 is already part of Windows. No administrator rights are needed and no program is built or installed on your machine. (The helper only has Windows PowerShell compile, in memory, a one-line declaration of the Windows function that counts clipboard changes; see [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md).)

```powershell
# in the SafetyCatch folder, once
cd safetycatch-engine;  pnpm install --frozen-lockfile;  pnpm run build;  cd ..
cd safetycatch-clipboard-guard; pnpm install --frozen-lockfile;  pnpm run build

# run the guard in this window (Ctrl+C stops it)
node dist\safetycatch-desktop.mjs start
```

You will see a line such as `SafetyCatch Desktop 0.1.0 is running. Clipboard guard: remove dangerous commands and warn. Browser watch: on.` Leave the window open, or let it start by itself when you sign in (next section).

The examples below write `safetycatch-desktop` for short; until the package is installed globally that means `node dist\safetycatch-desktop.mjs`.

### Start it when you sign in

```powershell
safetycatch-desktop install-startup      # adds one shortcut to your Startup folder
safetycatch-desktop uninstall-startup    # removes it again
```

This is the only command that makes the guard start by itself, and it only does so when you run it. It creates a single shortcut, `SafetyCatch Desktop.lnk`, in your personal Startup folder (you can see and disable it under Task Manager > Startup apps). The guard then starts hidden at sign-in; a console window may flash for a moment. Check on it with `safetycatch-desktop status`, stop it with `safetycatch-desktop stop`. If you prefer a visible, minimised window that you can simply close, use `safetycatch-desktop install-startup --visible`.

### Commands

| Command | What it does |
|---|---|
| `safetycatch-desktop start` | Runs the guard in this window and prints a line for every alert. Ctrl+C stops it. |
| `safetycatch-desktop stop` | Asks a running guard to stop. Asks you to type a code first (see "Escape hatches"). |
| `safetycatch-desktop status` | Is it running, since when, how many copies it saw, when the last alert was. `--json` for scripts. |
| `safetycatch-desktop check-clipboard` | Checks what is on the clipboard right now and explains the result. Changes nothing. Exit code 0 = no warning signs or low, 1 = medium, 2 = high or critical. |
| `safetycatch-desktop log [-n 20]` | Recent alerts: time, level, rule names. Never any clipboard text. |
| `safetycatch-desktop config get [name]` / `config set <name> <value>` | Show or change settings (table below). |
| `safetycatch-desktop restore` | Puts the last removed text back on the clipboard, after a typed confirmation. |
| `safetycatch-desktop install-startup` / `uninstall-startup` | Start at sign-in, or stop doing so. |
| `safetycatch-desktop cleanup [--data]` | Removes what the program added to Windows (below); with `--data` also its settings and logs. |

Add `--lang es` (or `fr`, `pt`, `ar`, `hi`, `ur`, `id`) to any command for another language.

### Settings

| Name | Values | Default | Meaning |
|---|---|---|---|
| `mode` | `neutralize`, `warn`, `off` | `neutralize` | What to do with a dangerous command on the clipboard: replace it and warn, warn only, or do not look at the clipboard at all. |
| `browserWatch` | `on`, `off` | `on` | Watch for browsers started in remote-control mode. |
| `notify` | `toast`, `window`, `both` | `toast` | How alerts appear: a Windows notification, a window that stays on top, or both. |
| `language` | `auto`, `en`, `es`, `fr`, `pt`, `ar`, `hi`, `ur`, `id` | `auto` | Language of alerts and messages. |
| `clipboardIntervalMs` | 100 to 2000 | 250 | How often the clipboard is looked at. |
| `browserIntervalMs` | 1000 to 60000 | 3000 | How often the list of browser processes is looked at. |
| `restoreMinutes` | 1 to 60 | 10 | How long a removed text can still be restored. |

**Why "replace" is the default.** The whole attack takes a few seconds: the page copies the command and immediately asks you to paste it. A notification can be missed, covered by a full-screen window, or silenced by Do Not Disturb. A replaced clipboard cannot be missed: whatever you paste is the sentence "WARNING from SafetyCatch. A dangerous command was removed from your clipboard...", which does nothing in Run, PowerShell or a terminal. The cost of a false alarm is small and reversible (`safetycatch-desktop restore`). People who copy risky one-liners on purpose every day can switch to `warn`.

## What you see when something happens

- **A dangerous command was copied** (default mode): a Windows notification "Do not paste! Dangerous command found" from *SafetyCatch*, and your clipboard now holds the one-line warning. If you paste, you paste the warning.
- **A browser was started in remote-control mode**: a notification naming the browser, saying whether it was opened on your real profile, and what to do if it was not you (close the browser, scan for viruses, sign out everywhere, change passwords from another device).
- If Windows notifications are turned off for SafetyCatch, a small window that stays on top is shown instead. Enter and Space do not close it by accident; the button or Esc does.

## Escape hatches (on purpose, with friction)

Sometimes the "dangerous command" is one you copied yourself, for example a developer installing a tool.

- `safetycatch-desktop restore` puts the removed text back. It first explains why the text was removed and asks you to **type a four-digit code that is generated at that moment**. A pasted block of commands cannot know the code, and without a real terminal there is nothing to type into, so a web page cannot talk a script into restoring its own payload.
- The same typed code is required for `safetycatch-desktop stop`, `config set mode warn`, `config set mode off` and `config set browserWatch off`.
- A pasted command that would do one of these things (for example a page telling you to paste `safetycatch-desktop config set mode off`) is itself treated as a dangerous command. **Type these commands; do not paste them.**

## Privacy

The clipboard holds passwords, private messages and bank details. The program is built around that fact.

**What is read**

- The **text** on the clipboard, when it changes. Nothing else: not images, not files.
- Content that an app marked as private is **not read at all**. Password managers and browsers' password tools do this with the Windows clipboard formats `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0 and `CanUploadToCloudClipboard` = 0. The helper checks for them before it touches the text. (One exception that is not private content: an entry you pick from Windows clipboard history with Win+V carries the first marker too, added by Windows itself. Those entries are checked, otherwise a removed command could be fetched back from the history unseen.)
- For the browser watch: the list of running browser processes with their command lines, and the program that started each browser. For a profile folder named on such a command line: whether it exists, when it was created and how large its cookie file is (sizes and dates only; no file is opened).

**What happens to it**

- Clipboard text that does not look like a command (a name, a password, a link, a sentence) is dropped immediately by a cheap pre-filter and never analysed.
- Command-like text is analysed in memory by the engine.
- **Clipboard text is never written to disk, never logged, never put into a notification and never sent anywhere.** The alert log contains the time, the level and rule names such as `cmd.combo.lure`. The log format has no field that could hold text.
- Only when a dangerous command was replaced is its text kept, in memory, for `restoreMinutes`, so that you can restore it. It is forgotten after that time and when the guard stops.
- Browser command lines and paths are looked at in memory only. The log gets the browser's name, its process number and the file name of the program that started it.

**What is stored on disk** (all under `%APPDATA%\SafetyCatch\desktop\`, per user):

| File | Content |
|---|---|
| `config.json` | Your settings. |
| `alerts.log` (+ `.1`) | One line per alert: time, kind, level, rule names, what was done. At most about 1 MB in total. |
| `service.log` (+ `.1`) | Start, stop and helper restarts, as fixed words. |
| `status.json`, `service.lock`, `control\` | Whether the guard is running, its counters, and requests from the command line (`stop`, `restore`). |

**What it changes on your PC**

| Change | When | How to undo |
|---|---|---|
| The folder above | when it first runs | `safetycatch-desktop cleanup --data` |
| One per-user registry key, `HKCU\Software\Classes\AppUserModelId\SafetyCatch.Desktop`, holding the name Windows shows on notifications | at the first alert | `safetycatch-desktop cleanup` |
| Windows' own entry for SafetyCatch under Settings > System > Notifications | after the first notification | `safetycatch-desktop cleanup` asks Windows to drop it; Windows may keep its entry |
| The Startup shortcut | only when you run `install-startup` | `safetycatch-desktop uninstall-startup` |

Nothing needs administrator rights; nothing is installed for other users.

## Network use

**None.** The program makes no network requests, resolves no names and sends no telemetry. Neither does the helper. The engine's lists are bundled. (A test in the suite fails if the helper script ever contains a networking command.)

## Limitations

Please read these. A guard that overstates what it does is dangerous.

**The clipboard guard**

- **It reads clipboard text only.** It cannot stop anyone from *typing* a command by hand, from being talked through it on the phone, or from downloading and running a file.
- **It is a race.** The clipboard is looked at four times a second, so a command is usually replaced within about 0.3 seconds of being copied (measured: 0.29 to 0.34 s on the development machine). Someone who pastes faster than that, or a program that pastes for you, wins the race. You still get the warning.
- **Clipboard history (Win+V).** If Windows clipboard history is on, the dangerous command stays in the history after the clipboard itself was cleaned. Picking it from the Win+V list pastes it at once; the guard notices and warns right afterwards, but it cannot prevent that paste. Removing the entry from the history is on the roadmap.
- **It only knows what the engine knows.** Detection is by rules, not by running the command. New disguises, long multi-step scripts, and commands in languages the engine has no rules for (Python or Node one-liners that download and run code) can be missed. A plain link on its own is not treated as a command.
- **Very long text.** Only the first 400,000 characters of clipboard text are checked.
- **"I am not a robot" wording alone is not an alert.** The engine rates that wording as high wherever it appears; the desktop guard only acts when there is also something command-like in the text, so that copying a sentence from an article is not a false alarm.
- **False alarms happen.** A legitimate one-liner that downloads and runs a script looks exactly like an attack unless it comes from a project the engine knows. Use `restore`, or `warn` mode.
- **Polling.** Looking at the clipboard four times a second very occasionally collides with another program opening the clipboard at the same instant. Well-behaved programs retry.
- **A clipboard held by another program cannot be read by anyone.** If some program keeps the clipboard open (this happened on the development machine), the guard cannot see what is copied. It does not pretend otherwise: after about ten seconds the guard's window and `safetycatch-desktop status` say "The clipboard cannot be read right now... copied commands are NOT checked", and say so again when it works again.
- **Rich content is not restored.** `restore` gives the text back as plain text.

**The browser watch is a tripwire, not prevention**

- It tells you *after* a browser was started in remote-control mode. It does not block the launch, and it cannot tell whether anything was copied.
- The process list is looked at every three seconds. A launch that is over in less time can be missed entirely.
- **Recent Chrome (136 and later) ignores the remote-debugging switches on the default profile**, so thieves now copy the profile to another folder first. The guard tries to notice that (a folder created minutes ago that already holds a sizeable cookie file), but a copy made earlier, or with its dates preserved, looks like any developer's test profile.
- **Stealers have other techniques** that involve no browser launch at all: reading the browser's memory, attaching a debugger, abusing the browser's own elevation service, reading Firefox's files directly. None of these are seen here. Watching which program opens the cookie files needs a signed system service (roadmap).
- The verdict depends on the names and locations of programs, which the launching program controls. A thief who studies the rules can stay under them. Developers who automate their real profile will get alerts; `config set browserWatch off` stops them.
- Only processes named `chrome.exe`, `msedge.exe`, `brave.exe`, `vivaldi.exe`, `opera.exe` and `firefox.exe` are watched. A renamed copy of a browser is not.

**The program itself**

- **Windows only for now.** On macOS and Linux only `status`, `log` and `config` work; nothing is watched. Adapters for them are on the roadmap. (macOS 26.4 and later warns about pasted Terminal commands by itself.)
- **It runs as you, not as a protected service.** Malware that is already running as you can stop it, change its files or its settings. It is a guard for the moment *before* malware runs.
- **Unsigned.** The helper is a PowerShell script started with `-ExecutionPolicy Bypass`, checked against a hash built into the program. Organisations that only allow signed scripts will block it. A natively signed service is the plan for version 2.
- **Do Not Disturb** hides notification banners. The clipboard is still replaced; set `notify` to `both` or `window` if you want an alert you cannot miss.
- **Languages.** Alerts and prompts are translated by machine into Spanish, French, Portuguese, Arabic, Hindi, Urdu and Indonesian and still need review by native speakers. Other command-line text is English.
- **Cost.** Two background processes: Node (about 60 MB, 0.15 % of one processor core) and PowerShell (about 80 MB private memory; with the clipboard left alone 0.4 to 0.9 % of one core, more while many browser processes start). Measured on one 8-core laptop; see [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## How it works, briefly

A Node.js service makes every decision. A small PowerShell script (`helper/safetycatch-helper.ps1`) is the only part that touches Windows: it watches the clipboard and the process list, and shows notifications. They talk over the helper's standard input and output, one JSON object per line. The helper contains no compiled code apart from a one-line declaration of the Windows function that counts clipboard changes, is verified by SHA-256 before every start, is restarted with a growing delay if it stops, and exits by itself when the service is gone. See [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md).

## Development

```powershell
pnpm run check      # typecheck + tests + build; must pass before a change is merged
pnpm test           # 300+ tests; on Windows a few start the real helper (idle, no clipboard access)
pnpm run smoke      # Windows only: real clipboard, real notification; saves and restores your clipboard text
pnpm run pin-helper # after editing helper/*.ps1: update the pinned hashes
```

The smoke run refuses to start unless called through `pnpm run smoke`, and stops without changing anything if your clipboard holds something it could not put back (private content, an image, files) or cannot be read. It puts your clipboard text back at the end, but its harmless test texts stay in Windows clipboard history (Win+V) if that is switched on. Manual checks are described in [docs/MANUAL_TEST.md](docs/MANUAL_TEST.md).

## Dependencies

| Package | Version | License | Why |
|---|---|---|---|
| [safetycatch-engine](../safetycatch-engine/) | 0.1.1 (`link:../safetycatch-engine`) | Apache-2.0, rules CC-BY-4.0 | Analyses clipboard text as a possible paste-and-run command and provides the translated rule titles. Pure TypeScript, no network. Bundled into the program file in `dist/` together with its one dependency, `tldts` 7.6.0 (MIT; Public Suffix List data, MPL-2.0). |

No other runtime dependency and no native add-on. Development only: `typescript` 7.0.2, `esbuild` 0.28.2, `@types/node` 24.19.4. `pnpm audit --prod`: 0 vulnerabilities (2026-11-26). Windows components used at run time: Windows PowerShell 5.1, the .NET Framework and the Windows notification API, all part of Windows.

## License

Apache-2.0 (see [LICENSE](LICENSE)); third-party notices in [NOTICE](NOTICE). Copyright 2026 The SafetyCatch Authors.

See also: [THREAT_MODEL.md](THREAT_MODEL.md), [ROADMAP.md](ROADMAP.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md).
