# Manual test plan (Windows)

The automated tests cover the decision logic and the helper's lifecycle. The checks below are the ones a person has to do at a real desktop, because they involve what you see on screen. They take about 20 minutes. None of them needs a real attack: the test text is harmless (it prints "ok").

Record for each run: Windows version and build, Node version, whether Smart App Control or another application-control policy is on, your antivirus, and anything that differed from "Expected".

## 0. Preparation

```powershell
cd safetycatch-engine;  pnpm install --frozen-lockfile; pnpm run build; cd ..
cd safetycatch-clipboard-guard; pnpm install --frozen-lockfile; pnpm run check
```

Use a separate data folder so that the tests do not mix with a guard you already use:

```powershell
$env:SAFETYCATCH_DESKTOP_HOME = "$env:TEMP\ag-manual-test"
function ag { node dist\safetycatch-desktop.mjs @args }
```

Open **two** PowerShell windows with those two lines: window A runs the guard, window B gives commands.

## 1. Automated smoke run

Copy a short piece of ordinary text first (the run puts it back at the end), then:

```powershell
pnpm run smoke
```

Expected: a line `PASS` for every check, two notifications from "SafetyCatch (smoke test)" that disappear again, `… of … checks passed`, exit code 0, and your copied text back on the clipboard (as plain text).

If your clipboard holds an image, files, or something a password manager copied, or if another program is holding the clipboard open, the run says so and stops without changing anything (exit code 3). That is correct behaviour.

One thing the run cannot undo: if Windows clipboard history is on, its test texts stay in the history (Win+V). They are harmless (a marker, a command that prints "ok", and a look-alike command pointing at a domain that cannot exist); delete them there if you like.

## 2. Start, status, stop

| Step | Expected |
|---|---|
| A: `ag start` | `[time] SafetyCatch Desktop 0.1.0 is running. Clipboard guard: remove dangerous commands and warn. Browser watch: on.` then `Press Ctrl+C to stop.` |
| B: `ag status` | "is running (process …)", "Windows helper: running (restarts: 0)", counters |
| B: `ag start` | Refused: "already running (process …)" |
| Task Manager > Details | One `node.exe` and one `powershell.exe` child of it |

## 3. The clipboard guard

Type (do not paste) this line into Notepad, select it and press Ctrl+C:

```
cmd /c echo ok # I am not a robot - reCAPTCHA Verification ID: 123456
```

| Step | Expected |
|---|---|
| Within a second of copying | A notification "Do not paste! Dangerous command found" from *SafetyCatch*, telling you not to paste into Run, PowerShell or Terminal |
| Window A | `BLOCKED a dangerous command on the clipboard (high). … Rules: cmd.fake-verification-text` |
| Paste into Notepad | `WARNING from SafetyCatch. A dangerous command was removed from your clipboard. …` (one line) |
| Press Win+R, paste, Enter | Windows says it cannot find "WARNING". Nothing runs. |
| Paste into a PowerShell window, Enter | An error that `WARNING` is not recognised. Nothing runs. |
| B: `ag log` | One line: time, `clipboard`, `High risk`, `removed`, the rule name. **No part of the text you copied.** |
| Open `%SAFETYCATCH_DESKTOP_HOME%\alerts.log` and `status.json` in Notepad | Rule names, times and numbers only |
| Copy the same line again within 30 s | Replaced again, **no** second notification |

Now the things that must **not** trigger:

| Copy this | Expected |
|---|---|
| A word, a sentence, an email address, a web link | Nothing happens. `ag status`: "text copies seen" and "not command-like" go up by one each |
| `ls -la \| grep txt` | Nothing happens ("checked" goes up) |
| The sentence `The article said "I am not a robot" boxes are easy to fake.` | Nothing happens |
| A password from your password manager (use a test entry) | Nothing happens; "skipped as private" goes up. If it does not go up, your password manager does not mark its copies as private: please tell us which one |

## 4. Restore, with friction

| Step | Expected |
|---|---|
| Copy the test line from step 3 again, wait for the alert | |
| B: `ag restore` | Explains why the text was removed, shows the rule names, then asks you to type a four-digit code |
| Type something else | "Cancelled. Nothing was changed." |
| B: `ag restore`, type the code | "The text is back on your clipboard." Paste into Notepad: the test line. It is not removed again. |
| B: `ag restore` once more | "There is no blocked text to restore" |
| B: `"1234" \| node dist\safetycatch-desktop.mjs restore` (after another blocked copy) | Refused: it needs a real terminal |
| Type the line `safetycatch-desktop config set mode off` into Notepad and copy it | Treated as a dangerous command: notification says it would switch off or weaken SafetyCatch |

## 5. Modes

| Step | Expected |
|---|---|
| B: `ag config set mode warn` | Warns that commands will stay on the clipboard, asks for a code. After the code: "Saved". Window A within 5 s: "Settings changed" |
| Copy the test line | Notification says "It is still there"; pasting gives the test line itself |
| B: `ag config set mode off` (with code), copy the test line | Nothing |
| B: `ag config set mode neutralize` | No code needed (this raises protection) |
| B: `ag config set notify both`, copy the test line | Notification **and** a small window that stays on top. Enter and Space do not close it; Esc or the button does |
| Windows Settings > System > Notifications: switch SafetyCatch off; `ag config set notify toast`; copy the test line | The window appears instead of the notification; window A says so once. Switch notifications back on afterwards |
| Turn on Do Not Disturb, copy the test line | No banner (known limitation), but the clipboard is replaced and the notification is in the notification centre |

## 6. Clipboard history (known limitation, check that the warning still comes)

Only if clipboard history is on (Settings > System > Clipboard).

| Step | Expected |
|---|---|
| Copy the test line, wait for the alert | Clipboard replaced as before |
| Click into Notepad, press Win+V | The history shows the **test line** (not our warning: the warning is marked so that it stays out of the history) |
| Click the test line in the list | It is pasted into Notepad at once. A moment later the alert appears again and the clipboard holds the warning again. This is the limitation described in the README. |

## 7. The browser watch

Close all windows of the browser you test with first, otherwise the new command only hands over to the running browser.

| Step | Expected |
|---|---|
| In a PowerShell window: `& "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --remote-debugging-port=9222 --user-data-dir="$env:TEMP\ag-test-profile"` | **Nothing.** This is what a developer does (separate profile, started by hand). `ag log` shows no new line. Close that Edge window and delete the folder |
| Win+R, then type `msedge --remote-debugging-port=9222` and Enter | Notification "Warning: Microsoft Edge was started in remote-control mode" saying it was opened on your real profile. Window A: `Browser alert (high) … Rules: proc.debug-port, ctx.profile-real, ctx.parent-shell`. `ag log` has the line. (Current Chromium browsers ignore the switch on the real profile, so this test exposes nothing. Close the window.) |
| Same with `chrome`, `brave`, `vivaldi`, `opera`, and `firefox -marionette` if installed | Same alert naming that browser |
| If you have Playwright, Puppeteer or Selenium at hand: run any test | Nothing |
| B: `ag config set browserWatch off` (code), repeat the Win+R step | Nothing |

## 8. Resilience and cleanliness

| Step | Expected |
|---|---|
| Task Manager: end the `powershell.exe` child of the guard | Window A: "The Windows helper stopped. Restarting in 1 s (restart number 1)" then "The Windows helper is running." Copying the test line still alerts. `ag status`: restarts 1 |
| End it three times quickly | Delays grow: 1 s, 2 s, 4 s |
| Task Manager: end the guard's `node.exe` | Its `powershell.exe` disappears within a few seconds by itself. `ag status`: "stopped without saying goodbye" |
| A: `ag start` again; A: Ctrl+C | "Stopping…", "Stopped."; no `powershell.exe` left; `ag status`: not running |
| A: `ag start`; B: `ag stop` | Asks for a code; then "has stopped"; window A returns to the prompt |
| Add one space to the end of `dist\helper\safetycatch-helper.ps1`; A: `ag start` | Refused: "The helper script on disk does not match … The guard is NOT running." Undo with `pnpm run build` |

## 9. Start at sign-in

| Step | Expected |
|---|---|
| B: `ag install-startup` | "will start when you sign in", path of `SafetyCatch Desktop.lnk` in your Startup folder. Task Manager > Startup apps lists it |
| Open the shortcut's properties | Target is Windows PowerShell with `-File "…\safetycatch-launch.ps1" -Node "…\node.exe" -Cli "…\safetycatch-desktop.mjs"` |
| Sign out and in (remove `SAFETYCATCH_DESKTOP_HOME` first if you want the normal data folder) | After a few seconds `ag status` says running. At most a brief flash of a console window. If your antivirus removed the shortcut or blocked the hidden start, note its message and try `ag install-startup --visible` |
| B: `ag uninstall-startup` | Shortcut gone |

## 10. Leaving no trace

```powershell
ag stop
ag cleanup --data
Remove-Item Env:\SAFETYCATCH_DESKTOP_HOME
```

Expected: the data folder is gone, `HKCU\Software\Classes\AppUserModelId\SafetyCatch.Desktop` is gone (regedit), no Startup shortcut, no `node.exe` or `powershell.exe` of the guard running. Windows may keep its own "SafetyCatch" entry under Settings > System > Notifications for a while.

## 11. Languages

`ag --lang es status`, `ag --lang ar status`, and with `ag config set language ur` copy the test line: the notification is in that language, and the pasted warning is one line in that language. Native speakers: please tell us what reads wrong (all translations are machine-made and flagged as such).

## Results so far

| Date | Machine | Result |
|---|---|---|
| 2026-11-26 | Windows 11 Pro build 26300, Node 24.14, Smart App Control on, Microsoft Defender | `pnpm run smoke`: 32 of 32 checks passed (19:00). Two earlier attempts stopped correctly without changing anything because the clipboard held an entry re-pasted from clipboard history, which was then still treated as private; that finding led to the `ClipboardHistoryItemId` rule. Later attempts (from 19:10) stopped correctly because another program was holding the clipboard open (`CLIPBRD_E_CANT_OPEN`, also for plain PowerShell); the running guard reported "The clipboard cannot be read right now" as designed. Steps 2 and 8 partly (start, status, refused `stop` without terminal, stop by request, tampered helper refused, helper killed and restarted, service killed and helper gone) through automated tests and a scripted run of the built program. Steps 3 to 7 and 9 to 11 not yet done by a person at the screen; step 9 only against a scratch folder, not the real Startup folder. |
