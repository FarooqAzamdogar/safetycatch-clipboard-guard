# Performance

The guard is two long-lived background processes: the Node service and the PowerShell helper. What matters most on an old PC is what the helper costs while nothing happens, because it runs all day.

Measured on 2026-11-26/27 on the development laptop: Intel Core i5-8365U (4 cores, 8 threads), Windows 11 (build 26300, Smart App Control on), Node 24.14.0, Windows PowerShell 5.1. Other build and benchmark jobs ran on the same PC at the same time, so single numbers drift; variants were run alternately.

## Helper, clipboard left alone

Method: start `helper/safetycatch-helper.ps1` exactly as the service does (`-NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File`), send `watch` with clipboard watching on (250 ms, the default) and the browser watch off, wait 8 s, then read the helper's own CPU time (`ping`) at the start and end of a 20-30 s window in which nobody copies anything. Private memory comes from `ping`, working set from `Get-Process`. "Before" is the 0.1.0 helper, which opened the clipboard, read its text and hashed it on every look; "after" reads `GetClipboardSequenceNumber` and opens the clipboard only when that number changed.

| Run | Before: CPU per second | After: CPU per second |
|---|---|---|
| 1 (busy PC) | 15.6 ms | 8.9 ms |
| 2 (busy PC) | 19.5 ms | 7.8 ms |
| 3 (busy PC) | 20.3 ms | 3.9 ms |
| 4 (quiet PC) | 12.5 ms | 8.5 ms |
| 5 (quiet PC) | 15.6 ms | 6.3 ms |

- CPU: about 1.2-2.0 % of one core before, 0.4-0.9 % after (roughly half to a fifth). What remains is the PowerShell loop itself waking four times a second. The "before" cost grows with the size of the text on the clipboard (it is re-read and hashed every 250 ms); the "after" cost does not.
- Memory: private 74-82 MB before, 76-84 MB after; working set 92-100 MB before, 94-103 MB after. Compiling the one-line declaration loads part of the .NET compiler support, which costs about 2-3 MB; the difference is within the run-to-run spread.
- The declaration is compiled once, when the clipboard is first watched (about 0.4 s in a warm PowerShell session, about 1 s in a fresh helper).
- Copy-to-replace time in the smoke run: 334 ms for the first test command (same as 0.1.0's 0.29-0.34 s).

## Start-up of the command (compile cache)

`dist/safetycatch-desktop.mjs` is now a small launcher that turns on Node's compile cache and then loads the program file. Wall time of a whole `safetycatch-desktop status` and `--version` process (settings folder pointed at a scratch folder), median of 20 alternating runs after 2 warm-up runs, busy PC:

| Command | Before (one bundle) | After (launcher + cache) |
|---|---|---|
| `status` | 301 ms | 270 ms |
| `--version` | 331 ms | 292 ms |

About 30-40 ms (10 %) per start. The service itself starts once per sign-in, so this mostly helps `status`, `alerts` and the other commands.

## Size

| | Before | After |
|---|---|---|
| `dist/` program | 883,292 B (one file) | 376 B launcher + 878,902 B program file |

## Reproduce

Scripts used are small Node programs: one spawns the helper and sends `watch` and `ping` lines over standard input, one times `child_process.spawnSync` runs of the built command with `process.hrtime.bigint()`. Neither changes the clipboard.
