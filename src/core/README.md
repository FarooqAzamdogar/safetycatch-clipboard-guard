# src/core: decision logic and rule data

Everything in this folder is pure: no file, clipboard, process or network access. What the code needs from the outside world is passed in, which is why it runs and is tested on every platform.

| File | What it decides |
|---|---|
| `prefilter.ts` | Does this clipboard text look like a command at all? (word lists and patterns) |
| `clipboard-policy.ts` | Is this content private? How is long text cut up? Would this command weaken the guard? |
| `clipboard-guard.ts` | The clipboard guard: modes, replace, notify, restore |
| `cmdline.ts`, `browsers.ts` | Reading browser command lines; browser families, profile folders, risky and trusted program locations |
| `launch-score.ts` | The browser-launch verdict: signals, profile, launcher, and the scoring tables |
| `browser-watcher.ts` | The launch watcher: once per launch, log, notify, rate limits |
| `alert-text.ts`, `alert-log.ts` | The words of an alert; the shape of a log record |
| `backoff.ts` | Restart delays for the helper |

## Licence of the rule data

The code is Apache-2.0 like the rest of the project. The rule-like data we author here (the pre-filter word lists and patterns, the browser and profile-folder tables, the launcher classes and the scoring tables in `launch-score.ts`) is additionally available under the Creative Commons Attribution 4.0 International licence (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/, so that other protective tools can reuse it. Attribution: "SafetyCatch Desktop, The SafetyCatch Authors".

Detection of dangerous commands themselves comes from `safetycatch-engine`, whose rules are CC BY 4.0 as well.
