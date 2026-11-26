# Contributing

Thank you for helping. This program reads the clipboard, so changes are reviewed for privacy and wording as carefully as for correctness.

## Setup

- Node.js 22.18 or newer (TypeScript runs directly with Node's type stripping; 24 recommended).
- The engine must sit next to this folder and be built first:

  ```powershell
  cd ..\safetycatch-engine; pnpm install --frozen-lockfile; pnpm run build; cd ..\safetycatch-clipboard-guard
  pnpm install --frozen-lockfile
  pnpm run check
  ```

- No compiler, no native add-on. The project builds and runs on machines with Windows Smart App Control switched on, and it must stay that way.

| Script | What it does |
|---|---|
| `pnpm run typecheck` | `tsc --noEmit` (strict, `erasableSyntaxOnly`) |
| `pnpm test` | Node's test runner on the TypeScript sources. On Windows a few tests start the real PowerShell helper, idle: they never read or write the clipboard and show no notification. |
| `pnpm run build` | `dist/safetycatch-desktop.mjs` (a small launcher that turns on Node's compile cache) and the program file it loads (`dist/safetycatch-desktop-bin-*.mjs`, engine bundled), plus `dist/helper/*.ps1`, after checking the helper hashes |
| `pnpm run check` | typecheck + test + build. **Must pass before a pull request is merged.** |
| `pnpm run knip` | Lists unused files, exports and dependencies with [Knip](https://knip.dev) (fetched by `pnpm dlx`, not a dependency; CI runs it on Linux) |
| `pnpm run pin-helper` | Recompute the SHA-256 of `helper/*.ps1` into `src/platform/windows/pinned.ts` (`-- --check` only verifies) |
| `pnpm run smoke` | Windows only, on a real desktop: real clipboard, real notification. Saves and restores your clipboard text; refuses if it could not restore what is there. Never runs in CI. |
| `npm start` | Run the guard from source |

Run from source with a separate data folder so you do not disturb an installed guard:

```powershell
$env:SAFETYCATCH_DESKTOP_HOME = "$env:TEMP\ag-dev"; node src\bin.ts status
```

## Layout

```
helper/safetycatch-helper.ps1    the only code that touches Windows APIs (clipboard, processes, notifications, shortcut)
helper/safetycatch-launch.ps1    started by the optional Startup shortcut
src/core/               pure decision logic: pre-filter, clipboard policy, guard, command-line parsing, launch scoring, alert text, log records
src/platform/           the PlatformAdapter interface; windows/ implements it over the helper (protocol, lifecycle, hash check)
src/i18n/               message catalogs
src/service.ts          the running guard        src/cli.ts   the command line        src/store.ts   files in the data folder
test/                   unit tests with fake adapters, clocks and timers; windows-helper.test.ts for the real helper
scripts/                build, pin-helper, smoke
```

## Rules for the code

1. **Clipboard text never leaves memory.** No log line, file, status field, notification, error message or test snapshot may contain it. If you add anything that writes or displays, add a test that plants a marker in the clipboard text and asserts it is absent from the output (see `clipboard-guard.test.ts` and `service-cli.test.ts`).
2. **Decisions in TypeScript, mechanics in the helper.** New logic goes into `src/core/` as pure functions with injected adapters and gets unit tests. The helper stays small and dumb.
3. **The helper keeps its rules** (listed at the top of the file and enforced by `test/integrity.test.ts`): Windows PowerShell 5.1 only; no compiled code (`Add-Type` with source, P/Invoke, reflection into native functions) except the one fixed declaration of `GetClipboardSequenceNumber`; no `Invoke-Expression` or script text built from data; no network; no writes except the Startup shortcut and the notification identity; ASCII with LF line endings; replies carry codes, never exception messages; private clipboard content is not read. After any edit run `pnpm run pin-helper` and commit the script and the new hash together.
4. **Treat every input as hostile:** clipboard text, process names, paths, command lines, helper output, settings, status and request files. Cap lengths before matching, validate shapes, never interpolate into a command or a path.
5. **Regular expressions must be linear.** No nested unbounded quantifiers; bounded repeats (`\s{1,8}`) instead of `\s+` where another pattern follows. Add a timing case for new patterns that run on clipboard text.
6. **Fail safe.** When something cannot be checked, say "could not check". Never turn an error into "no warning signs".
7. **Escape hatches need friction.** Anything that lowers protection goes through `Session.confirm()` (a freshly generated code typed into a terminal). Do not add `--yes` flags.
8. **No new runtime dependencies** without discussion, and never a native one.

## Changing detection

- **Dangerous commands** are recognised by `safetycatch-engine`. Missed or wrongly flagged commands are engine issues: add the case to the engine's corpus there. This project's part is the pre-filter (`src/core/prefilter.ts`): it must pass everything the engine rates high or critical. `test/prefilter.test.ts` checks it against the engine's rule examples and corpus; if you add a word to the engine's vocabulary, that test tells you when the pre-filter needs it too.
- **Browser launches** are scored in `src/core/launch-score.ts` from three things: the switches, the profile folder and the program that started the browser. To change a judgement, add a fixture to `DEVELOPER` or `SUSPICIOUS` in `test/launch.test.ts` first (command lines are data, not attack strings, and can be written out). A developer fixture must never reach `high`. Update the table in `docs/HOW_IT_WORKS.md`.
- New rule ids are lowercase words separated by dots or hyphens (`proc.debug-port`, `ctx.parent-gone`); they are the only free-form thing that reaches the log.

The scoring tables and word lists in `src/core/` are also offered under CC BY 4.0 (see `src/core/README.md`); by contributing to them you agree to both licences.

## Adding or reviewing a language

- Catalogs are in `src/i18n/`. English (`en.ts`) is the source. Other languages live in `locales.ts` and must keep the header "MACHINE TRANSLATION, NEEDS NATIVE REVIEW" until a native speaker has reviewed them; remove the language from `MACHINE_TRANSLATED` in the same pull request as the review.
- Every catalog must contain the keys in `REQUIRED_KEYS` (alerts, replacement text, confirmation prompts) with the same `{placeholders}`. Other keys may fall back to English.
- `clip.neutral` replaces a dangerous command on the clipboard and may be pasted into a shell. It may contain only letters, digits, spaces, full stops and commas, must not start with the name of a program, and must be one line. `test/alerts.test.ts` checks this for every language.
- Write for a 12-year-old reader: what happened, why it is risky, what to do next. No fear-mongering.

## Adding a platform

Implement `PlatformAdapter` (`src/platform/adapter.ts`) and return it from `createPlatformAdapter`. The adapter must: report clipboard text changes without reading content its owner marked private; replace text only if the clipboard still holds the reported text; list new browser processes with parents; show a notification; and leave no process behind when stopped or when the service dies. Reuse the lifecycle client if your helper is a child process. Add a smoke run that saves and restores the clipboard.

## Test data

- Defanged domains only: `example.com`, `example.org`, `*.example`, `*.test`, `*.invalid`, and documentation IP ranges. No live malicious URLs, no real secrets, no real people's data.
- Antivirus quarantines files that contain realistic attack strings and refuses to start processes with them on the command line. Write such samples with the broken-bar marker and `arm()` from `test/helpers.ts`, never pass them as command-line arguments, and never write them to a file from a test.
- Tests must not touch the real clipboard, the real Startup folder, the registry or the real data folder. Only `pnpm run smoke` touches the clipboard, and it restores it.

## Review checklist

- Could any new code path put clipboard text, a command line or a path on disk or on screen?
- Does anything new read clipboard content that is marked private?
- Is every new string in the catalog, and does the wording say what happened, why, and what to do?
- Does a failure show as "could not check"?
- If the helper changed: rules still kept, hash re-pinned, `windows-helper.test.ts` and the smoke run passed on a real Windows machine?
- Are the README limitations still true?
