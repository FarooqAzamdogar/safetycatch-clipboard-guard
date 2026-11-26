# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** using GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for security problems.

Please include: what you found, how to reproduce it (defanged domains such as `example.test` only; split or Base64-encode attack strings so that mail filters and antivirus do not eat them), the impact, your Windows version and the version of this tool.

We aim to acknowledge reports within 7 days and to agree a fix and a disclosure date with you. We credit reporters who want to be credited.

## What counts as a vulnerability here

This program reads the clipboard, so we treat the following as security issues, not just bugs:

- Clipboard text, a browser command line or a file path ending up **on disk**, in a log, in the status file, in a notification, or anywhere outside this program's memory.
- Content that an application marked private (password managers) being **read** by the helper.
- Any way to make the helper or the service **run text as code**: PowerShell built from data, command injection through the clipboard, a process name, a path, a settings file, a status file or a request file.
- A helper script that does not match its pinned hash **being started**, or the hash check being skipped.
- A helper process that **stays running** after the service has stopped or died.
- The guard reporting "no warning signs" when analysis failed (it must say "could not check").
- The text that replaces a dangerous command being able to **do something** when pasted into Run, cmd, PowerShell or a Unix shell.
- Bypasses of the typed confirmation in front of `restore`, `stop` or settings that lower protection.
- Regular expressions that can be made to run for seconds (ReDoS) with crafted clipboard text or command lines.
- Any network request (there must be none).

Detection gaps (a paste-and-run command that is not flagged, a browser launch that is rated too low) are welcome as ordinary issues unless they include a working exploit; for clipboard commands they usually belong to `actionguard-engine`.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

Only the latest release receives fixes.
