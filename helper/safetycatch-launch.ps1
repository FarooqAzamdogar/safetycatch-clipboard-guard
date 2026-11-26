# SafetyCatch Desktop - sign-in launcher
# Copyright 2026 The SafetyCatch Authors
# SPDX-License-Identifier: Apache-2.0
#
# Started by the Startup-folder shortcut that "safetycatch-desktop install-startup"
# creates. It starts the guard without a visible console window and exits.
# Both paths arrive as arguments (data); nothing here is built into script text.
# ASCII only.

param(
  [Parameter(Mandatory = $true)][string]$Node,
  [Parameter(Mandatory = $true)][string]$Cli
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($Node.Contains('"') -or $Cli.Contains('"')) { exit 5 }
if (-not (Test-Path -LiteralPath $Node -PathType Leaf)) { exit 3 }
if (-not (Test-Path -LiteralPath $Cli -PathType Leaf)) { exit 4 }

Start-Process -FilePath $Node -ArgumentList ('"' + $Cli + '" start --background') -WindowStyle Hidden
exit 0
