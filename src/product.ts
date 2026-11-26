// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Names used by the product. "SafetyCatch" is a working name: keep it here so
 * that a rename is a search-and-replace (CONVENTIONS.md).
 */
export const PRODUCT = {
  name: 'SafetyCatch Desktop',
  shortName: 'SafetyCatch',
  cli: 'safetycatch-desktop',
  version: '0.1.0',
  /** Application identity Windows shows notifications under (per-user registry key). */
  appId: 'SafetyCatch.Desktop',
  /** File name (without .lnk) of the optional Startup-folder shortcut. */
  startupName: 'SafetyCatch Desktop',
  /** Environment variable that moves the data folder (used by tests and the smoke run). */
  homeEnv: 'SAFETYCATCH_DESKTOP_HOME',
} as const;

/** Version of the line protocol spoken with the platform helper. */
export const HELPER_PROTOCOL = 1;

/** Longest clipboard text (UTF-16 units) the helper sends and the guard keeps for "restore". */
export const CLIPBOARD_TEXT_CAP = 400_000;
