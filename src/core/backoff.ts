// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

/** How long to wait before starting the helper again after it stopped. */
export interface BackoffPolicy {
  /** Delay after the first failure, in milliseconds. */
  baseMs: number;
  /** Delays never grow beyond this. */
  maxMs: number;
  /** Each further failure multiplies the delay by this. */
  factor: number;
  /** A helper that ran at least this long counts as healthy again: the next failure starts from `baseMs`. */
  stableMs: number;
}

export const DEFAULT_BACKOFF: Readonly<BackoffPolicy> = Object.freeze({ baseMs: 1_000, maxMs: 60_000, factor: 2, stableMs: 60_000 });

/**
 * Delay before restart number `failures` (1 for the first restart in a row).
 * Doubles each time up to the maximum: 1 s, 2 s, 4 s, ... 60 s, 60 s.
 */
export function restartDelay(policy: BackoffPolicy, failures: number): number {
  if (!Number.isFinite(failures) || failures <= 1) return Math.min(policy.baseMs, policy.maxMs);
  const steps = Math.min(Math.floor(failures) - 1, 40);
  const delay = policy.baseMs * policy.factor ** steps;
  return Math.min(policy.maxMs, Math.max(policy.baseMs, Math.round(delay)));
}
