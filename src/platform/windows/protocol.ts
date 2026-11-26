// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The line protocol between the Node service and the PowerShell helper:
// one JSON object per line in each direction. Free text (clipboard text,
// process names, paths, command lines, alert wording) travels as base64 of
// UTF-8, so a line never contains quotes or line breaks from the data.
//
// Everything the helper sends is checked here before any other code sees it.
// The helper is ours, but a bug in it (or a different program answering in
// its place) must not be able to confuse the service: wrong types, missing
// fields, oversized values and unknown shapes are rejected, not guessed at.

import type { BrowserProcessEvent, ClipboardEvent, ProcessRecord } from '../adapter.ts';
import { CLIPBOARD_TEXT_CAP } from '../../product.ts';

/** Longest line accepted from the helper (characters). A full clipboard event is about 1.7 MB. */
export const MAX_LINE_CHARS = 4_000_000;

export type HelperMessage =
  | { type: 'hello'; proto: number; pid: number; powershell: string; sta: boolean; languageMode: string }
  | { type: 'clipboard'; event: ClipboardEvent }
  | { type: 'processes'; events: BrowserProcessEvent[] }
  | { type: 'helper-error'; code: string }
  | { type: 'response'; id: number; ok: boolean; error: string | null; fields: Readonly<Record<string, unknown>> }
  /** A well-formed line of a kind this version does not know (ignored). */
  | { type: 'unknown' }
  /** A line that is not valid: `reason` is a short fixed word, never content. */
  | { type: 'invalid'; reason: string };

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Decode base64 of UTF-8 text. Returns undefined for anything that is not clean base64 or is too long. */
export function decodeText(value: unknown, maxChars: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  if (value.length > maxChars * 4 + 8 || !B64_RE.test(value)) return undefined;
  const text = Buffer.from(value, 'base64').toString('utf8');
  return text.length <= maxChars ? text : undefined;
}

export function encodeText(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

const isInt = (v: unknown, min: number, max: number): v is number => typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const CODE_RE = /^[A-Za-z0-9._-]{1,80}$/;
const invalid = (reason: string): HelperMessage => ({ type: 'invalid', reason });

function flag(value: unknown): boolean | null | undefined {
  if (value === null || value === undefined) return null;
  if (value === 0) return false;
  if (value === 1) return true;
  return undefined;
}

/** Validate the clipboard part of an event or of a `read-clip` reply. */
export function parseClipboard(m: Readonly<Record<string, unknown>>): ClipboardEvent | undefined {
  const kind = m['kind'];
  if (kind !== 'text' && kind !== 'private' && kind !== 'none') return undefined;
  if (!isInt(m['n'], 0, 2 ** 31) || !isInt(m['chars'], 0, 2 ** 31) || typeof m['truncated'] !== 'boolean') return undefined;
  const rawFormats = m['formats'];
  if (!Array.isArray(rawFormats) || rawFormats.length > 64) return undefined;
  const formats: string[] = [];
  for (const f of rawFormats) {
    if (typeof f !== 'string' || f.length > 128) return undefined;
    formats.push(f);
  }
  const historyAllowed = flag(m['hist']);
  const cloudAllowed = flag(m['cloud']);
  if (historyAllowed === undefined || cloudAllowed === undefined) return undefined;
  let text: string | null = null;
  if (kind === 'text') {
    const decoded = decodeText(m['text'], CLIPBOARD_TEXT_CAP);
    if (decoded === undefined || decoded.length === 0) return undefined;
    text = decoded;
  } else if (m['text'] !== null && m['text'] !== undefined) {
    // Private or empty content must not carry text.
    return undefined;
  }
  return { seq: m['n'], kind, formats, historyAllowed, cloudAllowed, text, chars: m['chars'], truncated: m['truncated'] };
}

function parseProcess(m: unknown): ProcessRecord | undefined {
  if (!isObject(m)) return undefined;
  if (!isInt(m['pid'], 0, 2 ** 31) || !isInt(m['ppid'], 0, 2 ** 31)) return undefined;
  const name = decodeText(m['name'], 260);
  const path = decodeText(m['path'], 1024);
  const commandLine = decodeText(m['cmd'], 32_767);
  if (name === undefined || path === undefined || commandLine === undefined) return undefined;
  const created = m['created'];
  if (created !== null && created !== undefined && !(typeof created === 'number' && Number.isFinite(created) && created > 0 && created < 1e14)) return undefined;
  return {
    pid: m['pid'],
    parentPid: m['ppid'],
    name,
    path: path.length > 0 ? path : null,
    commandLine: commandLine.length > 0 ? commandLine : null,
    createdMs: typeof created === 'number' ? Math.round(created) : null,
  };
}

function parseProcesses(m: Readonly<Record<string, unknown>>): BrowserProcessEvent[] | undefined {
  const items = m['items'];
  if (!Array.isArray(items) || items.length > 64) return undefined;
  const events: BrowserProcessEvent[] = [];
  for (const item of items) {
    const process = parseProcess(item);
    if (!process || process.name.length === 0 || !isObject(item)) return undefined;
    const rawAncestors = item['anc'];
    if (!Array.isArray(rawAncestors) || rawAncestors.length > 4) return undefined;
    const ancestors: ProcessRecord[] = [];
    for (const a of rawAncestors) {
      const record = parseProcess(a);
      if (!record) return undefined;
      ancestors.push(record);
    }
    events.push({ process, ancestors });
  }
  return events;
}

/** Parse and validate one line from the helper. Never throws. */
export function parseHelperLine(line: string): HelperMessage {
  if (line.length === 0) return invalid('empty');
  if (line.length > MAX_LINE_CHARS) return invalid('too-long');
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return invalid('not-json');
  }
  if (!isObject(value)) return invalid('not-object');

  const ev = value['ev'];
  if (ev !== undefined) {
    if (typeof ev !== 'string') return invalid('bad-event');
    switch (ev) {
      case 'hello': {
        const { proto, pid, ps, sta, mode } = value;
        if (!isInt(proto, 0, 1000) || !isInt(pid, 1, 2 ** 31) || typeof sta !== 'boolean') return invalid('bad-hello');
        if (typeof ps !== 'string' || ps.length > 40 || typeof mode !== 'string' || mode.length > 40) return invalid('bad-hello');
        return { type: 'hello', proto, pid, powershell: ps, sta, languageMode: mode };
      }
      case 'clip': {
        const event = parseClipboard(value);
        return event ? { type: 'clipboard', event } : invalid('bad-clip');
      }
      case 'procs': {
        const events = parseProcesses(value);
        return events ? { type: 'processes', events } : invalid('bad-procs');
      }
      case 'error': {
        const code = value['code'];
        return typeof code === 'string' && CODE_RE.test(code) ? { type: 'helper-error', code } : invalid('bad-error');
      }
      default:
        return { type: 'unknown' };
    }
  }

  const { id, ok } = value;
  if (!isInt(id, 0, 2 ** 31) || typeof ok !== 'boolean') return invalid('bad-response');
  let error: string | null = null;
  if (!ok) {
    const err = value['err'];
    const errType = value['type'];
    error = typeof err === 'string' && CODE_RE.test(err) ? err : 'error';
    if (error === 'exception' && typeof errType === 'string' && CODE_RE.test(errType)) error = `exception:${errType}`;
  }
  return { type: 'response', id, ok, error, fields: value };
}

/** One request line for the helper. */
export function encodeRequest(id: number, op: string, payload: Readonly<Record<string, unknown>> = {}): string {
  return `${JSON.stringify({ ...payload, id, op })}\n`;
}

/**
 * Turns the helper's output stream into lines. Bytes may arrive split
 * anywhere, also inside a multi-byte character. A line that grows beyond the
 * limit is dropped (reported once as an empty marker) so that a runaway
 * stream cannot fill the memory.
 */
export class LineDecoder {
  #decoder = new TextDecoder('utf-8');
  #buffer = '';
  #overflow = false;
  /** Number of lines that were dropped for being too long. */
  dropped = 0;

  push(chunk: Uint8Array): string[] {
    this.#buffer += this.#decoder.decode(chunk, { stream: true });
    const lines: string[] = [];
    let start = 0;
    for (;;) {
      const end = this.#buffer.indexOf('\n', start);
      if (end < 0) break;
      if (this.#overflow) {
        this.#overflow = false;
      } else {
        const line = this.#buffer.slice(start, end).replace(/\r$/, '');
        if (line.length > 0) lines.push(line);
      }
      start = end + 1;
    }
    this.#buffer = this.#buffer.slice(start);
    if (this.#buffer.length > MAX_LINE_CHARS) {
      this.#buffer = '';
      if (!this.#overflow) this.dropped++;
      this.#overflow = true;
    }
    return lines;
  }
}
