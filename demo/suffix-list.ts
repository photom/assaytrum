// Replaces the copy of the Public Suffix List with the current list (DEM-009, ADR 0132).

import { readFile, writeFile } from 'node:fs/promises';

/** The only address to pull the list from, as the list itself says. */
const SOURCE = 'https://publicsuffix.org/list/public_suffix_list.dat';
const COPY = new URL('public-suffix-list/public_suffix_list.dat', import.meta.url);

/** What every copy of the list has. */
const PARTS: [string, RegExp][] = [
  ['license notice', /^\/\/ This Source Code Form is subject to the terms of the Mozilla Public\n\/\/ License, v\. 2\.0\./],
  ['version', /^\/\/ VERSION: \d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_UTC$/m],
  ['section of ICANN domains', /^\/\/ ===BEGIN ICANN DOMAINS===\n[^]*^\/\/ ===END ICANN DOMAINS===$/m],
  ['section of private domains', /^\/\/ ===BEGIN PRIVATE DOMAINS===\n[^]*^\/\/ ===END PRIVATE DOMAINS===$/m],
];

/** The names of the parts that `list` lacks. */
export function missingParts(list: string): string[] {
  return PARTS.filter(([, pattern]) => !pattern.test(list)).map(([name]) => name);
}

/** The day of the version of `list`, such as `2026-12-23`. */
export function dayOf(list: string): string {
  return /^\/\/ VERSION: (\d{4}-\d\d-\d\d)_/m.exec(list)?.[1] ?? '';
}

async function update(): Promise<string> {
  const before = dayOf(await readFile(COPY, 'utf8'));
  // publicsuffix.org asks for no more than one download a day.
  if (before === new Date().toISOString().slice(0, 10)) {
    return `The copy is of today, ${before}.`;
  }
  const response = await fetch(SOURCE, { redirect: 'error' });
  if (!response.ok) {
    throw new Error(`${SOURCE} answered with the HTTP status ${response.status}`);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  const list = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  const missing = missingParts(list);
  if (missing.length > 0) {
    throw new Error(`the list has no ${missing.join(' and no ')}`);
  }
  await writeFile(COPY, bytes);
  return `The copy was of ${before} and is of ${dayOf(list)} now.`;
}

if (import.meta.main) {
  console.log(await update());
}
