// The page's copy of the Public Suffix List, which a check by RFC 7489 needs (DEM-009, ADR 0132).

import type { Failure, Request } from './run.ts';
import { SuffixList } from './wasm/assaytrum_wasm.js';

/** Where the site serves the copy. Vite puts the address of the built file here. */
export const COPY = new URL('../public-suffix-list/public_suffix_list.dat', import.meta.url).href;

let loaded: Promise<SuffixList> | undefined;

async function load(): Promise<SuffixList> {
  const response = await fetch(COPY);
  if (!response.ok) {
    throw new Error(`${COPY} has the HTTP status ${response.status}`);
  }
  return new SuffixList(new Uint8Array(await response.arrayBuffer()));
}

/** Whether the check of `request` asks for public suffixes and has no case that answers. */
export function needsSuffixes({ rfc7489, snapshot }: Request): boolean {
  return rfc7489 && snapshot === undefined;
}

/** `request` with the list, if its check needs the list. The page loads it once. After a failure,
 * the next check tries again. */
export async function withSuffixes(
  request: Request,
): Promise<{ request: Request } | { failure: Failure }> {
  if (!needsSuffixes(request)) {
    return { request };
  }
  loaded ??= load();
  try {
    return { request: { ...request, suffixes: await loaded } };
  } catch {
    loaded = undefined;
    const text = 'The page couldn\'t load its copy of the Public Suffix List. Try again, or choose '
      + 'RFC 9989, which needs no list.';
    return { failure: { code: 'demo.suffix_list', text, line: undefined } };
  }
}
