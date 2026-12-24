// Tests of the page's use of the Public Suffix List. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { afterEach, mock, test } from 'node:test';

import { runCheck } from '../src/run.ts';
import type { Request } from '../src/run.ts';
import { COPY, withSuffixes } from '../src/suffixes.ts';
import { dayOf } from '../suffix-list.ts';
import { named, octets, requestOf } from './support.ts';

const list = readFileSync(new URL(COPY));

afterEach(() => mock.restoreAll());

/** The code of the failure that the page has for `request`, or the steps of its check that name the
 * list. */
async function named7489(request: Request): Promise<string | number> {
  const ready = await withSuffixes(request);
  if ('failure' in ready) {
    return ready.failure.code;
  }
  const outcome = runCheck(ready.request);
  assert.ok('result' in outcome);
  const name = `Public Suffix List ${dayOf(list.toString())}`;
  return outcome.result.events.filter((event) => event.includes(name)).length;
}

// DEMO-079, DEM-009, ADR 0132.
test('DEMO-079: the page loads the list once, for a check that needs it', async () => {
  // The domains of SPF and From end in the same label, so DMARC asks for a public suffix.
  const current = requestOf(named('mailing-list'));
  const older = { ...current, rfc7489: true };
  const replies = [
    () => new Response('', { status: 404 }),
    () => Promise.reject(new TypeError('Failed to fetch')),
    () => new Response('<html></html>'),
    () => new Response(list),
  ];
  const asked: string[] = [];
  mock.method(globalThis, 'fetch', async (url: string) => {
    asked.push(url);
    return replies.shift()?.();
  });
  assert.equal(await named7489(current), 0);
  const snapshot = octets('{"v":[1,0],"type":"snapshot"}');
  assert.equal(await named7489({ ...older, snapshot }), 0);
  assert.deepEqual(asked, []);
  for (let round = 0; round < 3; round += 1) {
    assert.equal(await named7489(older), 'demo.suffix_list');
  }
  assert.notEqual(await named7489(older), 0);
  assert.notEqual(await named7489(older), 0);
  assert.deepEqual(asked, [COPY, COPY, COPY, COPY]);
});
