// Tests of the script that updates the copy of the Public Suffix List. The scenario is in
// docs/testing/demo.md.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { dayOf, missingParts } from '../suffix-list.ts';

const copy = readFileSync(
  new URL('../public-suffix-list/public_suffix_list.dat', import.meta.url), 'utf8',
);

// DEMO-072, DEM-009, ADR 0132.
test('DEMO-072: the script knows a complete list', () => {
  assert.deepEqual(missingParts(copy), []);
  assert.match(dayOf(copy), /^20\d\d-\d\d-\d\d$/);
  for (const [text, part] of [
    ['terms of the Mozilla Public', 'license notice'],
    ['// VERSION: ', 'version'],
    ['// ===END ICANN DOMAINS===', 'section of ICANN domains'],
    ['// ===END PRIVATE DOMAINS===', 'section of private domains'],
  ] as const) {
    assert.deepEqual(missingParts(copy.replace(text, '')), [part]);
  }
  assert.deepEqual(missingParts('<html></html>').length, 4);
  assert.equal(dayOf(''), '');
});
