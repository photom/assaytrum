// Tests of the links to the cited sections. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { readCite } from '../src/cite.ts';

// DEMO-038, DEM-013, TRC-002.
test('DEMO-038: each form of a citation gives a link to its text', () => {
  const cases: [string, string, string][] = [
    ['RFC 6376 §3.4.4', 'RFC 6376 §3.4.4', 'https://www.rfc-editor.org/rfc/rfc6376.html#section-3.4.4'],
    [
      'RFC 9989 Appendix A.6', 'RFC 9989 Appendix A.6',
      'https://www.rfc-editor.org/rfc/rfc9989.html#appendix-A.6',
    ],
    ['RFC 6376 erratum 5839', 'RFC 6376 erratum 5839', 'https://www.rfc-editor.org/errata/eid5839'],
    [
      'draft-ietf-dkim-dkim2-spec-12 §13.1', 'dkim2-spec-12 §13.1',
      'https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-13.1',
    ],
  ];
  for (const [cite, label, url] of cases) {
    assert.deepEqual(readCite(cite), { label, url });
  }
});

/** What the reference page of the trace codes has in the rows and columns for citations. */
function citesOfTheReference(): string[] {
  const reference = readFileSync(
    new URL('../../docs/reference/trace-codes.md', import.meta.url), 'utf8',
  );
  const cites = new Set<string>();
  for (const [, cite = ''] of reference.matchAll(/`((?:RFC \d+|draft-[a-z0-9-]+) [^`]+)`/g)) {
    cites.add(cite);
  }
  return [...cites];
}

// DEMO-038, DEM-013, TRC-002.
test('DEMO-038: the page can link each citation of the trace codes', () => {
  const cites = citesOfTheReference();
  assert(cites.length > 50, String(cites.length));
  for (const cite of cites) {
    assert.match(
      readCite(cite).url,
      /^https:\/\/(www\.rfc-editor\.org\/(rfc\/rfc\d+\.html#(section|appendix)|errata\/eid)|datatracker\.ietf\.org\/doc\/html\/draft-[a-z0-9-]+#section)/,
      cite,
    );
  }
});
