// Tests of the question whether a lookup sends part of an email address. The scenarios are in
// docs/testing/demo.md.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { disclosureOf } from '../src/disclosure.ts';
import type { Disclosure, Piece } from '../src/disclosure.ts';
import { readStep } from '../src/trace.ts';
import { CheckInput, LookupCheck } from '../src/wasm/assaytrum_wasm.js';
import { replyTo } from './lookup-support.ts';
import './support.ts';

/** A lookup, and what its name tells about the address. */
type Told = [name: string, disclosure: Disclosure | undefined];

/** What the names of an SPF check for `mailFrom` tell about the address, in the order of the
 * lookups. Those of DMARC aren't in the list. */
function lookupsOf(mailFrom: string, records: string): Told[] {
  const input = new CheckInput(1_800_000_060n);
  input.client_ip = '192.0.2.9';
  input.helo = 'mail.void.test';
  input.mail_from = mailFrom;
  const message = new TextEncoder().encode('From: a@void.test\r\n\r\n');
  const check = new LookupCheck(message, input, 'https://dns.test/dns-query');
  const found: Told[] = [];
  for (let lookups = check.takeLookups(); lookups.length > 0; lookups = check.takeLookups()) {
    const steps = check.events().map((event) => readStep(event, ''));
    for (const { number, name, url } of lookups) {
      if (!name.startsWith('_dmarc.')) {
        found.push([name, disclosureOf(steps, mailFrom, name)]);
      }
      check.respond(number, 200, 'application/dns-message', replyTo(url, records));
    }
  }
  check.free();
  return found;
}

/** `pieces` as one text, with the part of the address between brackets. */
function marked(pieces: Piece[] | undefined): string | undefined {
  return pieces?.map(({ text, own }) => own ? `[${text}]` : text).join('');
}

// DEMO-047, DEM-017, RFC 7208 §2.4, §7.2 and §7.3.
test('DEMO-047: the page finds the part before the @ in a name', () => {
  const cases: [mailFrom: string, record: string, name: string, term: string][] = [
    ['alice@void.test', 'exists:%{l}._spf.void.test',
      '[alice]._spf.void.test', 'exists:[%{l}]._spf.void.test'],
    ['<al-ice@void.test>', 'exists:%{lr-}.void.test', '[ice].[al].void.test',
      'exists:[%{lr-}].void.test'],
    ['al-ice@void.test', 'exists:%{l1r-}.void.test', '[al].void.test',
      'exists:[%{l1r-}].void.test'],
    ['Alice@void.test', 'include:%{s}.inc.void.test',
      '[Alice]@void.test.inc.void.test', 'include:[%{s}].inc.void.test'],
    ['a+b@void.test', 'redirect=%{L}.void.test', '[a%2Bb].void.test', 'redirect=[%{L}].void.test'],
    ['<@x.test:alice@void.test>', 'a:%{l}.%{o}', '[alice].void.test', 'a:[%{l}].%{o}'],
    // SPF checks the domain of a MAIL FROM whose local part doesn't parse (ADS-031).
    ['<al ice@void.test>', 'exists:%{l}.void.test', '[al ice].void.test', 'exists:[%{l}].void.test'],
    // The page doesn't follow `%{i}`, so it marks the whole name.
    ['alice@void.test', 'exists:%{i}.%{l}.void.test', '[192.0.2.9.alice.void.test]',
      'exists:%{i}.[%{l}].void.test'],
    ['alice@void.test', '-all exp=%{l}.why.void.test', '[alice].why.void.test',
      'exp=[%{l}].why.void.test'],
  ];
  for (const [mailFrom, record, name, term] of cases) {
    const found = lookupsOf(mailFrom, `void.test. TXT "v=spf1 ${record}"\n`);
    const told = found.filter(([, disclosure]) => disclosure !== undefined);
    assert.deepEqual(told.map(([asked, disclosure]) =>
      [asked, marked(disclosure?.name), marked(disclosure?.term), disclosure?.domain]), [
      [name.replaceAll(/[[\]]/g, ''), name, term, 'void.test'],
    ]);
  }
});

// DEMO-047, DEM-017, RFC 7208 §7.2.
test('DEMO-047: a record below such a name can repeat the part', () => {
  const found = lookupsOf('alice@void.test', [
    'void.test. TXT "v=spf1 include:%{l}.inc.void.test"',
    'alice.inc.void.test. TXT "v=spf1 a:x.%{d} a:%{d2} include:%{d1r}.b.test"',
    'alice.b.test. TXT "v=spf1 mx -all"', '',
  ].join('\n'));
  assert.deepEqual(found.map(([name, disclosure]) =>
    [name, marked(disclosure?.name), marked(disclosure?.term), disclosure?.domain]), [
    ['void.test', undefined, undefined, undefined],
    ['alice.inc.void.test', '[alice].inc.void.test', 'include:[%{l}].inc.void.test', 'void.test'],
    ['x.alice.inc.void.test', 'x.[alice].inc.void.test', 'a:x.[%{d}]', 'alice.inc.void.test'],
    ['void.test', undefined, undefined, undefined],
    ['alice.b.test', '[alice].b.test', 'include:[%{d1r}].b.test', 'alice.inc.void.test'],
    // `mx` without a name asks for the domain of its record, the name of the lookup before.
    ['alice.b.test', '[alice].b.test', 'include:[%{d1r}].b.test', 'alice.inc.void.test'],
  ]);
});

// DEMO-047, DEM-017, RFC 7208 §2.4.
test('DEMO-047: other names hold no part of the address', () => {
  for (const [mailFrom, record] of [
    ['alice@void.test', 'a:%{o} exists:%{h}.void.test exists:%{s1}.void.test -all'],
    ['mail@void.test', 'a:mail.void.test mx -all'],
    ['<>', 'exists:%{l}._spf.void.test -all'],
    ['<@void.test>', 'exists:%{l}._spf.void.test -all'],
  ] as const) {
    const records = ['void.test', 'mail.void.test'].map((name) =>
      `${name}. TXT "v=spf1 ${record}"\n`).join('');
    const found = lookupsOf(mailFrom, records);
    assert(found.length > 1);
    assert.deepEqual(found.filter(([, disclosure]) => disclosure !== undefined), [], mailFrom);
  }
});
