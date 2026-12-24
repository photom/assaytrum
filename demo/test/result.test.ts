// Tests of what the result screen says. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { chain } from '../src/dkim2.ts';
import { headline } from '../src/headline.ts';
import type { Headline } from '../src/headline.ts';
import type { Result } from '../src/model.ts';
import { firstChoice, routes } from '../src/routes.ts';
import type { Route } from '../src/routes.ts';
import { envelopeOf, named, resultOf } from './support.ts';
import type { Case } from './support.ts';

/** `records` without the lines that start with `name`. */
function without(records: string, name: string): string {
  return records.split('\n').filter((line) => !line.startsWith(name)).join('\n');
}

function dmarcWith(result: Result, change: Partial<Result['dmarc']>): Result {
  return { ...result, dmarc: { ...result.dmarc, ...change } };
}

function routesOf(input: Case, result = resultOf(input)): Route[] {
  return routes(result, envelopeOf(input));
}

/** The words of each station, and how the path goes on after it. */
function stationsOf(route: Route | undefined): string[] {
  return route?.stations.map(({ tone, title, detail }) => `${tone}: ${title}, ${detail}`) ?? [];
}

const list = named('mailing-list');
const passes = named('passes');
const forwarder = named('dkim2-forwarder');

// DEMO-018, DEM-012, RFC 9989 §5.3.6.
test('DEMO-018: each DMARC outcome has a sentence of its own', () => {
  const plain = resultOf(list);
  const policies = ['p=none', 'p=quarantine', 'p=reject', 'p=reject; t=y'].map((policy) =>
    resultOf({ ...list, records: list.records.replace('p=reject', policy) }));
  const noFrom = { ...list, message: 'Subject: Hi\n\nHello\n' };
  const twoFrom = { ...list, message: `From: bank@void.test\n${list.message}` };
  const sentences: { [name: string]: Headline } = {
    pass: headline(resultOf(passes)),
    none: headline(resultOf({ ...list, records: without(list.records, '_dmarc') })),
    temperror: headline(dmarcWith(plain, {
      outcome: 'temperror', reason: 'temporary_failure', reasonName: '_dmarc.void.test',
    })),
    permerror: headline(dmarcWith(plain, {
      outcome: 'permerror', reason: 'limit', limit: 'Limits.dns_question_count',
    })),
    threat: headline(resultOf(twoFrom)),
    not_applied: headline(resultOf(noFrom)),
  };
  assert.equal(sentences['pass']?.title, 'DMARC passes: this is from void.test');
  assert.equal(sentences['none']?.title, 'No DMARC record: void.test publishes no policy');
  assert.equal(sentences['temperror']?.title, 'DMARC can\'t decide yet: DNS didn\'t answer');
  assert.match(sentences['temperror']?.lead ?? '', /^The question about _dmarc\.void\.test got/);
  assert.equal(sentences['permerror']?.title, 'DMARC stops: the check reached a limit');
  assert.match(sentences['permerror']?.lead ?? '', /The limit is Limits\.dns_question_count\.$/);
  assert.equal(sentences['threat']?.title, 'DMARC can\'t be used: the From field isn\'t safe to read');
  assert.match(sentences['threat']?.lead ?? '', /^The message has several From fields/);
  assert.equal(
    sentences['not_applied']?.title, 'DMARC doesn\'t apply: the message has no From field',
  );

  const requests = [
    'Both stop short, and void.test asks receivers for nothing special.',
    'Both stop short, and void.test asks receivers to treat such mail as suspicious.',
    'Both stop short, and void.test asks receivers to reject such mail.',
    'Both stop short, and void.test asks receivers to reject such mail, but is still testing that policy.',
  ];
  for (const [index, result] of policies.entries()) {
    const { title, lead } = headline(result);
    assert.equal(title, 'DMARC fails: nothing proves this is from void.test');
    assert(lead.endsWith(requests[index] ?? ''), lead);
  }
});

// DEMO-019, DEM-012, RFC 9989 §4.4.
test('DEMO-019: the SPF path stops at the step that decided', () => {
  const failing = { ...passes, clientIp: '203.0.113.9' };
  const result = resultOf(passes);
  assert(result.spf !== undefined);
  const open: Result = {
    ...result, spf: { ...result.spf, outcome: 'temperror', reason: 'temporary_failure' },
  };
  const cases: [Route | undefined, boolean, string][] = [
    [routesOf(passes)[0], true, 'go: SPF proves void.test, the same domain as in From'],
    [routesOf(list)[0], false, 'stop: lists.test isn\'t void.test, SPF proves a different domain'],
    [routesOf(failing)[0], false, 'stop: SPF fails, void.test doesn\'t allow this address'],
    [routesOf(passes, open)[0], false, 'wait: DNS didn\'t answer, so SPF for void.test is unknown'],
    [
      routesOf({ ...passes, clientIp: '' })[0], false,
      'end: SPF not checked, it needs the client IP address, HELO and MAIL FROM',
    ],
  ];
  for (const [route, arrives, last] of cases) {
    assert.equal(route?.arrives, arrives, last);
    assert.equal(stationsOf(route).at(-1), last);
  }
});

// DEMO-020, DEM-012.
test('DEMO-020: each signature has a path of its own, from the top', () => {
  const paths = routesOf(named('three-signatures')).slice(1);
  assert.deepEqual(paths.map(({ count, arrives }) => [count, arrives]), [
    ['1 of 3', false], ['2 of 3', false], ['3 of 3', true],
  ]);
  assert.deepEqual(paths.map((path) => stationsOf(path).at(-1)), [
    'stop: lists.test isn\'t void.test, DKIM proves a different domain',
    'stop: Body doesn\'t match, the signature covers another body',
    'go: news.void.test fits void.test, both have one organizational domain',
  ]);
});

// DEMO-021, DEM-012, DK2-013.
test('DEMO-021: a DKIM2 pass doesn\'t hide that DMARC fails', () => {
  const { title, lead } = headline(resultOf(forwarder));
  assert.equal(title, 'DMARC fails, but DKIM2 leads back to void.test');
  assert.doesNotMatch(`${title} ${lead}`, /nothing proves/);
  assert.match(lead, /DMARC doesn't count DKIM2, so the policy applies/);
});

// DEMO-022, DEM-012, DK2-013, draft-12 §13.1.
test('DEMO-022: localpass isn\'t shown as a pass, and names both domains', () => {
  const { verdict, text, tone, stations } = chain(resultOf(named('two-null-recipes')));
  assert.equal(verdict, 'gives localpass, which isn\'t a pass');
  assert.equal(tone, 'stop');
  assert.match(text, /^lists\.test and one\.test replaced the body/);
  assert.match(text, /refuse the message unless you trust each of /);
  assert.deepEqual(stations.map((station) => [station.title, station.tone]), [
    ['Signed by void.test', 'go'], ['Signed by lists.test', 'stop'], ['Signed by one.test', 'stop'],
  ]);
});

// DEMO-030, DEM-012, DK2-013.
test('DEMO-030: the chain of signers stops where the check found the fault', () => {
  const lastOf = (input: Case, result = resultOf(input)): string[] =>
    chain(result).stations.map(({ tone, title, detail }) => `${tone}: ${title}, ${detail}`);
  const first = 'go: Signed by void.test, the first signer';
  const second = 'go: Signed by lists.test, changed the subject field';
  assert.deepEqual(lastOf(forwarder), [first, second]);
  assert.deepEqual(
    lastOf({ ...forwarder, message: forwarder.message.replace('See you', 'Meet you') }),
    [first, second, 'stop: This message differs, from the one that lists.test signed'],
  );
  assert.deepEqual(
    lastOf({ ...forwarder, rcptTo: 'eve@void.test' }),
    [
      // The check ends at the envelope, before it asks for a key.
      'end: Signed by void.test, this signature wasn\'t checked',
      'end: Signed by lists.test, this signature wasn\'t checked',
      'stop: This envelope differs, from the one that lists.test signed',
    ],
  );
  const noKey = { ...forwarder, records: without(forwarder.records, 'list._domainkey') };
  assert.deepEqual(
    lastOf(noKey), [first, 'stop: Signed by lists.test, this signature doesn\'t verify'],
  );
  const result = resultOf(noKey);
  const all = result.all.map((step) => step.code === 'dkim2.signature' && step.outcome === 'permerror'
    ? { ...step, outcome: 'temperror' } : step);
  assert.deepEqual(
    lastOf(noKey, { ...result, all }),
    [first, 'wait: Signed by lists.test, DNS didn\'t answer for its key'],
  );
});

// DEMO-023, DEM-012, TRC-011. The highlights are in highlight.test.ts.
test('DEMO-023: the sentence and the paths don\'t come from the English text of a step', () => {
  for (const input of [list, passes, forwarder, named('three-signatures'), named('two-null-recipes')]) {
    const result = resultOf(input);
    const replaced: Result = {
      ...result,
      deciding: result.deciding.map((step) => ({ ...step, text: 'x' })),
      all: result.all.map((step) => ({ ...step, text: 'x' })),
    };
    assert.deepEqual(headline(replaced), headline(result));
    assert.deepEqual(routesOf(input, replaced), routesOf(input, result));
    assert.deepEqual(chain(replaced), chain(result));
    assert.equal(
      firstChoice(replaced, envelopeOf(input)), firstChoice(result, envelopeOf(input)),
    );
  }
});
