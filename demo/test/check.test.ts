// Tests of the way from the form to a result. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { EXAMPLES } from '../src/examples.ts';
import { fromExample, requestOf, withFile } from '../src/form.ts';
import { convertBareLf, countBareLf, visible } from '../src/message.ts';
import { splitAddresses } from '../src/run.ts';
import { named, octets, resultOf, run } from './support.ts';

// DEMO-013, DEM-002, DNS-010.
test('DEMO-013: a line that is no record gives its number', () => {
  const records = 'void.test. TXT "v=spf1 -all"\nvoid.test TXT\n';
  const outcome = run({ ...named('passes'), records });
  assert('failure' in outcome);
  assert.equal(outcome.failure.code, 'document.line_invalid');
  assert.equal(outcome.failure.line, 2);
});

// DEMO-014, DEM-001.
test('DEMO-014: a client IP address that is none gives an error', () => {
  const outcome = run({ ...named('passes'), clientIp: '198.51.100' });
  assert('failure' in outcome);
  assert.equal(outcome.failure.code, 'demo.client_ip');
  assert.equal(outcome.failure.line, undefined);
});

// DEMO-015, DEM-011.
test('DEMO-015: each example gives its result on the page', () => {
  const outcomes = EXAMPLES.map((example) => {
    const { spf, dkim, dkim2, dmarc } = resultOf(example);
    return [example.id, spf?.outcome, dkim.map((each) => each.reason), dkim2?.state, dmarc.outcome];
  });
  assert.deepEqual(outcomes, [
    ['mailing-list', 'pass', ['body_hash'], 'none', 'fail'],
    ['passes', 'pass', ['verified'], 'pass', 'pass'],
    ['dkim2-forwarder', 'pass', ['signature'], 'pass', 'fail'],
  ]);
});

// DEMO-031, DEM-011.
test('DEMO-031: a file takes the envelope and the records of an example away', () => {
  const example = named('mailing-list');
  const form = fromExample({ ...example, label: '' });
  const file = octets('From: a@void.test\r\n\r\nHello\r\n');
  const opened = withFile(form, 'a.eml', file);
  assert.deepEqual(opened.envelope, { clientIp: '', helo: '', mailFrom: '', rcptTo: '' });
  assert.equal(opened.records, '');
  assert.equal(opened.time, undefined);
  assert.equal(requestOf(opened).message, file);

  const typed = { ...form, envelope: { ...form.envelope, clientIp: '203.0.113.9' } };
  const kept = withFile(typed, 'a.eml', file);
  assert.deepEqual(kept.envelope, typed.envelope);
  assert.equal(kept.records, '');
  assert.equal(kept.time, undefined);
});

// DEMO-033, DEM-008, STR-011.
test('DEMO-033: each line break becomes CRLF, and a bare CR of a file stays', () => {
  const pasted = { ...fromExample({ ...named('passes'), label: '' }), text: 'a\nb\n\nc' };
  assert.deepEqual(requestOf(pasted).message, octets('a\r\nb\r\n\r\nc'));

  const file = octets('\na\nb\r\nA\r\r\n');
  assert.equal(countBareLf(file), 2);
  const converted = convertBareLf(file);
  assert.deepEqual(converted, octets('\r\na\r\nb\r\nA\r\r\n'));
  assert.equal(countBareLf(converted), 0);
  assert.deepEqual(convertBareLf(converted), converted);
});

// DEMO-034, DEM-001, RFC 5321 §4.1.2.
test('DEMO-034: commas outside quotes separate the recipients', () => {
  assert.deepEqual(
    splitAddresses(' bob@next.test, <"a, \\"b"@next.test>,, '),
    ['bob@next.test', '<"a, \\"b"@next.test>'],
  );
  assert.deepEqual(splitAddresses('"a@next.test, b@next.test'), ['"a@next.test', 'b@next.test']);
  assert.deepEqual(splitAddresses(''), []);
});

// DEMO-035, DEM-010.
test('DEMO-035: controls and direction marks show as visible characters', () => {
  assert.equal(visible('a\u001b[1m\u202Etxt.exe\u007f\u200Bb\tc'), 'a\u241b[1m[U+202E]txt.exe\u2421[U+200B]b\tc');
  assert.equal(visible('grüße@void.test'), 'grüße@void.test');
});
