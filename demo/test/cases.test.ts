// Tests of a check as a file. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { afterEach, mock, test } from 'node:test';

import { caseOf, openCase } from '../src/cases.ts';
import type { Replay } from '../src/cases.ts';
import { EXAMPLES } from '../src/examples.ts';
import { fromExample, givenMessage, requestOf, withFile } from '../src/form.ts';
import type { Form } from '../src/form.ts';
import { checkWithLookups } from '../src/lookup.ts';
import type { Listener } from '../src/lookup.ts';
import type { Result } from '../src/model.ts';
import { PROVIDERS } from '../src/providers.ts';
import { runCheck } from '../src/run.ts';
import type { Outcome } from '../src/run.ts';
import { replyTo } from './lookup-support.ts';
import { octets } from './support.ts';

const [LIST] = EXAMPLES;
assert(LIST !== undefined);
const MAIL = octets('From: a@void.test\r\n\r\nHello\r\n');

afterEach(() => mock.restoreAll());

/** `form` with an envelope that no example has. */
function withRecipients(form: Form): Form {
  return { ...form, envelope: { ...form.envelope, rcptTo: 'bob@next.test, carol@next.test' } };
}

function resultIn(outcome: Outcome | undefined): Result {
  assert(outcome !== undefined && 'result' in outcome);
  return outcome.result;
}

/** The case of a check of `form` that gave `result`, or that runs with its own answers, in a file. */
function save(form: Form, result = resultIn(runCheck(requestOf(form)))): Uint8Array {
  const file = caseOf(givenMessage(form), requestOf(form), result);
  assert('bytes' in file);
  return file.bytes;
}

function open(bytes: Uint8Array): Replay {
  const replay = openCase('lunch.json', bytes);
  assert('form' in replay);
  return replay;
}

/** `result` with its steps in the order of their positions, since answers come in any order. */
function sorted(result: Result): Result {
  const inOrder = <Item>(items: Item[]): Item[] =>
    items.toSorted((left, right) => (JSON.stringify(left) < JSON.stringify(right) ? -1 : 1));
  return {
    ...result, deciding: inOrder(result.deciding), all: inOrder(result.all),
    events: inOrder(result.events),
  };
}

/** Checks `form` with the answers of a provider that knows `records`. The user skips each lookup that
 * the page asks about. */
async function look(form: Form, records: string): Promise<Result> {
  mock.method(globalThis, 'fetch', (url: string) => Promise.resolve(new Response(
    replyTo(url, records), { headers: { 'content-type': 'application/dns-message' } },
  )));
  const listener: Listener = {
    names: () => undefined, ask: () => Promise.resolve({ send: false, forRest: true }),
  };
  const { signal } = new AbortController();
  return resultIn(
    await checkWithLookups(requestOf(form), PROVIDERS.cloudflare, listener, signal),
  );
}

// DEMO-065, DEM-004, DEM-018, DNS-004.
test('DEMO-065: a case gives the result of its check', async () => {
  for (const example of EXAMPLES) {
    const form = fromExample(example);
    const result = resultIn(runCheck(requestOf(form)));
    assert.deepEqual(open(save(form, result)).result, result, example.id);
  }
  const form: Form = { ...fromExample(LIST), dns: 'cloudflare', records: '' };
  const macro = 'lists.test. TXT "v=spf1 exists:%{l}._spf.lists.test -all"';
  for (const [records, spf] of [[LIST.records, 'pass'], [macro, 'temperror']] as const) {
    const result = await look(form, records);
    assert.equal(result.spf?.outcome, spf);
    assert.deepEqual(sorted(open(save(form, result)).result), sorted(result), spf);
  }
});

// DEMO-066, DEM-008, DEM-018.
test('DEMO-066: the form shows an opened case', () => {
  const pasted = withRecipients({ ...fromExample(LIST), timeChecks: false });
  const bytes = octets(pasted.text);
  const converted: Form = {
    ...pasted, file: { name: 'a.eml', bytes, bareLf: 1, convert: true },
  };
  const exact: Form = { ...pasted, file: { name: 'a.eml', bytes, bareLf: 1, convert: false } };
  for (const form of [pasted, converted, exact]) {
    const { form: opened, message } = open(save(form));
    const isFile = form === exact;
    assert.equal(opened.text, pasted.text);
    assert.deepEqual(opened.file, isFile
      ? { name: 'lunch.json', bytes, bareLf: pasted.text.split('\n').length - 1, convert: false }
      : undefined);
    assert.deepEqual(opened.envelope, form.envelope);
    assert.deepEqual([opened.example, opened.dns, opened.records], [undefined, 'case', '']);
    assert.deepEqual([opened.time, opened.timeChecks, opened.rfc7489], [form.time, false, false]);
    assert.deepEqual(opened.opened?.unknownOptions, []);

    const next = requestOf(opened);
    assert.deepEqual(next.message, requestOf(form).message);
    assert.deepEqual(message, next.message);
    assert.notEqual(next.snapshot, undefined);
    assert.deepEqual(givenMessage(opened), givenMessage(form));
    assert.deepEqual(save(opened), save(form));

    const older = open(save({ ...opened, rfc7489: true }));
    assert.equal(older.form.rfc7489, true);
    // Without a CRLF, the exact bytes are one line that is no field.
    assert.equal(older.result.dmarc.reason, isFile ? 'no_from' : 'suffix_unavailable');
  }
});

// DEMO-067, DEM-008, DEM-018.
test('DEMO-067: a message that a text area would change shows as a file', () => {
  const start = octets('From: a@void.test\n\nHello');
  for (const [end, isFile] of [
    [[13, 65, 10], true], [[0xff, 10], true], [[0xc3, 0xa9, 10], false],
  ] as [number[], boolean][]) {
    const bytes = Uint8Array.from([0xef, 0xbb, 0xbf, ...start, ...end]);
    const file = { name: 'a.eml', bytes, bareLf: 3, convert: true };
    const { form } = open(save({ ...fromExample(LIST), file }));
    assert.equal(form.file !== undefined, isFile);
    assert.deepEqual(givenMessage(form), { bytes, converted: true });
  }
});

// DEMO-068, DEM-011, DEM-018.
test('DEMO-068: an example or another message takes a case away', () => {
  const form: Form = { ...open(save(withRecipients(fromExample(LIST)))).form, rfc7489: true };
  assert.equal(requestOf(form).rfc7489, true);
  assert.equal(requestOf({ ...form, dns: 'pasted' }).rfc7489, true);
  assert.equal(requestOf({ ...form, dns: 'pasted' }).snapshot, undefined);

  const example = fromExample(LIST);
  assert.deepEqual([example.opened, example.dns, example.rfc7489], [undefined, 'pasted', false]);
  const other = withFile(form, 'b.eml', MAIL);
  assert.deepEqual([other.opened, other.dns, other.rfc7489], [undefined, 'pasted', false]);
  assert.equal(other.time, undefined);
  // Without a case, the rules are the choice of the user.
  assert.equal(withFile({ ...example, rfc7489: true }, 'b.eml', MAIL).rfc7489, true);
  assert.deepEqual(other.envelope, { clientIp: '', helo: '', mailFrom: '', rcptTo: '' });
  const envelope = { ...form.envelope, helo: 'other.test' };
  const typed = withFile({ ...form, envelope, dns: 'google' }, 'b.eml', MAIL);
  assert.deepEqual([typed.envelope, typed.dns], [envelope, 'google']);
});
