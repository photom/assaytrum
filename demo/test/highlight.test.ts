// Tests of the part of the message that the page highlights. The scenarios are in
// docs/testing/demo.md.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { EXAMPLES } from '../src/examples.ts';
import { highlight } from '../src/highlight.ts';
import type { Highlight, Part, Source } from '../src/highlight.ts';
import { splitMessage } from '../src/message.ts';
import { stepAt, textOf } from '../src/trace.ts';
import type { Step } from '../src/trace.ts';
import { envelopeOf, named, octets, resultOf } from './support.ts';
import type { Case } from './support.ts';

function sourceOf(input: Case, all = resultOf(input).all): Source {
  return { message: splitMessage(octets(input.message)), envelope: envelopeOf(input), all };
}

function at(source: Source, position: string): Step {
  const step = stepAt(source.all, position);
  assert(step !== undefined, position);
  return step;
}

/** The text of each line of the message that `parts` names, and the names of the envelope parts. */
function shown(source: Source, { parts }: Highlight): (string | undefined)[] {
  const list: Part[] = [...parts];
  return list.map((part) =>
    typeof part === 'number' ? source.message.lines[part - 1]?.text.slice(0, 12) : part);
}

// DEMO-025, DEM-013.
test('DEMO-025: a step highlights the part that it read', () => {
  const source = sourceOf(named('mailing-list'));
  const cases: [string, string, string[]][] = [
    ['2.1', 'spf.check_host', ['clientIp', 'mailFrom']],
    ['3.1.6.4', 'dkim.h_name', ['Subject: Lun']],
    ['3.1.7', 'dkim.body_hash', ['\tbh=TjKZT04m', 'See you at n', '-- ', 'Lunch list, ']],
    ['5.2.3.2', 'dmarc.identifier', ['mailFrom', 'From: Alice ']],
  ];
  for (const [position, code, expected] of cases) {
    const step = at(source, position);
    assert.equal(step.code, code);
    assert.deepEqual(shown(source, highlight(step, source)), expected);
  }
  for (const [position, code, note] of [
    ['3.1.5.1', 'dns.txt', 'This step read a DNS answer, not the message.'],
    ['5.2.2.2', 'dmarc.tag', 'This step read a DNS record, not the message.'],
  ] as const) {
    const step = at(source, position);
    assert.equal(step.code, code);
    assert.deepEqual(highlight(step, source), { parts: new Set(), note });
  }
});

// DEMO-023, DEM-012, TRC-011.
test('DEMO-023: the highlights don\'t come from the English text of a step', () => {
  for (const input of EXAMPLES) {
    const source = sourceOf(input);
    const all = source.all.map((step) => ({ ...step, text: 'x' }));
    for (const [index, step] of all.entries()) {
      assert.deepEqual(
        highlight(step, { ...source, all }), highlight(source.all[index] ?? step, source),
      );
    }
  }
});

/** The codes that a check can write, from the headings and the tables of the reference. */
function codesOfTheReference(): string[] {
  const reference = readFileSync(
    new URL('../../docs/reference/trace-codes.md', import.meta.url), 'utf8',
  );
  const codes: string[] = [];
  for (const heading of reference.match(/^###+ .*$/gm) ?? []) {
    for (const [, code = ''] of heading.matchAll(/`([a-z0-9_]+(?:\.[a-z0-9_]+)+)`/g)) {
      codes.push(code);
    }
  }
  for (const [, code = ''] of reference.matchAll(/^\| `([a-z0-9]+\.caution\.[a-z_]+)` \|/gm)) {
    codes.push(code);
  }
  // The page signs nothing yet.
  return codes.filter((code) => !/^dkim2?\.sign(\.|$)/.test(code));
}

/** Records of an SPF check that uses each kind of term. */
const TERMS = `void.test. TXT "v=spf1 a:mail.%{d} mx exists:%{i}.void.test ptr include:next.test exp=why.void.test -all"
mail.void.test. A 192.0.2.9
mail.void.test. AAAA 2001:db8::9
void.test. MX 10 mail.void.test.
9.113.0.203.in-addr.arpa. PTR mail.void.test.
next.test. TXT "v=spf1 redirect=other.next.test"
other.next.test. TXT "v=spf1 ip4:192.0.2.77"
why.void.test. TXT "%{i} may not send for %{d}"
`;

/** An SPF record with the mechanism `term` for eleven names, and an SPF record at each name. */
function eleven(term: string): string {
  const terms = [...'abcdefghijk'].map((name) => `${term}:${name}.test`);
  const records = [...'abcdefghijk'].map((name) => `${name}.test. TXT "v=spf1 -all"\n`);
  return `void.test. TXT "v=spf1 ${terms.join(' ')} -all"\n${records.join('')}`;
}

/** `message` with its first field `name` moved below its second one. */
function outOfOrder(message: string, name: string): string {
  const fields = message.split(/(?<=\r\n)(?![\t ])/);
  const [first = -1, second = -1] = [...fields.keys()]
    .filter((index) => fields[index]?.startsWith(`${name}:`));
  assert(first >= 0 && second > first, name);
  fields.splice(second, 0, ...fields.splice(first, 1));
  return fields.join('');
}

/** The messages of the page and its tests, and changes of them that reach more codes. */
function variants(): Case[] {
  const list = named('mailing-list');
  const passes = named('passes');
  const forwarder = named('dkim2-forwarder');
  const outside = { ...passes, clientIp: '203.0.113.9' };
  const exchangers = [...'abcdefghijk'].map((name) => `void.test. MX 1 ${name}.test.\n`).join('');
  const changed = (from: string, to: string): Case =>
    ({ ...passes, message: passes.message.replace(from, to) });
  return [
    list, passes, forwarder, named('three-signatures'), named('two-null-recipes'),
    outside,
    { ...outside, records: TERMS },
    { ...outside, records: TERMS, clientIp: '2001:db8::1' },
    { ...outside, records: eleven('mx') },
    { ...outside, records: eleven('include') },
    { ...outside, records: `void.test. TXT "v=spf1 mx -all"\n${exchangers}` },
    { ...outside, records: 'void.test. TXT "v=spf1 ip4:192.0.2.77"\n' },
    { ...outside, mailFrom: 'alice@localhost' },
    { ...outside, mailFrom: '<>' },
    changed('t=1800000000; h=', 't=1800000000; x=1800000030; h='),
    changed('t=1800000000; h=', 't=1800000000; l=5; h='),
    changed('t=1800000000; h=', 't=1800000000; l=500; h='),
    changed('Lunch on', 'Late lunch on'),
    changed('Lunch on', 'Lunch\ron'),
    changed('relaxed/relaxed', 'simple/simple'),
    changed('From: Alice', 'No colon here\r\nFrom: Alice'),
    changed('at noon.\r\n', 'at  noon. \r\n\r\n\r\n'),
    changed('at noon.\r\n', 'at noon.'),
    changed('See', 'S\ree'),
    { ...passes, records: `${passes.records}lunch._domainkey.void.test. TXT "p="\n` },
    { ...passes, rcptTo: '"bob"@next.test' },
    { ...passes, rcptTo: 'eve@next.test' },
    { ...passes, time: passes.time + 90 * 86400 },
    { ...forwarder, message: forwarder.message.replace('See you', 'Meet you') },
    { ...forwarder, message: outOfOrder(forwarder.message, 'DKIM2-Signature') },
    { ...list, message: 'Subject: Hi\r\n\r\nHello\r\n' },
    { ...list, message: 'Subject: Hi' },
  ];
}

/** The codes that no message above reaches. */
const UNREACHED = [
  // The page doesn't ask for these: the HELO identity, RFC 7489 mode, other limits, and a header
  // section that comes field by field.
  'dmarc.pct_ignored', 'dmarc.suffix', 'header.rebuilt', 'spf.helo', 'spf.limit.check',
  // This needs a DNS question without an answer. Pasted records answer each question.
  'dmarc.unfinished',
  // These need a message with a signature of its own.
  'dkim.caution.from_not_oversigned', 'dkim.caution.l_tag', 'dkim.caution.own_field',
  'dkim.caution.short_key', 'dkim2.added_line_ending', 'dkim2.policy', 'dkim2.policy_record',
  'dkim2.raw_line',
];

const UNKNOWN_PART = 'The trace doesn\'t say which part of the message this step read.';
const NO_RULE = 'This step read no part of the message.';

// DEMO-036, DEM-013.
test('DEMO-036: the page knows the part behind each code of the reference', () => {
  const reached = new Set<string>();
  for (const input of variants()) {
    const { all } = resultOf(input);
    const source = sourceOf(input, all);
    for (const step of all) {
      reached.add(step.code);
      const { note } = highlight(step, source);
      assert.notEqual(note, UNKNOWN_PART, `${step.position} ${step.code}`);
      assert(note !== NO_RULE || step.code === 'trace', step.code);
    }
  }
  const codes = codesOfTheReference();
  assert.deepEqual(codes.filter((code) => !reached.has(code)).sort(), [...UNREACHED].sort());

  const source = sourceOf(named('mailing-list'));
  for (const code of UNREACHED) {
    const step: Step = {
      position: '', kind: 'fact', code, outcome: undefined, params: {}, cites: [], text: '',
    };
    assert.notEqual(highlight(step, source).note, NO_RULE, code);
  }
});

// DEMO-100, DEM-013, DMC-013.
test('DEMO-100: the step of an unfinished result highlights the domain it could prove', () => {
  const source = sourceOf(named('passes'));
  const cases: [string, string[], RegExp][] = [
    ['5.2.3.2', ['mailFrom', 'From: Alice '], /the domain that SPF could prove/],
    ['5.2.3.3', ['DKIM-Signatu', 'From: Alice '], /the domain that DKIM could prove/],
  ];
  for (const [position, expected, note] of cases) {
    const step = at(source, position);
    assert.equal(step.code, 'dmarc.identifier');
    const found = highlight({ ...step, code: 'dmarc.unfinished' }, source);
    assert.deepEqual(shown(source, found), expected);
    assert.match(found.note, note);
  }
});

// DEMO-055, DEM-013, DK2-012, draft-12 §7.1.
test('DEMO-055: a policy step highlights the From field of its own version', () => {
  const forwarder = named('dkim2-forwarder');
  const source = sourceOf(forwarder);
  const versions = source.all.filter((step) => step.code === 'dkim2.from_version');
  assert.equal(versions.length, 2);
  // The first version gets its From field from a recipe here, as after a list that changed it.
  const all = source.all.map((step) => {
    const line = source.message.lines[Number(step.params['line']) - 1];
    const isFrom = step.code === 'dkim2.taken_field' && step.position.startsWith('4.5.1.')
      && line?.text.startsWith('From:') === true;
    return isFrom ? { ...step, params: { source: 'recipe' } } : step;
  });
  const notes = versions.map((version) => {
    const read = { ...version, outcome: 'authentic' };
    const policy: Step = { ...read, position: `${version.position}.1`, code: 'dkim2.policy' };
    const steps = [...all.filter((step) => step !== version), read, policy];
    const found = highlight(policy, { ...source, all: steps });
    assert.deepEqual(found, highlight(read, { ...source, all: steps }));
    return found.note;
  });
  assert.match(notes[0] ?? '', /comes from a recipe/);
  assert.match(notes[1] ?? '', /^Highlighted: the From field/);
});

// DEMO-108, DEM-013, DK2-003, RFC 5322 §3.6.
test('DEMO-108: the caution about the order of the DKIM2 fields highlights the kind it names', () => {
  const forwarder = named('dkim2-forwarder');
  for (const [name, line] of [
    ['DKIM2-Signature', 'DKIM2-Signat'], ['Message-Instance', 'Message-Inst'],
  ] as const) {
    const source = sourceOf({ ...forwarder, message: outOfOrder(forwarder.message, name) });
    const cautions = source.all.filter((step) => step.code === 'dkim2.caution.field_order');
    assert.equal(cautions.length, 1);
    const found = highlight(at(source, cautions[0]?.position ?? ''), source);
    const starts = shown(source, found).filter((text) => !text?.startsWith('\t'));
    assert.deepEqual(starts, [line, line]);
    assert.match(found.note, new RegExp(`the ${name} fields, which are out of order`));
  }
  assert(!sourceOf(forwarder).all.some((step) => step.code === 'dkim2.caution.field_order'));
});

// DEMO-037, DEM-013, HDR-004, RFC 5322 §2.2.
test('DEMO-037: a header line that is no field is found by its line in the message', () => {
  const passes = named('passes');
  const message = passes.message.replace('From: Alice', 'No colon\r\nFrom: Alice');
  const source = sourceOf({ ...passes, message });
  const malformed = source.all.find((step) => step.code === 'header.malformed');
  assert(malformed !== undefined);
  assert.deepEqual(shown(source, highlight(malformed, source)), ['No colon']);
  const caution = source.all.find((step) => step.code === 'dkim2.caution.not_a_field');
  assert(caution !== undefined);
  assert.deepEqual(shown(source, highlight(caution, source)), ['No colon']);
  const from = source.all.find((step) =>
    step.code === 'dkim2.taken_field' && textOf(step, 'field')?.startsWith('from:'));
  assert(from !== undefined);
  assert.deepEqual(shown(source, highlight(from, source)), ['From: Alice ']);
});
