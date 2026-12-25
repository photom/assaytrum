// Which part of the message or the envelope a step read (DEM-013).

import { dkim2Field } from './dkim2.ts';
import { linesBetween } from './message.ts';
import type { Field, Message } from './message.ts';
import type { Envelope } from './model.ts';
import {
  childNumber, childrenOf, countOf, isWithin, parentOf, placesOf, positionOf, stepAt, textOf,
} from './trace.ts';
import type { Step } from './trace.ts';

/** A line of the message by its number, or a line of the envelope. */
export type Part = number | keyof Envelope;

export interface Highlight {
  parts: ReadonlySet<Part>;
  /** The sentence above the message. */
  note: string;
}

/** The steps that read a DNS answer or a record. */
const DNS_CODES = [
  'dns.', 'spf.record', 'spf.records', 'spf.parse', 'spf.default', 'spf.explanation', 'spf.limit.',
  'dkim.key_record', 'dkim.caution.several_key_records', 'dkim2.key_record',
  'dkim2.policy_record', 'dmarc.query', 'dmarc.txt_record', 'dmarc.record', 'dmarc.tag',
  'dmarc.policy', 'dmarc.pct_ignored', 'dmarc.suffix',
];

/** What the rules below read: the message, the envelope and every step of the full level. */
export interface Source {
  message: Message;
  envelope: Envelope;
  all: Step[];
}

function isDkim2Field(field: Field): boolean {
  return field.name === 'dkim2-signature' || field.name === 'message-instance';
}

function linesOf(message: Message, fields: (Field | undefined)[]): Part[] {
  const parts: Part[] = [];
  for (const field of fields) {
    if (field !== undefined) {
      parts.push(...linesBetween(message, field.start, field.end));
    }
  }
  return parts;
}

function fieldsNamed(message: Message, name: string): Field[] {
  return message.fields.filter((field) => field.name === name);
}

/** The entry of the header section whose first line has the number `line`. The lines of the header
 * section are the first ones of the message, so both count the same. */
function fieldAt(message: Message, line: number | undefined): Field | undefined {
  const start = message.lines[(line ?? 0) - 1]?.start;
  return message.fields.find((field) => field.start === start);
}

/** The lines of the body, or those that `numbers` names, counted from 1 in the body. */
function bodyLines(message: Message, numbers?: number[]): Part[] {
  const before = message.emptyLine ?? message.lines.length;
  const body = message.lines.slice(before).map((line) => line.number);
  return numbers === undefined ? body : body.filter((line) => numbers.includes(line - before));
}

/** The lines of `field` that hold the tag `name`, whose steps are the children of `list`. */
function tagLines(
  source: Source, field: Field | undefined, list: string, names: string[],
): Part[] {
  const parts: Part[] = [];
  for (const tag of childrenOf(source.all, list)) {
    const name = textOf(tag, 'name');
    if (field !== undefined && name !== undefined && names.includes(name)) {
      parts.push(...tagRange(source.message, field, tag));
    }
  }
  return parts;
}

/** The lines of the value of `tag`, whose range counts octets from the start of the field. */
function tagRange(message: Message, field: Field, tag: Step): Part[] {
  const start = countOf(tag, 'start');
  const end = countOf(tag, 'end');
  if (start === undefined || end === undefined) {
    return linesOf(message, [field]);
  }
  return linesBetween(message, field.start + start, field.start + Math.max(end, start + 1));
}

/** The part of the envelope that names the sender: MAIL FROM, or HELO when MAIL FROM is empty. */
function senderPart(envelope: Envelope): Part {
  return envelope.mailFrom.trim() === '<>' ? 'helo' : 'mailFrom';
}

function none(note: string): Highlight {
  return { parts: new Set(), note };
}

function mark(parts: Part[], note: string): Highlight {
  return parts.length === 0
    ? none('The trace doesn\'t say which part of the message this step read.')
    : { parts: new Set(parts), note: `Highlighted: ${note}` };
}

function spf(step: Step, source: Source): Highlight {
  const sender = senderPart(source.envelope);
  // A term or a target below an include belongs to a record of another domain.
  if (step.position.split('.').length > 3 || step.code === 'spf.target') {
    return mark(['clientIp'], 'the address that sent the message.');
  }
  if (step.code === 'spf.domain_invalid') {
    return mark([sender], 'the name that SPF took the domain from.');
  }
  return mark(
    ['clientIp', sender],
    'the address that sent the message, and the domain SPF checked it against.',
  );
}

function dkim(step: Step, source: Source): Highlight {
  const { message, all } = source;
  const fields = fieldsNamed(message, 'dkim-signature');
  if (step.code === 'dkim.verify') {
    return fields.length === 0
      ? none('The message has no DKIM-Signature field, so there is nothing to highlight.')
      : mark(linesOf(message, fields), 'the DKIM-Signature fields.');
  }
  const signature = step.position.split('.').slice(0, 2).join('.');
  const field = fields[childNumber(signature) - 1];
  const domain = textOf(stepAt(all, signature), 'domain');
  const tags = `${signature}.1`;
  const body = (): Highlight => mark(
    [...tagLines(source, field, tags, ['bh', 'l']), ...bodyLines(message)],
    'the body, and the line with bh=, its hash when it was signed. The hash can\'t show which line changed.',
  );
  switch (step.code) {
    case 'dkim.signature':
      return mark(linesOf(message, [field]), domain === undefined
        ? 'a signature without a domain.' : `the signature of ${domain}.`);
    case 'dkim.tag':
      return field === undefined
        ? mark([], '')
        : mark(tagRange(message, field, step), `the line with ${textOf(step, 'name') ?? ''}=.`);
    case 'dkim.expiration':
      return mark(tagLines(source, field, tags, ['x']), 'the line with x=, the time of expiry.');
    case 'dkim.timestamp':
      return mark(tagLines(source, field, tags, ['t']), 'the line with t=, the time of signing.');
    case 'dkim.key':
      return mark(
        tagLines(source, field, tags, ['d', 's']), 'd= and s=, which name the key record in DNS.',
      );
    case 'dkim.header_hash':
    case 'dkim.verification':
    case 'dkim.header_changed': {
      const signed = signedFields(source, `${signature}.6`);
      return step.code === 'dkim.header_hash'
        ? mark(linesOf(message, signed), 'the fields that h= names and the header hash covers.')
        : mark(
          [...linesOf(message, signed), ...tagLines(source, field, tags, ['b'])],
          'the signed fields, and the line with b=, the signature over them.',
        );
    }
    case 'dkim.h_name': {
      const named = signedField(source, step);
      return named === undefined
        ? none('No field of this name is left, so the step read nothing.')
        : mark(linesOf(message, [named]), 'the field that this name in h= selects.');
    }
    case 'dkim.signature_field':
      return mark(
        linesOf(message, [field]), 'the signature field, which goes into the header hash last.',
      );
    case 'dkim.body_hash':
    case 'dkim.l_exceeds':
    case 'dkim.caution.l_tag':
      return body();
    case 'dkim.caution.from_not_oversigned':
      return mark(
        [...tagLines(source, field, tags, ['h']), ...linesOf(message, fieldsNamed(message, 'from'))],
        'the line with h=, and the From field.',
      );
    case 'dkim.caution.short_key':
      return mark(tagLines(source, field, tags, ['d', 's']), 'd= and s=, which name the key.');
    default:
      return mark(linesOf(message, [field]), 'the signature that this step belongs to.');
  }
}

/** The field that a `dkim.h_name` step selected: the n-th of its name from the bottom. */
function signedField(source: Source, step: Step): Field | undefined {
  const name = textOf(step, 'name')?.trim().toLowerCase();
  const instance = countOf(step, 'instance');
  return name === undefined || instance === undefined
    ? undefined
    : fieldsNamed(source.message, name).at(-instance);
}

function signedFields(source: Source, headerHash: string): (Field | undefined)[] {
  return childrenOf(source.all, headerHash).map((step) => signedField(source, step));
}

/** The header fields of the DKIM2 fields, in the order of the `dkim2.field` steps. */
function dkim2FieldOf(source: Source, step: Step | undefined): Field | undefined {
  return step === undefined
    ? undefined
    : source.message.fields.filter(isDkim2Field)[childNumber(step.position) - 1];
}

/** The lines of the tags `names` in the signature or the instance with the number `number`. */
function dkim2Tags(
  source: Source, kind: 'signature' | 'message_instance', number: string | undefined,
  names: string[],
): Part[] {
  const step = dkim2Field(source.all, kind, number);
  return step === undefined
    ? [] : tagLines(source, dkim2FieldOf(source, step), step.position, names);
}

function dkim2(step: Step, source: Source): Highlight {
  const { message, all } = source;
  const fields = message.fields.filter(isDkim2Field);
  if (fields.length === 0) {
    return none('The message has no DKIM2 fields, so there is nothing to highlight.');
  }
  const signatures = fieldsNamed(message, 'dkim2-signature');
  const number = textOf(step, 'number');
  const owner = (code: string): Step | undefined =>
    all.find((each) => each.code === code && isWithin(step.position, each.position));
  switch (step.code) {
    case 'dkim2.field':
      return mark(linesOf(message, [dkim2FieldOf(source, step)]), 'the field that this step checked.');
    case 'dkim2.caution.field_order':
      return textOf(step, 'kind') === 'signature'
        ? mark(linesOf(message, signatures), 'the DKIM2-Signature fields, which are out of order.')
        : mark(
          linesOf(message, fieldsNamed(message, 'message-instance')),
          'the Message-Instance fields, which are out of order.',
        );
    case 'dkim2.tag': {
      const field = dkim2FieldOf(source, stepAt(all, parentOf(step.position)));
      return field === undefined
        ? mark([], '')
        : mark(tagRange(message, field, step), `the line with ${textOf(step, 'name') ?? ''}=.`);
    }
    case 'dkim2.timestamps':
    case 'dkim2.timestamp': {
      const numbers = step.code === 'dkim2.timestamp'
        ? [number] : childrenOf(all, step.position).map((each) => textOf(each, 'number'));
      return mark(
        numbers.flatMap((each) => dkim2Tags(source, 'signature', each, ['t'])),
        'the lines with t=, the times of signing.',
      );
    }
    case 'dkim2.custody':
    case 'dkim2.signatures':
      return mark(linesOf(message, signatures), 'the DKIM2-Signature fields.');
    case 'dkim2.envelope':
      return mark(
        ['mailFrom', 'rcptTo', ...dkim2Tags(source, 'signature', number, ['mf', 'rt', 'nd'])],
        'MAIL FROM and RCPT TO, and the lines where the last signer wrote them down.',
      );
    case 'dkim2.domain_match':
      return mark(
        dkim2Tags(source, 'signature', number, ['d', 'mf']),
        'd=, the domain that signs, and mf=, the MAIL FROM it wrote down.',
      );
    case 'dkim2.link':
      return mark([
        ...dkim2Tags(source, 'signature', number, ['d', 'mf']),
        ...dkim2Tags(source, 'signature', textOf(step, 'below'), ['rt', 'nd']),
      ], 'the sender of one signature, and the recipient of the signature below it.');
    case 'dkim2.signature':
      return mark(
        linesOf(message, [dkim2FieldOf(source, dkim2Field(all, 'signature', number))]),
        'the signature that this step checked.',
      );
    case 'dkim2.sig_set':
    case 'dkim2.key': {
      const signature = textOf(owner('dkim2.signature'), 'number');
      return mark(dkim2Tags(source, 'signature', signature, ['d', 's']), step.code === 'dkim2.key'
        ? 'd= and s=, which name the key record in DNS.'
        : 's=, which holds the signature, and d=, the domain that signs.');
    }
    case 'dkim2.from':
      return mark(linesOf(message, fieldsNamed(message, 'from')), `the ${fromText(message)}.`);
    case 'dkim2.from_version':
      return fromVersion(step, source);
    case 'dkim2.policy': {
      // The policy is that of the From domain in one version, whose step stands above.
      const version = stepAt(all, parentOf(step.position));
      return version === undefined ? mark([], '') : fromVersion(version, source);
    }
    case 'dkim2.null_recipe':
      return mark(
        dkim2Tags(source, 'message_instance', number, ['r']),
        'the recipe that says nobody can rebuild the earlier body.',
      );
    default:
      break;
  }
  const instance = owner('dkim2.instance');
  return instance === undefined
    ? mark(linesOf(message, fields), 'the DKIM2 fields.')
    : dkim2Version(step, instance, source);
}

/** A step that checks the version of the message that `instance` describes. */
function dkim2Version(step: Step, instance: Step, source: Source): Highlight {
  const { message, all } = source;
  const number = textOf(instance, 'number');
  const line = countOf(step, 'line');
  switch (step.code) {
    case 'dkim2.instance':
      return mark(
        linesOf(message, [dkim2FieldOf(source, dkim2Field(all, 'message_instance', number))]),
        'the Message-Instance field that describes this version of the message.',
      );
    case 'dkim2.header_hash':
      return mark(linesOf(message, takenFields(source, instance)), childrenOf(all, step.position)
        .some((each) => each.params['source'] === 'recipe')
        ? 'the fields in this hash. Others come from a recipe, which holds their earlier text.'
        : 'the fields in this hash.');
    case 'dkim2.taken_field':
      return line === undefined
        ? none('This field comes from a recipe. The trace doesn\'t say which Message-Instance field holds it.')
        : mark(linesOf(message, [fieldAt(message, line)]), 'the field that this hash took.');
    case 'dkim2.left_out_line':
    case 'dkim2.caution.not_a_field':
      return mark(
        linesOf(message, [
          fieldAt(message, line ?? countOf(stepAt(all, parentOf(step.position)), 'line')),
        ]),
        'the line that this hash leaves out.',
      );
    case 'dkim2.body_hash':
      return isBodyRebuilt(all, instance)
        ? none('This version of the body was rebuilt from recipes, so the message doesn\'t hold it.')
        : mark(bodyLines(message), 'the body.');
    case 'dkim2.hash_set':
      return mark(
        dkim2Tags(source, 'message_instance', number, ['h']),
        'the line with h=, the hashes that the signer wrote down.',
      );
    case 'dkim2.recipe':
    case 'dkim2.recipe_step':
      return mark(
        dkim2Tags(source, 'message_instance', number, ['r']),
        'the line with r=, the recipe that leads back to the version before.',
      );
    default:
      return placed(step, source);
  }
}

/** The fields of the message that the header hash of `instance` took. */
function takenFields(source: Source, instance: Step): (Field | undefined)[] {
  const fields: (Field | undefined)[] = [];
  for (const taken of source.all) {
    const line = countOf(taken, 'line');
    if (taken.code === 'dkim2.taken_field' && line !== undefined
      && isWithin(taken.position, instance.position)) {
      fields.push(fieldAt(source.message, line));
    }
  }
  return fields;
}

/** Whether a recipe above `instance` rebuilt the body of its version. */
function isBodyRebuilt(all: Step[], instance: Step): boolean {
  return all.some((step) => step.code === 'dkim2.recipe' && step.params['kind'] === 'body'
    && childNumber(parentOf(step.position)) > childNumber(instance.position));
}

function fromText(message: Message): string {
  return fieldsNamed(message, 'from').length > 1 ? 'From fields' : 'From field';
}

/** The From fields of the version that a `dkim2.from_version` step read. */
function fromVersion(step: Step, source: Source): Highlight {
  if (step.outcome === 'unchanged' || step.outcome === 'unsigned') {
    return none('This step didn\'t read the version, so there is nothing to highlight.');
  }
  // Version k is the k-th lowest m=, as in the steps of dkim2.hashes.
  const instance = source.all.filter((each) =>
    each.code === 'dkim2.instance')[childNumber(step.position) - 1];
  const taken = instance === undefined ? [] : takenFields(source, instance);
  const signer = dkim2Tags(source, 'signature', textOf(step, 'number'), ['d']);
  const from = linesOf(source.message, taken.filter((field) => field?.name === 'from'));
  return from.length === 0
    ? none('The From field of this version comes from a recipe, so the message doesn\'t hold it.')
    : mark([...from, ...signer], 'the From field, and d= of the signature that has to fit it.');
}

function dmarc(step: Step, source: Source): Highlight {
  const { message, all } = source;
  const from = fieldsNamed(message, 'from');
  const fromLines = linesOf(message, from);
  if (step.code === 'dmarc.mailbox') {
    const field = from[(countOf(step, 'field') ?? 0) - 1];
    return mark(linesOf(message, [field]), 'the From field. DMARC protects the domain in it.');
  }
  if (step.code === 'dmarc.identifier' || step.code === 'dmarc.unfinished') {
    const verb = step.code === 'dmarc.identifier' ? 'proved' : 'could prove';
    const position = positionOf(step, 'result') ?? '';
    const signature = stepAt(all, position);
    if (signature?.code !== 'dkim.signature') {
      return mark(
        [senderPart(source.envelope), ...fromLines],
        `the domain that SPF ${verb}, and the domain in From.`,
      );
    }
    const field = fieldsNamed(message, 'dkim-signature')[childNumber(position) - 1];
    return mark(
      [...tagLines(source, field, `${position}.1`, ['d']), ...fromLines],
      `d=, the domain that DKIM ${verb}, and the domain in From.`,
    );
  }
  return from.length === 0
    ? none('The message has no From field, so there is nothing to highlight.')
    : mark(fromLines, `the ${fromText(message)}. DMARC protects the domain in From.`);
}

/** A step that names its lines itself, in the header section or in the body. */
function placed(step: Step, source: Source): Highlight {
  const { message } = source;
  const line = countOf(step, 'line');
  switch (step.code) {
    case 'header.section':
      return mark(linesOf(message, message.fields), 'the header section.');
    case 'header.malformed':
      return mark(linesOf(message, [fieldAt(message, line)]), 'the line that isn\'t a header field.');
    case 'header.no_line_ending':
      return mark(line === undefined ? [] : [line], 'the last line, which has no CRLF.');
    case 'header.bare_cr_lf':
      return mark(placesOf(step), 'the first lines with a bare CR or LF.');
    case 'dkim2.raw_line':
    case 'dkim2.added_line_ending':
      return mark(bodyLines(message, line === undefined ? [] : [line]), 'the line that the step read.');
    case 'body.crlf_added':
      return mark(bodyLines(message).slice(-1), 'the last line, which has no CRLF.');
    default:
      return mark(
        bodyLines(message, placesOf(step)), 'the first lines that this step found, up to 16 of them.',
      );
  }
}

/** The part of the message or the envelope that `step` read. */
export function highlight(step: Step, source: Source): Highlight {
  const { code } = step;
  if (DNS_CODES.some((each) => code === each || (each.endsWith('.') && code.startsWith(each)))) {
    return none(code.startsWith('dns.')
      ? 'This step read a DNS answer, not the message.'
      : 'This step read a DNS record, not the message.');
  }
  const group = code.slice(0, code.indexOf('.') === -1 ? code.length : code.indexOf('.'));
  switch (group) {
    case 'spf':
      return spf(step, source);
    case 'dkim':
      return dkim(step, source);
    case 'dkim2':
      return dkim2(step, source);
    case 'dmarc':
      return dmarc(step, source);
    case 'header':
    case 'body':
      return placed(step, source);
    default:
      return none('This step read no part of the message.');
  }
}

