// What the check screen holds, and the message that a check gets from it.

import { EXAMPLES } from './examples.ts';
import type { Example } from './examples.ts';
import { convertBareLf, countBareLf } from './message.ts';
import type { Envelope } from './model.ts';
import type { Request } from './run.ts';
import type { Signed } from './sign.ts';

/** An opened file. The page hands its octets over unchanged unless the user converts them. */
export interface OpenedFile {
  name: string;
  bytes: Uint8Array;
  /** The LF octets without a CR before them (DEM-008). */
  bareLf: number;
  convert: boolean;
}

/** What the page keeps of an opened case (DEM-018). */
export interface OpenedCase {
  name: string;
  envelope: Envelope;
  /** The DNS answers (DNS-004). */
  snapshot: Uint8Array | undefined;
  /** The options that the page doesn't know (ADR 0131). */
  unknownOptions: string[];
}

/** The message as the user gave it. */
export interface GivenMessage {
  bytes: Uint8Array;
  /** Whether a check gets it with a CR before each LF that has none (DEM-008). */
  converted: boolean;
}

export type DnsSource = 'case' | 'pasted' | 'cloudflare' | 'google';

export interface Form {
  example: string | undefined;
  /** What the message box shows. */
  text: string;
  file: OpenedFile | undefined;
  opened: OpenedCase | undefined;
  envelope: Envelope;
  dns: DnsSource;
  records: string;
  /** The verification time that an example or a case brings, or nothing for the current time
   * (DEM-011). */
  time: number | undefined;
  timeChecks: boolean;
  /** Whether DMARC follows RFC 7489 in place of RFC 9989 (DMC-001). */
  rfc7489: boolean;
}

export const NO_ENVELOPE: Envelope = { clientIp: '', helo: '', mailFrom: '', rcptTo: '' };

export const EMPTY_FORM: Form = {
  example: undefined, text: '', file: undefined, opened: undefined, envelope: NO_ENVELOPE,
  dns: 'pasted', records: '', time: undefined, timeChecks: true, rfc7489: false,
};

export function fromExample(example: Example): Form {
  return {
    example: example.id,
    text: example.message.replaceAll('\r\n', '\n'),
    file: undefined,
    opened: undefined,
    envelope: {
      clientIp: example.clientIp, helo: example.helo, mailFrom: example.mailFrom,
      rcptTo: example.rcptTo,
    },
    dns: 'pasted',
    records: example.records,
    time: example.time,
    timeChecks: true,
    rfc7489: false,
  };
}

/** The form that checks a signed message with the record of its key, and no other (DEM-019). */
export function fromSigned({ message, record, envelope }: Signed): Form {
  const text = new TextDecoder().decode(message).replaceAll('\r\n', '\n');
  return { ...EMPTY_FORM, text, envelope, records: record };
}

/** Whether the form still has the envelope of an example or of the opened case. */
function hasBorrowedEnvelope({ envelope, opened }: Form): boolean {
  const { clientIp, helo, mailFrom, rcptTo } = envelope;
  const lenders: Envelope[] = opened === undefined ? EXAMPLES : [opened.envelope];
  return lenders.some((each) => each.clientIp === clientIp && each.helo === helo
    && each.mailFrom === mailFrom && each.rcptTo === rcptTo);
}

/** The form with an opened file. A case goes, and so do an envelope or records that still are those of
 * an example or a case, since they say nothing about the message of the file. */
export function withFile(form: Form, name: string, bytes: Uint8Array): Form {
  const bareLf = countBareLf(bytes);
  const hasExampleRecords = EXAMPLES.some((each) => each.records === form.records);
  return {
    ...form,
    example: undefined,
    time: undefined,
    text: new TextDecoder().decode(bytes),
    file: { name, bytes, bareLf, convert: bareLf > 0 },
    opened: undefined,
    envelope: hasBorrowedEnvelope(form) ? NO_ENVELOPE : form.envelope,
    dns: form.dns === 'case' ? 'pasted' : form.dns,
    // The rules of a case go with it.
    rfc7489: form.opened === undefined && form.rfc7489,
    records: hasExampleRecords ? '' : form.records,
  };
}

/** The message in the form. A text area gives each line break as LF. */
export function givenMessage({ file, text }: Form): GivenMessage {
  return file === undefined
    ? { bytes: new TextEncoder().encode(text), converted: true }
    : { bytes: file.bytes, converted: file.convert };
}

/** What the library gets for the form. */
export function requestOf(form: Form): Request {
  const { bytes, converted } = givenMessage(form);
  return {
    message: converted ? convertBareLf(bytes) : bytes,
    envelope: form.envelope,
    records: form.records,
    snapshot: form.dns === 'case' ? form.opened?.snapshot : undefined,
    time: form.time ?? Math.floor(Date.now() / 1000),
    timeChecks: form.timeChecks,
    rfc7489: form.rfc7489,
  };
}
