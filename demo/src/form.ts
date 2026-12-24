// What the check screen holds, and the message that a check gets from it.

import { EXAMPLES } from './examples.ts';
import type { Example } from './examples.ts';
import { convertBareLf, countBareLf, fromText } from './message.ts';
import type { Envelope } from './model.ts';

/** An opened file. The page hands its octets over unchanged unless the user converts them. */
export interface OpenedFile {
  name: string;
  bytes: Uint8Array;
  /** The LF octets without a CR before them (DEM-008). */
  bareLf: number;
  convert: boolean;
}

export type DnsSource = 'pasted' | 'cloudflare' | 'google';

export interface Form {
  example: string | undefined;
  /** What the message box shows. */
  text: string;
  file: OpenedFile | undefined;
  envelope: Envelope;
  dns: DnsSource;
  records: string;
  /** The verification time that an example brings, or nothing for the current time (DEM-011). */
  time: number | undefined;
  timeChecks: boolean;
}

export const NO_ENVELOPE: Envelope = { clientIp: '', helo: '', mailFrom: '', rcptTo: '' };

export function fromExample(example: Example): Form {
  return {
    example: example.id,
    text: example.message.replaceAll('\r\n', '\n'),
    file: undefined,
    envelope: {
      clientIp: example.clientIp, helo: example.helo, mailFrom: example.mailFrom,
      rcptTo: example.rcptTo,
    },
    dns: 'pasted',
    records: example.records,
    time: example.time,
    timeChecks: true,
  };
}

/** The form with an opened file. An envelope or records that still are those of an example go, since
 * they say nothing about the message of the file. */
export function withFile(form: Form, name: string, bytes: Uint8Array): Form {
  const bareLf = countBareLf(bytes);
  const { clientIp, helo, mailFrom, rcptTo } = form.envelope;
  const hasExampleEnvelope = EXAMPLES.some((each) => each.clientIp === clientIp
    && each.helo === helo && each.mailFrom === mailFrom && each.rcptTo === rcptTo);
  const hasExampleRecords = EXAMPLES.some((each) => each.records === form.records);
  return {
    ...form,
    example: undefined,
    time: undefined,
    text: new TextDecoder().decode(bytes),
    file: { name, bytes, bareLf, convert: bareLf > 0 },
    envelope: hasExampleEnvelope ? NO_ENVELOPE : form.envelope,
    records: hasExampleRecords ? '' : form.records,
  };
}

/** The octets that the library gets. */
export function messageOf(form: Form): Uint8Array {
  if (form.file === undefined) {
    return fromText(form.text);
  }
  return form.file.convert ? convertBareLf(form.file.bytes) : form.file.bytes;
}

/** The verification time, in seconds since 1970. */
export function timeOf(form: Form): number {
  return form.time ?? Math.floor(Date.now() / 1000);
}
