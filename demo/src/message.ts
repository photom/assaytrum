// A message as octets, and its lines and header fields as the page shows them.

/** One line of a message, without its CRLF. */
export interface Line {
  /** The number of the line in the message, from 1. */
  number: number;
  /** Where the line starts in the message, in octets. */
  start: number;
  text: string;
}

/** One header field, or a line that is no field, with its folded lines. */
export interface Field {
  /** The name in lowercase, or an empty text for a line that is no field. */
  name: string;
  start: number;
  /** The octet after the field and its last CRLF. */
  end: number;
  /** The field as text, in which each octet is one character, so offsets stay octets. */
  octets: string;
}

export interface Message {
  bytes: Uint8Array;
  lines: Line[];
  /** The entries of the header section, from the top. */
  fields: Field[];
  /** The number of the empty line after the header section, or nothing without one. */
  emptyLine: number | undefined;
}

const CR = 13;
const LF = 10;

/** `text` in UTF-8 with each line break as CRLF. A text area gives each line break as LF (DEM-008). */
export function fromText(text: string): Uint8Array {
  return new TextEncoder().encode(text.replace(/\r\n|\r|\n/g, '\r\n'));
}

/** The count of LF octets without a CR before them. */
export function countBareLf(bytes: Uint8Array): number {
  let count = 0;
  for (let at = bytes.indexOf(LF); at !== -1; at = bytes.indexOf(LF, at + 1)) {
    if (at === 0 || bytes[at - 1] !== CR) {
      count += 1;
    }
  }
  return count;
}

/** `bytes` with a CR before each LF that has none (DEM-008). */
export function convertBareLf(bytes: Uint8Array): Uint8Array {
  const converted = new Uint8Array(bytes.length + countBareLf(bytes));
  let to = 0;
  for (let from = 0; from < bytes.length; from += 1) {
    const octet = bytes[from] ?? 0;
    if (octet === LF && (from === 0 || bytes[from - 1] !== CR)) {
      converted[to] = CR;
      to += 1;
    }
    converted[to] = octet;
    to += 1;
  }
  return converted;
}

/** The octets of `bytes` as text with one character for each octet. */
function octetsOf(bytes: Uint8Array): string {
  let text = '';
  for (let at = 0; at < bytes.length; at += 8192) {
    text += String.fromCharCode(...bytes.subarray(at, at + 8192));
  }
  return text;
}

/** Splits a message at each CRLF, which is the only line ending that the library knows (STR-011). */
export function splitMessage(bytes: Uint8Array): Message {
  const decoder = new TextDecoder();
  const lines: Line[] = [];
  let start = 0;
  while (start < bytes.length) {
    let end = bytes.indexOf(LF, start);
    while (end !== -1 && (end === start || bytes[end - 1] !== CR)) {
      end = bytes.indexOf(LF, end + 1);
    }
    const next = end === -1 ? bytes.length : end + 1;
    const text = decoder.decode(bytes.subarray(start, end === -1 ? next : end - 1));
    lines.push({ number: lines.length + 1, start, text });
    start = next;
  }
  const empty = lines.find((line) => line.text === '');
  return { bytes, lines, fields: splitFields(bytes, lines, empty), emptyLine: empty?.number };
}

function splitFields(bytes: Uint8Array, lines: Line[], empty: Line | undefined): Field[] {
  const fields: Field[] = [];
  const header = empty === undefined ? lines : lines.slice(0, empty.number - 1);
  for (const [index, line] of header.entries()) {
    const end = lines[index + 1]?.start ?? bytes.length;
    const last = fields.at(-1);
    if (last !== undefined && /^[ \t]/.test(line.text)) {
      last.end = end;
      continue;
    }
    // RFC 5322 §2.2 and §4.5: printable US-ASCII but for the colon, then white space and a colon.
    const name = /^([!-9;-~]+)[ \t]*:/.exec(line.text)?.[1] ?? '';
    fields.push({ name: name.toLowerCase(), start: line.start, end, octets: '' });
  }
  for (const field of fields) {
    field.octets = octetsOf(bytes.subarray(field.start, field.end));
  }
  return fields;
}

/** The numbers of the lines that hold the octets from `start` up to `end`. */
export function linesBetween(message: Message, start: number, end: number): number[] {
  const numbers: number[] = [];
  for (const [index, line] of message.lines.entries()) {
    const next = message.lines[index + 1]?.start ?? message.bytes.length;
    if (line.start < end && next > start) {
      numbers.push(line.number);
    }
  }
  return numbers;
}

/** `text` with each character that would change how the page reads made visible: controls as their
 * pictures, and the marks that turn the writing direction as their numbers. */
export function visible(text: string): string {
  return text
    .replace(/[\u0000-\u0008\u000A-\u001F]/g, (control) =>
      String.fromCharCode(0x2400 + control.charCodeAt(0)))
    .replace(/\u007F/g, '\u2421')
    .replace(/[\u0080-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g, (mark) =>
      `[U+${mark.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);
}
