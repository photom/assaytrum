// Whether a lookup sends part of an email address to a DNS provider, from the trace of a check that
// waits for it (DEM-017).

import { childNumber, childrenOf, isWithin, parentOf, stepAt, textOf } from './trace.ts';
import type { Step } from './trace.ts';

/** The reason of the temporary failure for a lookup that the user skipped. It is the only sign of a
 * skipped lookup in a trace (ADR 0130). */
export const SKIPPED = 'the user skipped the lookup';

/** A piece of a text, and whether it comes from the part before the @ of MAIL FROM. */
export interface Piece {
  text: string;
  own: boolean;
}

export interface Disclosure {
  /** The name that the provider would see. */
  name: Piece[];
  /** The term of the SPF record that asks for the name. */
  term: Piece[];
  /** The domain whose record has the term. */
  domain: string;
}

/** A character of a name, and whether it comes from the part before the @. */
interface Cell {
  char: string;
  own: boolean;
}

/** The values of the macros that the page follows (RFC 7208 §7.2). */
interface Values {
  s: Cell[];
  l: Cell[];
  o: Cell[];
  d: Cell[];
}

/** A `macro-expand`, or a character for itself (RFC 7208 §7.1). */
const TOKEN = /%\{([a-z])(\d*)(r?)([-.+,/_=]*)\}|%[%_-]|[^]/gi;
const ESCAPES: { [escape: string]: string } = { '%%': '%', '%_': ' ', '%-': '%20' };

function cellsOf(text: string, own: boolean): Cell[] {
  return [...text].map((char) => ({ char, own }));
}

function charsOf(cells: Cell[]): string {
  return cells.map(({ char }) => char).join('');
}

function isSame(left: string | undefined, right: string): boolean {
  return left?.toLowerCase() === right.toLowerCase();
}

/** The sender in `mailFrom` without its brackets and source route (RFC 5321 §4.1.2). The null
 * reverse-path has none, and SPF then takes `postmaster`, which is nobody's address. */
function senderOf(mailFrom: string): Omit<Values, 'd'> | undefined {
  const path = mailFrom.trim().replace(/^<(.*)>$/, '$1').replace(/^@[^:]*:/, '');
  const at = path.lastIndexOf('@');
  if (at <= 0) {
    return undefined;
  }
  const l = cellsOf(path.slice(0, at), true);
  const o = cellsOf(path.slice(at + 1), false);
  return { l, o, s: [...l, ...cellsOf('@', false), ...o] };
}

/** The value of a macro after its transformers (RFC 7208 §7.3). */
function transform(value: Cell[], digits: string, reverse: string, delimiters: string): Cell[] {
  let parts: Cell[][] = [[]];
  for (const cell of value) {
    if ((delimiters || '.').includes(cell.char)) {
      parts.push([]);
    } else {
      parts.at(-1)?.push(cell);
    }
  }
  if (reverse !== '') {
    parts.reverse();
  }
  parts = digits === '' ? parts : parts.slice(-Number(digits));
  return parts.flatMap((part, index) => index === 0 ? part : [{ char: '.', own: false }, ...part]);
}

/** A character of an uppercase macro, URL-escaped (RFC 7208 §7.3). A name in DNS is ASCII. */
function escaped({ char, own }: Cell): Cell[] {
  return /[A-Za-z0-9._~-]|[^\x00-\x7f]/.test(char)
    ? [{ char, own }] : cellsOf(`%${char.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`, own);
}

/** Replaces the macros in `text`. One that the page doesn't follow, such as `%{i}`, stays as it is.
 */
function expand(text: string, values: Values): { cells: Cell[]; pieces: Piece[] } {
  const cells: Cell[] = [];
  const pieces: Piece[] = [];
  for (const [token, letter, digits = '', reverse = '', delimiters = ''] of text.matchAll(TOKEN)) {
    const value = values[letter?.toLowerCase() as keyof Values] as Cell[] | undefined;
    const made = value === undefined
      ? cellsOf(ESCAPES[token] ?? token, false) : transform(value, digits, reverse, delimiters);
    const isEscaped = letter !== undefined && letter !== letter.toLowerCase();
    cells.push(...made.flatMap((cell) => isEscaped ? escaped(cell) : [cell]));
    pieces.push({ text: token, own: made.some(({ own }) => own) });
  }
  return { cells, pieces };
}

/** Joins the neighbors that agree on where they come from. */
function joined(pieces: Piece[]): Piece[] {
  const list: Piece[] = [];
  for (const { text, own } of pieces) {
    const last = list.at(-1);
    if (last?.own === own) {
      last.text += text;
    } else {
      list.push({ text, own });
    }
  }
  return list;
}

/** The `spf.target` whose name is the domain of the record with the term above `target`, or
 * nothing when that is the record of the sender's domain. */
function targetAbove(steps: Step[], target: Step): Step | undefined {
  const term = parentOf(parentOf(parentOf(target.position)));
  const above = stepAt(steps, `${term}.1`);
  return above?.code === 'spf.target' ? above : undefined;
}

/** The term that names `target`: the one with its number in the record, or `exp`. */
function termOf(steps: Step[], target: Step): string {
  const step = parentOf(target.position);
  const records = childrenOf(steps, `${parentOf(step)}.3`);
  const record = textOf(records.find((each) => each.outcome === 'selected'), 'record') ?? '';
  const terms = record.split(/ +/).filter((term) => term !== '');
  const term = terms[childNumber(step) - 4];
  return term ?? terms.find((each) => /^exp=/i.test(each)) ?? textOf(target, 'spec') ?? '';
}

interface Origin {
  /** The name of the target, which keeps the letter case of the trace. */
  name: Cell[];
  term: Piece[];
  domain: Cell[];
}

/** Where the name of `target` comes from. */
function originOf(steps: Step[], target: Step, sender: Omit<Values, 'd'>): Origin {
  const above = targetAbove(steps, target);
  const domain = above === undefined ? sender.o : originOf(steps, above, sender).name;
  const text = textOf(target, 'name') ?? '';
  const values = { ...sender, d: domain };
  const { pieces: term } = expand(termOf(steps, target), values);
  const { cells } = expand(textOf(target, 'spec') ?? '', values);
  // SPF cuts a name over 253 characters on its left (RFC 7208 §7.3).
  const cut = cells.slice(-text.length);
  const name = isSame(charsOf(cut), text)
    ? cellsOf(text, false).map((cell, index) => ({ ...cell, own: cut[index]?.own ?? false }))
    // The page can't follow the name, so all of it counts as the part when a macro held one.
    : cellsOf(text, cells.some(({ own }) => own));
  return { name, term, domain };
}

/** What a lookup of `name` tells a DNS provider about the part before the @ of `mailFrom`, or
 * nothing when the name doesn't hold it. `steps` are those that the check has written so far. */
export function disclosureOf(
  steps: Step[], mailFrom: string, name: string,
): Disclosure | undefined {
  const sender = senderOf(mailFrom);
  if (sender === undefined) {
    return undefined;
  }
  // A term without a domain-spec asks for the domain of its record, which the target of the
  // `include` or `redirect` above it already has.
  for (const target of steps) {
    if (target.code === 'spf.target' && isSame(textOf(target, 'name'), name)) {
      const origin = originOf(steps, target, sender);
      if (origin.name.some(({ own }) => own)) {
        const pieces = origin.name.map(({ char, own }) => ({ text: char, own }));
        return {
          name: joined(pieces), term: joined(origin.term), domain: charsOf(origin.domain),
        };
      }
    }
  }
  return undefined;
}

/** Whether the user skipped a lookup in the part of the trace below `position`. */
export function hasSkipped(steps: Step[], position: string): boolean {
  return steps.some((step) => step.code.startsWith('dns.')
    && textOf(step, 'description') === SKIPPED && isWithin(step.position, position));
}
