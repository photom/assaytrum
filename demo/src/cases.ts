// A check as a file that a user saves or opens (DEM-004, DEM-018, ADR 0131).

import type { Form, GivenMessage } from './form.ts';
import { countBareLf } from './message.ts';
import type { Envelope, Result } from './model.ts';
import { failureFrom, inputOf, takeResult } from './run.ts';
import type { Failure, Request } from './run.ts';
import { SavedCase, saveCase } from './wasm/assaytrum_wasm.js';
import type { CheckInput } from './wasm/assaytrum_wasm.js';

/** The bytes of a case, or why the check has none. */
export type CaseFile = { bytes: Uint8Array } | { failure: Failure };

/** A case that the page checked again. */
export interface Replay {
  form: Form;
  message: Uint8Array;
  result: Result;
}

/** The case of the check with `request`, which came from the message `given`. */
export function caseOf(given: GivenMessage, request: Request, result: Result): CaseFile {
  const input = inputOf(request);
  try {
    return { bytes: saveCase(given.bytes, given.converted, input, result.events) };
  } catch (error) {
    return failureFrom(error);
  } finally {
    input.free();
  }
}

/** Opens the case in the file `name`, and checks its message with the DNS answers of the case. */
export function openCase(name: string, bytes: Uint8Array): Replay | { failure: Failure } {
  let saved: SavedCase | undefined;
  let input: CheckInput | undefined;
  try {
    saved = new SavedCase(bytes);
    input = saved.input();
    const result = takeResult(saved.check());
    return { form: formOf(name, saved, input), message: saved.checkedMessage, result };
  } catch (error) {
    return failureFrom(error);
  } finally {
    input?.free();
    saved?.free();
  }
}

function formOf(name: string, saved: SavedCase, input: CheckInput): Form {
  const bytes = saved.message;
  const convert = saved.converted;
  const pasted = convert ? asPasted(bytes) : undefined;
  const envelope: Envelope = {
    clientIp: input.client_ip ?? '', helo: input.helo ?? '', mailFrom: input.mail_from ?? '',
    rcptTo: input.rcpt_to.join(', '),
  };
  return {
    example: undefined,
    text: pasted ?? new TextDecoder().decode(bytes),
    file: pasted === undefined
      ? { name, bytes, bareLf: countBareLf(bytes), convert } : undefined,
    opened: { name, envelope, snapshot: input.snapshot, unknownOptions: saved.unknownOptions },
    envelope,
    dns: 'case',
    records: '',
    time: Number(input.time),
    timeChecks: input.time_checks,
    rfc7489: input.rfc7489,
  };
}

/** The text that a text area gives back as the same octets, if there is one: UTF-8 without a CR. */
function asPasted(bytes: Uint8Array): string | undefined {
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    return text.includes('\r') ? undefined : text;
  } catch {
    return undefined;
  }
}
