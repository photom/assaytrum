// What the tests share: the bindings, the messages, and one check of a message.

import { readFileSync } from 'node:fs';

import { EXAMPLES } from '../src/examples.ts';
import type { Example } from '../src/examples.ts';
import type { Envelope, Result } from '../src/model.ts';
import { runCheck } from '../src/run.ts';
import type { Outcome, Request } from '../src/run.ts';
import { initSync } from '../src/wasm/assaytrum_wasm.js';
import messages from './messages.json' with { type: 'json' };

initSync({
  module: readFileSync(new URL('../src/wasm/assaytrum_wasm_bg.wasm', import.meta.url)),
});

/** A message with its envelope, its records and the time of its check. */
export type Case = Omit<Example, 'label'>;

const CASES: Case[] = [...EXAMPLES, ...messages];

/** The example of the page or the message of `messages.json` with the name `id`. */
export function named(id: string): Case {
  const found = CASES.find((each) => each.id === id);
  if (found === undefined) {
    throw new Error(`no message ${id}`);
  }
  return found;
}

export function envelopeOf({ clientIp, helo, mailFrom, rcptTo }: Case): Envelope {
  return { clientIp, helo, mailFrom, rcptTo };
}

export const octets = (text: string): Uint8Array => new TextEncoder().encode(text);

export function requestOf(input: Case): Request {
  return {
    message: octets(input.message), envelope: envelopeOf(input), records: input.records,
    snapshot: undefined, time: input.time, timeChecks: true, rfc7489: false,
  };
}

export function run(input: Case): Outcome {
  return runCheck(requestOf(input));
}

/** The result of a check that has one. */
export function resultOf(input: Case): Result {
  const outcome = run(input);
  if ('failure' in outcome) {
    throw new Error(outcome.failure.text);
  }
  return outcome.result;
}
