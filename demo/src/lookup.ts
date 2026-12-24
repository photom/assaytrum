// A check whose DNS answers come from a DNS-over-HTTPS server (DEM-016, DEM-017, ADR 0130).

import { SKIPPED, disclosureOf } from './disclosure.ts';
import type { Disclosure } from './disclosure.ts';
import type { Provider } from './providers.ts';
import { failureFrom, inputOf, takeResult } from './run.ts';
import type { Outcome, Request } from './run.ts';
import { readStep } from './trace.ts';
import { LookupCheck } from './wasm/assaytrum_wasm.js';
import type { Lookup } from './wasm/assaytrum_wasm.js';

/** The time that a lookup may take, in milliseconds. */
const TIME_LIMIT = 10_000;
/** The size of the largest DNS message (RFC 8484 §6). */
const SIZE_LIMIT = 65_535;

export interface Decision {
  /** Whether the name may go out. */
  send: boolean;
  /** Whether the decision stands for the rest of the check. */
  forRest: boolean;
}

export interface Listener {
  /** Says which names went out and have no response yet. */
  names: (names: string[]) => void;
  /** Asks the user about a name that holds the part before the @ of MAIL FROM. */
  ask: (disclosure: Disclosure) => Promise<Decision>;
}

/** What came back for a lookup: an HTTP response, or the reason why there is none. */
type Reply = { status: number; mediaType: string; body: Uint8Array } | { reason: string };

/** The body of `response`, or nothing when it is larger than a DNS message can be. */
async function bodyOf(response: Response): Promise<Uint8Array | undefined> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = response.body?.getReader();
  for (let part = await reader?.read(); part?.value !== undefined; part = await reader?.read()) {
    size += part.value.length;
    if (size > SIZE_LIMIT) {
      await reader?.cancel();
      return undefined;
    }
    chunks.push(part.value);
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    body.set(chunk, at);
    at += chunk.length;
  }
  return body;
}

/** Sends the GET request of a lookup. */
async function send(url: string, stop: AbortSignal): Promise<Reply> {
  const late = AbortSignal.timeout(TIME_LIMIT);
  try {
    const response = await fetch(url, {
      headers: { accept: 'application/dns-message' },
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.any([stop, late]),
    });
    const body = response.ok ? await bodyOf(response) : new Uint8Array();
    return body === undefined
      ? { reason: `the response has more than ${SIZE_LIMIT.toLocaleString('en')} octets` }
      : { status: response.status, mediaType: response.headers.get('content-type') ?? '', body };
  } catch {
    // A browser doesn't tell a page why it got no response.
    const reason = 'the page got no response';
    return { reason: late.aborted ? `no response in ${TIME_LIMIT / 1000} seconds` : reason };
  }
}

/** The decisions of the user, one question at a time. */
class Decisions {
  #ask: Listener['ask'];
  #turn: Promise<unknown> = Promise.resolve();
  #forRest: boolean | undefined;
  #byName = new Map<string, boolean>();
  #stop: AbortSignal;

  constructor(ask: Listener['ask'], stop: AbortSignal) {
    this.#ask = ask;
    this.#stop = stop;
  }

  /** Whether `name` may go out. A stopped check asks nothing more. */
  mayGo(name: string, disclosure: Disclosure): Promise<boolean> {
    const answer = this.#turn.then(async () => {
      const known = this.#stop.aborted ? false : this.#forRest ?? this.#byName.get(name);
      if (known !== undefined) {
        return known;
      }
      const decision = await this.#ask(disclosure);
      this.#byName.set(name, decision.send);
      this.#forRest = decision.forRest ? decision.send : undefined;
      return decision.send;
    });
    this.#turn = answer;
    return answer;
  }
}

/** Checks the message of `request` with the answers of `provider`. Gives nothing when `stop` ends
 * the check. */
export async function checkWithLookups(
  request: Request, provider: Provider, listener: Listener, stop: AbortSignal,
): Promise<Outcome | undefined> {
  const input = inputOf(request);
  let check: LookupCheck | undefined;
  try {
    check = new LookupCheck(request.message, input, provider.url);
    return await answerAll(check, request.envelope.mailFrom, listener, stop);
  } catch (error) {
    return failureFrom(error);
  } finally {
    check?.free();
    input.free();
  }
}

/** Hands the reply to each lookup to `check`, in the order in which they come, until it has a
 * report. */
async function answerAll(
  check: LookupCheck, mailFrom: string, listener: Listener, stop: AbortSignal,
): Promise<Outcome | undefined> {
  const decisions = new Decisions(listener.ask, stop);
  const stopped = new Promise<undefined>((resolve) => {
    stop.addEventListener('abort', () => resolve(undefined), { once: true });
  });
  const replies = new Map<number, Promise<[number, Reply]>>();
  /** The name of each lookup that went out and has no response yet. */
  const sent = new Map<number, string>();
  const tell = (): void => listener.names([...new Set(sent.values())]);
  const replyTo = async (
    { number, name, url }: Lookup, disclosure: Disclosure | undefined,
  ): Promise<[number, Reply]> => {
    if (disclosure !== undefined && !await decisions.mayGo(name, disclosure)) {
      return [number, { reason: SKIPPED }];
    }
    sent.set(number, name);
    tell();
    return [number, await send(url, stop)];
  };
  for (;;) {
    const lookups = check.takeLookups();
    const steps = lookups.length === 0
      ? [] : check.events().map((event) => readStep(event, ''));
    for (const lookup of lookups) {
      const disclosure = disclosureOf(steps, mailFrom, lookup.name);
      replies.set(lookup.number, replyTo(lookup, disclosure));
    }
    if (replies.size === 0) {
      return { result: takeResult(check.report()) };
    }
    const next = await Promise.race([stopped, ...replies.values()]);
    if (next === undefined || stop.aborted) {
      return undefined;
    }
    const [number, reply] = next;
    replies.delete(number);
    sent.delete(number);
    tell();
    if ('reason' in reply) {
      check.fail(number, reply.reason);
    } else {
      check.respond(number, reply.status, reply.mediaType, reply.body);
    }
  }
}
