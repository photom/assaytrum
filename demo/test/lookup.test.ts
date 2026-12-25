// Tests of a check whose answers come from a DNS-over-HTTPS server. The scenarios are in
// docs/testing/demo.md.

import assert from 'node:assert/strict';
import { afterEach, mock, test } from 'node:test';

import { SKIPPED } from '../src/disclosure.ts';
import { checkWithLookups } from '../src/lookup.ts';
import type { Decision, Listener } from '../src/lookup.ts';
import { headline } from '../src/headline.ts';
import type { Result } from '../src/model.ts';
import { PROVIDERS } from '../src/providers.ts';
import { routes } from '../src/routes.ts';
import type { Request } from '../src/run.ts';
import { textOf } from '../src/trace.ts';
import { nameOf, replyTo } from './lookup-support.ts';
import { named, requestOf, resultOf } from './support.ts';

const DNS_MESSAGE = { 'content-type': 'application/dns-message' };
const list = named('mailing-list');
const passes = named('passes');

afterEach(() => mock.restoreAll());

/** A server that never answers. The promise ends when the page gives up. */
function silent({ signal }: RequestInit): Promise<never> {
  return new Promise((_resolve, reject) => {
    signal?.addEventListener('abort', () => reject(new DOMException('', 'AbortError')));
  });
}

/** Puts `answer` in the place of the network, and gives the URLs that the page asks. */
function serve(
  answer: (url: string, init: RequestInit) => Response | Promise<Response>,
): string[] {
  const urls: string[] = [];
  mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    urls.push(url);
    return answer(url, init);
  });
  return urls;
}

/** The response of a server that is too busy to answer for `busy`, and knows `records`. */
function answerUnless(busy: string, url: string, records: string): Response {
  return nameOf(url) === busy
    ? new Response('busy', { status: 503 })
    : new Response(replyTo(url, records), { headers: DNS_MESSAGE });
}

/** A listener that answers each question with `decision` and writes it down. */
function deciding(decision: Decision): Listener & { asked: string[]; shown: string[] } {
  const asked: string[] = [];
  const shown: string[] = [];
  return {
    asked,
    shown,
    names: (names) => shown.push(...names),
    ask: ({ name }) => {
      asked.push(name.map(({ text }) => text).join(''));
      return Promise.resolve(decision);
    },
  };
}

async function check(request: Request, listener: Listener): Promise<Result> {
  const outcome = await checkWithLookups(
    request, PROVIDERS.google, listener, new AbortController().signal,
  );
  assert(outcome !== undefined && 'result' in outcome);
  return outcome.result;
}

/** A listener for a check that has nothing to ask. */
const nobody = (): Listener => ({
  names: () => undefined, ask: () => Promise.reject(new Error('nothing to ask')),
});

// DEMO-056, DEM-016, RFC 8484 §4.1 and §8.2.
test('DEMO-056: the result is that of pasted records', async () => {
  const seen: string[][] = [];
  const urls = serve((url, init) => {
    assert.equal(init.credentials, 'omit');
    assert.equal(init.referrerPolicy, 'no-referrer');
    assert.equal(init.redirect, 'error');
    assert.equal(init.cache, 'no-store');
    assert.equal(init.body, undefined);
    return new Response(replyTo(url, list.records), { headers: DNS_MESSAGE });
  });
  const result = await check(
    requestOf(list), { ...nobody(), names: (names) => seen.push(names) },
  );
  assert.deepEqual(result, resultOf(list));
  assert(urls.every((url) => url.startsWith('https://dns.google/dns-query?dns=AAAB')));
  // Three names go out at once, and the name above the last one goes out after its answer.
  assert.deepEqual(seen, [
    ['lists.test'],
    ['lists.test', 'lunch._domainkey.void.test'],
    ['lists.test', 'lunch._domainkey.void.test', '_dmarc.void.test'],
    ['lunch._domainkey.void.test', '_dmarc.void.test'],
    ['_dmarc.void.test'],
    [],
    ['_dmarc.test'],
    [],
  ]);
  assert.deepEqual(urls.map(nameOf), [...(seen[2] ?? []), '_dmarc.test']);
});

/** The descriptions of the temporary failures that the DNS steps of `result` record. */
function reasonsOf(result: Result): (string | undefined)[] {
  return [...new Set(result.all.filter(({ code, outcome }) =>
    code.startsWith('dns.') && outcome === 'tempfail').map((step) => textOf(step, 'description')))];
}

// DEMO-050, DEM-016, DNS-009, RFC 8484 §4.2.1 and §6.
test('DEMO-050: a lookup without a DNS message gives a temporary failure', async () => {
  const full = (size: number): Uint8Array<ArrayBuffer> => new Uint8Array(size);
  const cases: [() => Response | Promise<Response>, string][] = [
    [() => new Response('busy', { status: 503 }), 'the response has the HTTP status 503'],
    [() => new Response('<p>', { headers: { 'content-type': 'text/html' } }),
      'the response has the media type text/html'],
    [() => new Response(full(65_536), { headers: DNS_MESSAGE }),
      'the response has more than 65,535 octets'],
    [() => new Response(full(65_535), { headers: DNS_MESSAGE }), 'the response is a query'],
    [() => new Response(null, { headers: DNS_MESSAGE }), 'the response is no DNS message'],
    [() => Promise.reject(new TypeError('Failed to fetch')), 'the page got no response'],
  ];
  for (const [answer, reason] of cases) {
    serve(answer);
    const result = await check(requestOf(passes), nobody());
    assert.deepEqual(reasonsOf(result), [reason]);
    assert.equal(result.spf?.outcome, 'temperror');
    assert.equal(result.dmarc.outcome, 'temperror');
    mock.restoreAll();
  }
});

// DEMO-050, DEM-016, DNS-009.
test('DEMO-050: a lookup ends after 10 seconds', async () => {
  // The clock of the test: the time of each lookup is over as soon as the page waits for it.
  mock.method(AbortSignal, 'timeout', (time: number) => {
    assert.equal(time, 10_000);
    const late = new AbortController();
    setImmediate(() => late.abort());
    return late.signal;
  });
  serve((_url, init) => silent(init));
  const result = await check(requestOf(passes), nobody());
  assert.deepEqual(reasonsOf(result), ['no response in 10 seconds']);
});

const RECORDS = `void.test. TXT "v=spf1 exists:%{l}._spf.void.test exists:%{l}.b.test \
include:%{l}._spf.void.test -all"
alice._spf.void.test. TXT "v=spf1 -all"
_dmarc.void.test. TXT "v=DMARC1; p=reject"
`;

// DEMO-057, DEM-017.
test('DEMO-057: the user decides about each name, or once for the rest', async () => {
  const cases: [Decision, asked: string[], sent: string[]][] = [
    [{ send: true, forRest: false }, ['alice._spf.void.test', 'alice.b.test'],
      ['alice._spf.void.test', 'alice.b.test', 'alice._spf.void.test']],
    [{ send: true, forRest: true }, ['alice._spf.void.test'],
      ['alice._spf.void.test', 'alice.b.test', 'alice._spf.void.test']],
    [{ send: false, forRest: false }, ['alice._spf.void.test'], []],
  ];
  for (const [decision, asked, sent] of cases) {
    const urls = serve((url) => new Response(replyTo(url, RECORDS), { headers: DNS_MESSAGE }));
    const listener = deciding(decision);
    const result = await check(requestOf(passes), listener);
    assert.deepEqual(listener.asked, asked);
    assert.deepEqual(urls.map(nameOf).filter((name) => name.startsWith('alice.')), sent);
    // The page says of a name that it goes out only when the user sends it.
    assert.equal(listener.shown.includes('alice._spf.void.test'), decision.send);
    assert.equal(result.spf?.outcome, decision.send ? 'fail' : 'temperror');
    assert.deepEqual(reasonsOf(result), decision.send ? [] : [SKIPPED]);
    mock.restoreAll();
  }
});

// DEMO-061, DEM-012, DEM-017.
test('DEMO-061: the result says that the user skipped a lookup', async () => {
  const unsigned = { ...passes, message: passes.message.replace(/^DKIM-Signature:(.|\r\n )*\r\n/m, '') };
  const skip = deciding({ send: false, forRest: false });
  const cases: [busy: string, title: string, detail: string, sentence: string, lead: RegExp][] = [
    ['', 'SPF not completed', 'because a lookup was skipped',
      'DMARC can\'t decide yet: a lookup was skipped', /and send the lookup\.$/],
    ['void.test', 'DNS didn\'t answer', 'so SPF for void.test is unknown',
      'DMARC can\'t decide yet: DNS didn\'t answer', /^SPF could still prove/],
  ];
  for (const [busy, title, detail, sentence, lead] of cases) {
    serve((url) => answerUnless(busy, url, RECORDS));
    const request = requestOf(unsigned);
    const result = await check(request, skip);
    const station = routes(result, request.envelope)[0]?.stations.at(-1);
    assert.deepEqual([station?.tone, station?.title, station?.detail], ['wait', title, detail]);
    assert.equal(result.dmarc.reasonResult, result.spf?.position);
    assert.equal(headline(result).title, sentence);
    assert.match(headline(result).lead, lead);
    mock.restoreAll();
  }
});

// DEMO-099, DEM-012, DMC-013, RFC 9989 §5.3.6.
test('DEMO-099: DMARC waits only for a result that could prove the domain in From', async () => {
  const busy = async (name: string): Promise<Result> => {
    serve((url) => answerUnless(name, url, list.records));
    const result = await check(requestOf(list), nobody());
    mock.restoreAll();
    return result;
  };
  const open = await busy('lunch._domainkey.void.test');
  assert.deepEqual(open.dkim.map((each) => [each.domain, each.outcome]), [['void.test', 'tempfail']]);
  assert.deepEqual(
    [open.dmarc.outcome, open.dmarc.reason, open.dmarc.reasonResult],
    ['temperror', 'unfinished_result', open.dkim[0]?.position],
  );
  const { title, lead } = headline(open);
  assert.equal(title, 'DMARC can\'t decide yet: DNS didn\'t answer');
  assert.match(lead, /^A DKIM signature could still prove that this is from void\.test/);

  const other = await busy('lists.test');
  assert.deepEqual([other.spf?.domain, other.spf?.outcome], ['lists.test', 'temperror']);
  assert.equal(other.dmarc.outcome, 'fail');
  assert.equal(other.dmarc.reasonResult, undefined);
  assert.match(headline(other).lead, /asks receivers to reject such mail\.$/);
});

// DEMO-058, DEM-016.
test('DEMO-058: the user stops a check', async () => {
  const signals: (AbortSignal | null | undefined)[] = [];
  serve((_url, init) => {
    signals.push(init.signal);
    return silent(init);
  });
  const stop = new AbortController();
  const running = checkWithLookups(requestOf(passes), PROVIDERS.cloudflare, nobody(), stop.signal);
  assert(signals.length > 0);
  stop.abort();
  assert.equal(await running, undefined);
  assert(signals.every((signal) => signal?.aborted));

  // A question to the user holds the check up in the same way.
  serve((url) => new Response(replyTo(url, RECORDS), { headers: DNS_MESSAGE }));
  const second = new AbortController();
  const listener: Listener = {
    names: () => undefined,
    ask: () => {
      second.abort();
      return new Promise(() => undefined);
    },
  };
  assert.equal(
    await checkWithLookups(requestOf(passes), PROVIDERS.cloudflare, listener, second.signal),
    undefined,
  );
});
