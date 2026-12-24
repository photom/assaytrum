// Signs a message with a test key, which the page makes or the user pastes (DEM-006, DEM-019).

import { convertBareLf } from './message.ts';
import type { Envelope } from './model.ts';
import { failureFrom, splitAddresses } from './run.ts';
import type { Failure } from './run.ts';
import { SignInput, SigningKey } from './wasm/assaytrum_wasm.js';

export type SignatureKind = 'dkim' | 'dkim2';
export type KeyType = 'ed25519' | 'rsa' | 'nistp384' | 'mldsa44';

export interface SignForm {
  text: string;
  kind: SignatureKind;
  domain: string;
  selector: string;
  mailFrom: string;
  rcptTo: string;
  keyType: KeyType;
  /** The text of the key that the user pastes, or nothing when the page makes one. */
  pasted: string | undefined;
}

/** A signed message, and what a check of it needs. */
export interface Signed {
  message: Uint8Array;
  /** The octets of the new fields, which stand above the rest. */
  added: number;
  /** The DNS record of the key, as a line of the records on the check screen. */
  record: string;
  envelope: Envelope;
}

/** What the sign screen shows. It outlives the screen, so a user can leave it and come back. */
export interface Signing {
  form: SignForm;
  signed: Signed | undefined;
  /** Whether the form changed after the signing. */
  changed: boolean;
  /** Whether the page waits for a key of the browser. */
  waiting: boolean;
  failure: Failure | undefined;
  status: string;
}

/** The control that a failure is about. */
export type Place = 'text' | 'domain' | 'selector' | 'mailFrom' | 'rcptTo' | 'pasted' | 'key';

/** The keys that each signature allows, with Ed25519 first (ADR 0133). */
export const KEY_TYPES: Record<SignatureKind, KeyType[]> = {
  dkim: ['ed25519', 'rsa'],
  dkim2: ['ed25519', 'rsa', 'nistp384', 'mldsa44'],
};

const RSA = {
  name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1),
  hash: 'SHA-256',
};

export const FIRST_SIGNING: Signing = {
  form: {
    text: [
      'From: Alice <alice@void.test>', 'To: lunch@lists.test', 'Subject: Lunch on Friday',
      'Date: Fri, 15 Jan 2027 08:00:00 +0000', 'Message-ID: <1@void.test>', '', 'See you at noon.',
      '',
    ].join('\n'),
    kind: 'dkim', domain: 'void.test', selector: 'lunch',
    mailFrom: 'alice@void.test', rcptTo: 'lunch@lists.test',
    keyType: 'ed25519', pasted: undefined,
  },
  signed: undefined, changed: false, waiting: false, failure: undefined, status: '',
};

/** An RSA key from the browser, or nothing when the browser makes none. */
async function rsaKey(subtle: SubtleCrypto): Promise<Uint8Array | undefined> {
  try {
    const { privateKey } = await subtle.generateKey(RSA, true, ['sign', 'verify']);
    return new Uint8Array(await subtle.exportKey('pkcs8', privateKey));
  } catch {
    // The browser has no such key, or gives none to a page that didn't come over HTTPS.
    return undefined;
  }
}

/** The key of `form`. The caller frees it. */
async function keyOf(form: SignForm, subtle: SubtleCrypto): Promise<SigningKey | undefined> {
  if (form.pasted !== undefined) {
    return SigningKey.pasted(form.pasted);
  }
  if (form.keyType !== 'rsa') {
    return SigningKey[form.keyType]();
  }
  const der = await rsaKey(subtle);
  try {
    return der && SigningKey.fromPkcs8(der);
  } finally {
    der?.fill(0);
  }
}

/** Adds a signature with `key` to the message of `form`. */
function signWith(key: SigningKey, form: SignForm): Signed {
  const time = BigInt(Math.floor(Date.now() / 1000));
  const input = new SignInput(form.domain.trim(), form.selector.trim(), time);
  const message = convertBareLf(new TextEncoder().encode(form.text));
  const { mailFrom, rcptTo } = form.kind === 'dkim2' ? form : { mailFrom: '', rcptTo: '' };
  try {
    input.mail_from = mailFrom.trim() || undefined;
    input.rcpt_to = splitAddresses(rcptTo);
    const signed = form.kind === 'dkim2'
      ? key.signDkim2(message, input) : key.signDkim(message, input);
    const { added, record } = signed;
    const envelope = { clientIp: '', helo: '', mailFrom, rcptTo };
    const result = { message: signed.message, added, record, envelope };
    signed.free();
    return result;
  } finally {
    input.free();
  }
}

/** Signs the message of `form` at the current time. The key is gone afterwards. */
export async function sign(
  form: SignForm, subtle: SubtleCrypto = crypto.subtle,
): Promise<{ signed: Signed } | { failure: Failure }> {
  if (form.text.trim() === '') {
    return { failure: { code: 'demo.empty', text: 'Write a message to sign.', line: undefined } };
  }
  let key: SigningKey | undefined;
  try {
    key = await keyOf(form, subtle);
    if (key === undefined) {
      const text = 'This browser makes no RSA key for this page. Choose another key, or paste one.';
      return { failure: { code: 'demo.no_rsa', text, line: undefined } };
    }
    return { signed: signWith(key, form) };
  } catch (error) {
    return failureFrom(error);
  } finally {
    key?.free();
  }
}

/** The control of `form` that `failure` is about. */
export function placeOf(failure: Failure, form: SignForm): Place {
  switch (failure.code) {
    case 'signing_options.signing_domain_invalid':
      return 'domain';
    case 'signing_options.selector_invalid':
      return 'selector';
    case 'signing_options.dkim2_envelope_invalid':
      return form.mailFrom.trim() === '' ? 'mailFrom' : 'rcptTo';
    case 'signing_options.mail_from_mismatch':
      return 'mailFrom';
    case 'signing_options.rcpt_to_limit':
      return 'rcptTo';
    case 'signing_options.path_invalid':
      // The text names the option, such as `dkim2.rcpt_to[1]`.
      return failure.text.includes('dkim2.mail_from') ? 'mailFrom' : 'rcptTo';
    default:
      return /^(demo\.(key|no)_|key\.|signing_options\.)/.test(failure.code)
        ? form.pasted === undefined ? 'key' : 'pasted'
        : 'text';
  }
}

/** What the page says about `failure`, and the text of the library when that is another one. */
export function reasonOf(failure: Failure): { said: string; library: string | undefined } {
  const { code, text } = failure;
  const said = SAID[code];
  if (said !== undefined) {
    return { said, library: text };
  }
  // The binding writes the texts of its own codes as `code: reason`.
  const [, first, rest] = /^demo\.\w+: (.)(.*)$/s.exec(text) ?? [];
  return {
    said: first === undefined ? text : `${first.toUpperCase()}${rest}.`, library: undefined,
  };
}

const SAID: Record<string, string> = {
  'signing_options.signing_domain_invalid': 'This isn\'t a domain name.',
  'signing_options.selector_invalid':
    'A selector has letters, digits and hyphens, with dots between its parts.',
  'signing_options.dkim2_envelope_invalid': 'DKIM2 needs MAIL FROM and at least one RCPT TO.',
  'signing_options.mail_from_mismatch':
    'The domain of MAIL FROM has to be the signing domain, or a subdomain of it.',
  'signing_options.path_invalid': 'This isn\'t an address that SMTP allows.',
  'signing_options.algorithm_not_allowed':
    'DKIM signs with an Ed25519 or an RSA key here. For this key, choose DKIM2.',
};
