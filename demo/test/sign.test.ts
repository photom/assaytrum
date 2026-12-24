// Tests of the keys of the sign screen. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { test } from 'node:test';

import { fromSigned, requestOf } from '../src/form.ts';
import type { Result } from '../src/model.ts';
import { runCheck } from '../src/run.ts';
import { FIRST_SIGNING, KEY_TYPES, sign } from '../src/sign.ts';
import type { SignForm, Signed } from '../src/sign.ts';
import './support.ts';

async function signed(form: SignForm): Promise<Signed> {
  const outcome = await sign(form);
  assert.ok('signed' in outcome, JSON.stringify(outcome));
  return outcome.signed;
}

/** Checks `message` with the record of its key. */
function checked(message: Signed): Result {
  const outcome = runCheck(requestOf(fromSigned(message)));
  assert.ok('result' in outcome, JSON.stringify(outcome));
  return outcome.result;
}

/** The size of the RSA key in the record of `message`. */
function rsaBits({ record }: Signed): number | undefined {
  const [, key = ''] = /p=([^"]*)"$/.exec(record.replaceAll('" "', '')) ?? [];
  const der = Buffer.from(key, 'base64');
  return createPublicKey({ key: der, format: 'der', type: 'spki' }).asymmetricKeyDetails
    ?.modulusLength;
}

// DEMO-089, DEM-006, ADR 0133.
test('DEMO-089: the page makes a key of each algorithm', async () => {
  const { form } = FIRST_SIGNING;
  assert.deepEqual(KEY_TYPES.dkim, ['ed25519', 'rsa']);
  assert.deepEqual(KEY_TYPES.dkim2, ['ed25519', 'rsa', 'nistp384', 'mldsa44']);
  for (const keyType of KEY_TYPES.dkim) {
    const message = await signed({ ...form, keyType });
    assert.ok(message.record.includes(` k=${keyType}; `), message.record);
    if (keyType === 'rsa') {
      assert.equal(rsaBits(message), 2048);
    }
    const { dkim } = checked(message);
    assert.deepEqual(dkim.map(({ outcome, domain }) => [outcome, domain]), [['success', 'void.test']]);
  }
  for (const keyType of KEY_TYPES.dkim2) {
    const message = await signed({ ...form, kind: 'dkim2', keyType });
    assert.ok(message.record.includes(` k=${keyType}; `), message.record);
    assert.equal(checked(message).dkim2?.state, 'pass');
  }
  // Each signing makes a key of its own.
  assert.notEqual((await signed(form)).record, (await signed(form)).record);
});

// DEMO-089, DEM-006, ADR 0133.
test('DEMO-089: a browser that makes no RSA key', async () => {
  const { form } = FIRST_SIGNING;
  const without = {
    generateKey: () => Promise.reject(new DOMException('no RSA', 'NotSupportedError')),
  } as unknown as SubtleCrypto;
  const outcome = await sign({ ...form, keyType: 'rsa' }, without);
  assert.ok('failure' in outcome);
  assert.equal(outcome.failure.code, 'demo.no_rsa');
  assert.ok('signed' in await sign(form, without));
});
