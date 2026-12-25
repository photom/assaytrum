// Browser tests of the sign screen. The scenarios are in docs/testing/demo.md.

import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';

import { expect, test } from '@playwright/test';
import type { Locator, Page } from '@playwright/test';

import { PROVIDERS, check, example, open, prepare, saveCase, sentence } from './support.ts';

const KEYS = readFileSync(
  new URL('../../../crates/assaytrum-wasm/src/test_key/rfc_keys.txt', import.meta.url), 'utf8',
);

/** The key called `name`, as the RFC prints it. */
function printed(name: string): string {
  const [, rest = ''] = KEYS.split(`\n${name} (`);
  const [entry = ''] = rest.split('\n\n');
  return entry.slice(entry.indexOf('\n') + 1);
}

function button(page: Page, name: string): Locator {
  return page.getByRole('button', { name, exact: true });
}

function link(page: Page, name: string): Locator {
  return page.getByRole('link', { name, exact: true });
}

const signedHeading = (page: Page): Locator => page.getByRole('heading', { name: 'Signed message' });

async function openSign(page: Page): Promise<void> {
  await open(page);
  await link(page, 'Sign').click();
  await expect(sentence(page)).toHaveText('Sign a message with a test key');
}

/** Signs with a key that the page makes, and waits for the signed message. */
async function sign(page: Page): Promise<void> {
  await button(page, 'Generate a key and sign').click();
  await expect(signedHeading(page)).toBeFocused();
}

/** What the page marks as new. */
const added = (page: Page): Locator => page.locator('.signed mark');

const record = (page: Page): Locator => page.locator('.signed .record');

// DEMO-090, DEM-003, DEM-006, DEM-019.
test('DEMO-090: the page signs a message and checks it', async ({ page, baseURL }) => {
  const requests: string[] = [];
  page.on('request', (request) => requests.push(request.url()));
  await openSign(page);
  for (const key of ['Ed25519', 'RSA, 2048 bits']) {
    await page.getByRole('radio', { name: key }).check();
    await sign(page);
    await expect(added(page)).toHaveText(/^DKIM-Signature: .*d=void\.test;.*s=lunch;/);
    await expect(page.getByText('Highlighted: the field that signing added.')).toBeVisible();
    await expect(record(page)).toHaveText(/^lunch\._domainkey\.void\.test\. TXT "v=DKIM1; k=/);
    await button(page, 'Check this message').click();
    await expect(page.locator('.band.result')).toContainText('DKIM proves void.test');
    await page.goBack();
    await page.goBack();
  }
  await button(page, 'DKIM2').click();
  await expect(page.getByRole('radio', { name: 'Ed25519' })).toBeChecked();
  for (const key of ['P-384', 'ML-DSA-44']) {
    await page.getByRole('radio', { name: key }).check();
    await sign(page);
    await expect(added(page)).toHaveText(/^DKIM2-Signature: .*Message-Instance: /);
    await expect(page.getByText('Highlighted: the 2 fields that signing added.')).toBeVisible();
    await button(page, 'Check this message').click();
    await expect(page.locator('.dkim2')).toContainText('Signed by void.test');
    await expect(page.locator('.dkim2')).toContainText('DKIM2 passes.');
    await page.goBack();
    await page.goBack();
  }
  expect(requests.filter((url) => !url.startsWith(baseURL ?? ''))).toEqual([]);
});

// DEMO-091, DEM-019.
test('DEMO-091: the user saves the message and copies the record', async (
  { page, context, browserName },
) => {
  // Chromium asks a person. Firefox takes the click as the permission and knows no such name.
  if (browserName === 'chromium') {
    await context.grantPermissions(['clipboard-write']);
  }
  await openSign(page);
  await page.getByLabel('Message', { exact: true }).fill('From: alice@void.test\n\nGrüße\n');
  await sign(page);
  const download = page.waitForEvent('download');
  await button(page, 'Download .eml').click();
  const file = await download;
  expect(file.suggestedFilename()).toBe('signed-message.eml');
  await expect(page.getByText('Your browser downloads the message as signed-message.eml.'))
    .toBeVisible();
  const text = await readFile(await file.path(), 'utf8');
  expect(text).toMatch(/^DKIM-Signature: /);
  expect(text.endsWith('\r\nFrom: alice@void.test\r\n\r\nGrüße\r\n')).toBe(true);
  expect(text.replaceAll('\r\n', '')).not.toMatch(/[\r\n]/);

  await button(page, 'Copy record').click();
  await expect(page.getByText('The record is in the clipboard.')).toBeVisible();
  const copied = await record(page).innerText();
  await page.getByLabel('Selector').focus();
  await page.keyboard.press('ControlOrMeta+a');
  await page.keyboard.press('ControlOrMeta+v');
  await expect(page.getByLabel('Selector')).toHaveValue(copied);

  await page.evaluate(() => Object.assign(navigator.clipboard, {
    writeText: () => Promise.reject(new DOMException('no', 'NotAllowedError')),
  }));
  await button(page, 'Copy record').click();
  await expect(page.getByText('Your browser didn\'t let this page copy the record.')).toBeVisible();
});

// DEMO-092, DEM-006, DEM-014, DEM-019.
test('DEMO-092: the page says what stops a signing', async ({ page }) => {
  await openSign(page);
  /** Signs with `value` in the control `label`, and puts the old value back. */
  const fails = async (
    label: string, value: string, reason: string, name = 'Generate a key and sign',
  ): Promise<void> => {
    const control = page.getByLabel(label, { exact: label !== 'A private key' });
    const before = await control.inputValue();
    await control.fill(value);
    await button(page, name).click();
    await expect(page.getByRole('alert')).toContainText(reason);
    await expect(control).toBeFocused();
    await expect(control).toHaveAccessibleDescription(new RegExp(reason.replaceAll('.', '\\.')));
    await control.fill(before);
    await expect(page.getByRole('alert')).toHaveCount(0);
  };
  await fails('Message', '', 'Write a message to sign.');
  await fails('Message', 'Subject: Lunch', 'signature.from_count');
  await fails('Domain', 'void..test', 'signing_options.signing_domain_invalid');
  await fails('Selector', 'my lunch', 'signing_options.selector_invalid');
  await button(page, 'DKIM2').click();
  await fails('MAIL FROM', '', 'signing_options.dkim2_envelope_invalid');
  await fails('RCPT TO', '', 'signing_options.dkim2_envelope_invalid');
  await fails('MAIL FROM', 'alice@next.test', 'signing_options.mail_from_mismatch');
  await fails('MAIL FROM', 'alice', 'signing_options.path_invalid');
  await fails('RCPT TO', 'bob@next.test, carol', 'signing_options.path_invalid');

  await button(page, 'DKIM').click();
  await button(page, 'Paste a test key').click();
  await expect(button(page, 'Generate a key instead')).toBeFocused();
  const sentences: [string, string][] = [
    ['Hello Bob', 'The page can\'t read this key.'],
    [printed('RFC 9500, P-384'), 'For this key, choose DKIM2.'],
  ];
  for (const [key, reason] of sentences) {
    await fails('A private key', key, reason, 'Sign with this key');
  }
  await expect(page.locator('.signed')).toContainText('appear here after you sign');
});

// DEMO-009, DEM-004, DEM-006, SEC-002.
test('DEMO-009: a saved case holds no part of the key', async ({ page }) => {
  const base64 = printed('RFC 8463, Ed25519');
  const publicKey = printed('RFC 8463, Ed25519 public');
  const key = Buffer.from(base64, 'base64');
  expect(key).toHaveLength(32);
  await openSign(page);
  await button(page, 'Paste a test key').click();
  await page.getByLabel('A private key').fill(base64);
  await button(page, 'Sign with this key').click();
  await expect(record(page)).toContainText(`p=${publicKey}`);
  await button(page, 'Check this message').click();
  const file = await saveCase(page);
  // The file has the record, whose octets a snapshot writes in base64.
  const record64 = Buffer.from(`v=DKIM1; k=ed25519; p=${publicKey}`).toString('base64');
  expect(file.includes(publicKey) || file.includes(record64)).toBe(true);
  for (const octets of [key, Buffer.from(base64)]) {
    for (const encoding of ['latin1', 'hex', 'base64', 'base64url'] as const) {
      expect(file).not.toContain(octets.toString(encoding).slice(0, 12));
    }
  }
});

// DEMO-094, DEM-014, DEM-019.
test('DEMO-094: each screen keeps what the user left there', async ({ page }) => {
  await openSign(page);
  await expect(page).toHaveTitle('Sign a message - assaytrum');
  await expect(sentence(page)).toBeFocused();
  await expect(link(page, 'Sign')).toHaveAttribute('aria-current', 'page');
  await expect(link(page, 'Check')).not.toHaveAttribute('aria-current');
  await sign(page);
  const text = await added(page).innerText();
  await button(page, 'Check this message').click();
  await expect(page).toHaveTitle('Result - assaytrum');
  await expect(sentence(page)).toBeFocused();
  await expect(link(page, 'Check')).toHaveAttribute('aria-current', 'page');
  const title = await sentence(page).innerText();

  // The form of the check has the signed message, so the user can change it and check again.
  await page.goBack();
  await expect(page).toHaveTitle('Check a message - assaytrum');
  await expect(sentence(page)).toBeFocused();
  await expect(page.getByLabel('Message', { exact: true })).toHaveValue(/^DKIM-Signature: /);
  await page.goBack();
  await expect(added(page)).toHaveText(text, { useInnerText: true });
  await expect(sentence(page)).toBeFocused();

  await page.goForward();
  await page.goForward();
  await expect(sentence(page)).toHaveText(title);
  await link(page, 'Check').click();
  await check(page);
  await expect(sentence(page)).toHaveText(title);

  // A loaded page has no result to show, and the back button still leads from a new one to the form.
  await page.reload();
  await expect(page).toHaveTitle('Check a message - assaytrum');
  await check(page);
  await page.goBack();
  await expect(page).toHaveTitle('Check a message - assaytrum');
  // An address with no screen behind it gives the check screen.
  await page.goto('./#sign');
  await page.reload();
  await expect(page).toHaveTitle('Sign a message - assaytrum');
  await page.goto('./#result');
  await expect(page).toHaveTitle('Check a message - assaytrum');
});

// DEMO-102, DEM-014.
test('DEMO-102: the page follows an address that changes as soon as it shows', async ({ page }) => {
  await page.addInitScript(() => {
    const observer = new MutationObserver(() => {
      if (document.title === 'Sign a message - assaytrum') {
        observer.disconnect();
        location.hash = '#check';
      }
    });
    observer.observe(document, { childList: true, subtree: true });
  });
  await page.goto('./#sign');
  await expect(page).toHaveURL(/#check$/);
  await expect(page).toHaveTitle('Check a message - assaytrum');
});

// DEMO-095, DEM-016.
test('DEMO-095: a check stops when the user leaves its screen', async ({ page }) => {
  await prepare(page, example('mailing-list'), 'Cloudflare');
  // The provider doesn't answer.
  await page.route(PROVIDERS, () => {});
  await button(page, 'Check message').click();
  await expect(page.getByText('Asking Cloudflare for:')).toBeVisible();
  const ended = page.waitForEvent('requestfailed');
  await link(page, 'Sign').click();
  await ended;
  await expect(sentence(page)).toHaveText('Sign a message with a test key');
  await page.goBack();
  await expect(page.getByText('The check stopped, because you left this screen.')).toBeVisible();
});

// DEMO-096, DEM-019.
test('DEMO-096: the page says that a signed message is from before a change', async ({ page }) => {
  const note = page.getByText('This message is from before the change.');
  await openSign(page);
  await sign(page);
  await expect(note).toHaveCount(0);
  await page.getByLabel('Domain').fill('next.test');
  await expect(note).toBeVisible();
  await expect(page.getByLabel('Domain')).toBeFocused();
  await expect(added(page)).toContainText('d=void.test;');
  await sign(page);
  await expect(note).toHaveCount(0);
  await expect(added(page)).toContainText('d=next.test;');
});

// DEMO-097, DEM-019.
test('DEMO-097: a change ends the wait for an RSA key', async ({ page }) => {
  await page.addInitScript(() => {
    const { subtle } = crypto;
    const make = subtle.generateKey.bind(subtle) as (...given: unknown[]) => Promise<unknown>;
    const wait = new Promise((resolve) => addEventListener('test-key', resolve));
    Object.assign(subtle, {
      generateKey: async (...given: unknown[]) => {
        await wait;
        const key = await make(...given);
        // The page has taken the key by then.
        setTimeout(() => { document.body.dataset['made'] = 'yes'; }, 200);
        return key;
      },
    });
  });
  await openSign(page);
  await page.getByRole('radio', { name: 'RSA' }).check();
  await button(page, 'Generate a key and sign').click();
  await expect(page.getByText('Making an RSA key.')).toBeVisible();
  await page.getByLabel('Domain').fill('next.test');
  await expect(page.getByText('The signing stopped, because the form changed.')).toBeVisible();
  await page.evaluate(() => dispatchEvent(new Event('test-key')));
  await expect(page.locator('body')).toHaveAttribute('data-made', 'yes');
  await expect(signedHeading(page)).toHaveCount(0);
});
