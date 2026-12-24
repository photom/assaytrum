// Browser tests of the DNS lookups, with a stand-in for each provider. The scenarios are in
// docs/testing/demo.md.

import { expect, test } from '@playwright/test';
import type { Page, Request } from '@playwright/test';

import { nameOf, replyTo } from '../lookup-support.ts';
import {
  check, example, fillRest, open, openEachStep, sentence,
} from './support.ts';

const LIST = example('mailing-list');
const PASSES = example('passes');
const PROVIDERS = /^https:\/\/(cloudflare-dns\.com|dns\.google)\//;
/** Records whose SPF term asks for a name with the part before the @ (RFC 7208 §7.2). */
const MACRO = 'void.test. TXT "v=spf1 exists:%{l}._spf.void.test -all"';

/** Answers for both providers with `records`, and gives the requests that reach them. */
async function serve(page: Page, records: string): Promise<Request[]> {
  const requests: Request[] = [];
  await page.route(PROVIDERS, async (route) => {
    requests.push(route.request());
    await route.fulfill({
      contentType: 'application/dns-message',
      headers: { 'access-control-allow-origin': '*' },
      body: Buffer.from(replyTo(route.request().url(), records)),
    });
  });
  return requests;
}

/** Fills in the message of `input` and chooses `provider`. */
async function prepare(page: Page, input: typeof LIST, provider: string): Promise<void> {
  await open(page);
  await fillRest(page, input);
  await page.getByLabel('Message', { exact: true }).fill(input.message);
  await page.getByRole('button', { name: provider }).click();
}

// DEMO-048, DEM-003, DEM-015, DEM-016, RFC 8484 §8.2.
test('DEMO-048: the page looks names up with the provider', async ({ page, context }) => {
  const problems: string[] = [];
  page.on('console', (message) => problems.push(message.text()));
  await context.addCookies([{
    name: 'who', value: 'me', url: 'https://cloudflare-dns.com/', secure: true, sameSite: 'None',
  }]);
  const requests = await serve(page, LIST.records);
  await prepare(page, LIST, 'Cloudflare');
  await expect(page.getByText(
    'Cloudflare will see the domain names that this check looks up, and your own IP address.',
  )).toBeVisible();
  expect(requests).toEqual([]);
  await check(page);
  await expect(sentence(page)).toHaveText('DMARC fails: nothing proves this is from void.test');
  expect(requests.length).toBeGreaterThan(2);
  for (const request of requests) {
    const headers = await request.allHeaders();
    expect(request.url()).toMatch(/^https:\/\/cloudflare-dns\.com\/dns-query\?dns=[\w-]+$/);
    expect(request.method()).toBe('GET');
    expect(request.postData()).toBeNull();
    expect(headers['accept']).toBe('application/dns-message');
    expect(headers['cookie']).toBeUndefined();
    expect(headers['referer']).toBeUndefined();
  }
  expect(problems).toEqual([]);
});

// DEMO-049, DEM-014, DEM-017, RFC 7208 §7.2. The test uses the keyboard alone after the form.
test('DEMO-049: the user decides about a part of an address', async ({ page }) => {
  const requests = await serve(page, MACRO);
  await prepare(page, PASSES, 'Google');
  const start = page.getByRole('button', { name: 'Check message' });
  const dialog = page.getByRole('dialog', { name: 'Send part of an email address to Google?' });
  await start.focus();
  await page.keyboard.press('Enter');
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText('The SPF record of void.test asks for a lookup')).toBeVisible();
  await expect(dialog.locator('.asked-name')).toHaveText('alice._spf.void.test');
  await expect(dialog.locator('.asked-term')).toHaveText('exists:%{l}._spf.void.test');
  await expect(dialog.locator('mark')).toHaveText(['alice', '%{l}']);
  await expect(dialog.getByRole('button', { name: 'Skip this lookup' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('.station', { hasText: 'SPF not completed' }))
    .toContainText('because a lookup was skipped');
  expect(requests.map((request) => nameOf(request.url()))).not.toContain('alice._spf.void.test');

  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await start.focus();
  await page.keyboard.press('Enter');
  await expect(dialog).toBeVisible();
  // The dialog holds the focus: from its first button to the second one.
  await page.keyboard.press('Tab');
  await expect(dialog.getByRole('button', { name: 'Send this lookup' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('.station', { hasText: 'SPF fails' })).toBeVisible();
  expect(requests.map((request) => nameOf(request.url()))).toContain('alice._spf.void.test');
});

// DEMO-059, DEM-014, DEM-017.
test('DEMO-059: the Escape key sends nothing', async ({ page }) => {
  const requests = await serve(page, 'void.test. TXT "v=spf1 exists:%{l}.a.test ?all"');
  await prepare(page, PASSES, 'Cloudflare');
  await page.getByRole('button', { name: 'Check message' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('.station', { hasText: 'SPF not completed' })).toBeVisible();
  expect(requests.map((request) => nameOf(request.url()))).not.toContain('alice.a.test');
  await openEachStep(page);
  await expect(page.locator('.tree').getByText('the user skipped the lookup').first()).toBeVisible();
});

// DEMO-060, DEM-016.
test('DEMO-060: the page shows the names of a check, and the user stops it', async ({ page }) => {
  await page.route(PROVIDERS, () => undefined);
  await prepare(page, PASSES, 'Cloudflare');
  const start = page.getByRole('button', { name: 'Check message' });
  await start.click();
  const names = page.locator('.names li');
  await expect(page.getByRole('status').filter({ hasText: 'Asking Cloudflare for:' })).toBeVisible();
  await expect(names).toHaveText(['void.test', 'lunch._domainkey.void.test', '_dmarc.void.test']);
  await page.getByRole('button', { name: 'Stop the check' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'You stopped the check.' })).toBeVisible();
  await expect(names).toHaveCount(0);
  await expect(start).toBeFocused();

  // An edit makes the running check useless, so it stops too.
  await start.click();
  await expect(names).toHaveCount(3);
  await page.getByLabel('HELO name').fill('other.test');
  await expect(page.getByText('The check stopped, because the form changed.')).toBeVisible();
  await expect(names).toHaveCount(0);
});
