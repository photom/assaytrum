// Browser tests of the examples and the result screen. The scenarios are in docs/testing/demo.md.

import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';

import type { Step } from '../../src/trace.ts';
import { resultOf } from '../support.ts';
import {
  check, checkExample, example, fillRest, open, openEachStep, rows, sentence,
} from './support.ts';

const SENTENCES: [string, string][] = [
  ['Changed by a mailing list', 'DMARC fails: nothing proves this is from void.test'],
  ['Passes every check', 'DMARC passes: this is from void.test'],
  ['Forwarded with DKIM2', 'DMARC fails, but DKIM2 leads back to void.test'],
];

/** Collects what the page asks of any address, and what the browser holds against it. */
function watch(page: Page): { requests: string[]; problems: string[] } {
  const requests: string[] = [];
  const problems: string[] = [];
  page.on('request', (request) => requests.push(request.url()));
  page.on('pageerror', (error) => problems.push(error.message));
  page.on('dialog', (dialog) => {
    problems.push(`dialog: ${dialog.message()}`);
    void dialog.dismiss();
  });
  page.on('console', (message) => {
    if (message.type() === 'error' || message.type() === 'warning') {
      problems.push(message.text());
    }
  });
  return { requests, problems };
}

// DEMO-008, DEM-010, TRC-013, RFC 7208 §6.2.
test('DEMO-008: the page shows hostile values as text', async ({ page }) => {
  const { problems } = watch(page);
  await open(page);
  await fillRest(page, example('passes'));
  await page.getByLabel('Message', { exact: true })
    .fill('From: "<img src=x onerror=alert(1)>" <a@void.test>\n\nHi\n');
  await page.getByLabel('Client IP address').fill('203.0.113.9');
  await page.locator('#records').fill([
    'void.test. TXT "v=spf1 exp=why.void.test -all"',
    'why.void.test. TXT "<b>x</b>"',
    '_dmarc.void.test. TXT "<script>alert(2)</script>"',
  ].join('\n'));
  await check(page);
  await openEachStep(page);
  await expect(page.locator('.source').getByText('"<img src=x onerror=alert(1)>"')).toBeVisible();
  await expect(page.locator('.tree').getByText('"<script>alert(2)</script>"')).toBeVisible();
  await expect(page.locator('.tree').getByText('A third party explains the result: "<b>x</b>"'))
    .toBeVisible();
  await expect(page.locator('#app').locator('img, script, b')).toHaveCount(0);
  expect(problems).toEqual([]);
});

// DEMO-016, DEM-011, DEM-015.
test('DEMO-016: each example gives its result without another origin', async ({ page, baseURL }) => {
  const { requests, problems } = watch(page);
  await open(page);
  for (const [label, expected] of SENTENCES) {
    await checkExample(page, label);
    await expect(sentence(page)).toHaveText(expected);
    await page.getByRole('button', { name: 'Edit and check again' }).click();
  }
  expect(requests.length).toBeGreaterThan(0);
  expect(requests.filter((url) => !url.startsWith(baseURL ?? ''))).toEqual([]);
  expect(problems).toEqual([]);
});

// DEMO-017, DEM-011, DEM-005.
test('DEMO-017: the user goes from the time of an example to the current time', async ({ page }) => {
  const now = example('dkim2-forwarder').time + 5 * 86_400;
  await page.clock.setFixedTime(new Date(now * 1000));
  await open(page);
  await page.getByRole('button', { name: 'Forwarded with DKIM2' }).click();
  await expect(page.getByText('Dates are compared with 15 January 2027, 08:01 UTC')).toBeVisible();
  await page.getByRole('button', { name: 'Use the current time' }).click();
  await expect(page.getByText('Dates are compared with the current time.')).toBeVisible();
  await check(page);
  await openEachStep(page);
  await expect(page.getByText(`at the verification time ${now}`)).toBeVisible();
});

// DEMO-024, DEM-013, TRC-004.
test('DEMO-024: the list switches between the two levels of steps', async ({ page }) => {
  const result = resultOf(example('mailing-list'));
  // The page shows a hint inside its step, and the root as the count on the button.
  const listed = (steps: Step[]): number =>
    steps.filter((step) => step.position !== '' && step.kind !== 'hint').length;
  await open(page);
  await checkExample(page, 'Changed by a mailing list');
  const deciding = page.getByRole('button', { name: 'Deciding steps' });
  const all = page.getByRole('button', { name: /^All \d+ steps$/ });
  await expect(deciding).toHaveAttribute('aria-pressed', 'true');
  await openEachStep(page);
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(rows(page)).toHaveCount(listed(result.all));
  await deciding.click();
  await expect(deciding).toHaveAttribute('aria-pressed', 'true');
  await expect(rows(page)).toHaveCount(listed(result.deciding));
  expect(listed(result.all)).toBeGreaterThan(listed(result.deciding));
});

// DEMO-026, DEM-013, TRC-003.
test('DEMO-026: a hint shows as a possible cause inside its step', async ({ page }) => {
  const result = resultOf(example('mailing-list'));
  const hint = result.all.find((step) => step.kind === 'hint');
  expect(hint).toBeDefined();
  await open(page);
  await checkExample(page, 'Changed by a mailing list');
  await rows(page).filter({ hasText: 'body hash' }).first().click();
  await expect(page.locator('.step.chosen').getByText(`Possible cause, not proven: ${hint?.text}`))
    .toBeVisible();
  await openEachStep(page);
  await expect(rows(page).filter({ hasText: hint?.text ?? '' })).toHaveCount(0);
});
