// Browser tests of saved cases. The scenarios are in docs/testing/demo.md.

import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';

import {
  check, checkExample, example, fillRest, open, openCase, openEachStep, saveCase, sentence,
} from './support.ts';

const PASSES = example('passes');
const LIST = 'Changed by a mailing list';

/** What the page shows of a result, with each step open. */
async function shown(page: Page): Promise<string[]> {
  const first = await page.locator('.band.result h1, .band.result .lead').allInnerTexts();
  await openEachStep(page);
  return [...first, ...await page.locator('.tree').allInnerTexts()];
}

// DEMO-002, DEM-004, DEM-008.
test('DEMO-002: a saved case gives the same result', async ({ page }) => {
  await open(page);
  await page.getByLabel('Message', { exact: true }).fill(PASSES.message);
  await fillRest(page, PASSES);
  await check(page);
  const file = await saveCase(page);
  expect(JSON.parse(file)).toMatchObject({
    type: 'case', line_endings: 'lf', message: { text: PASSES.message.replaceAll('\r\n', '\n') },
  });
  const before = await shown(page);

  await page.reload();
  await openCase(page, 'lunch.json', file);
  await expect(sentence(page)).toBeFocused();
  expect(await shown(page)).toEqual(before);
  expect(await saveCase(page)).toBe(file);
});

// DEMO-069, DEM-003, DEM-018, DNS-004.
test('DEMO-069: the answers of an opened case need no network', async ({ page, baseURL }) => {
  await open(page);
  await checkExample(page, LIST);
  const title = await sentence(page).innerText();
  const file = await saveCase(page);
  await page.goto('./');

  const requests: string[] = [];
  page.on('request', (request) => requests.push(request.url()));
  await openCase(page, 'lunch.json', file);
  await expect(sentence(page)).toHaveText(title);
  await expect(page.getByText('This is the check in lunch.json, run again in this browser.'))
    .toBeVisible();

  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await expect(page.getByRole('button', { name: 'Case file' }))
    .toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByText('The answers come from lunch.json, so nothing is sent.'))
    .toBeVisible();
  await expect(page.getByText('the time of the saved check')).toBeVisible();
  await page.getByLabel('Client IP address').fill('192.0.2.99');
  await check(page);
  await expect(page.locator('.band.result')).toContainText('SPF fails');
  await expect(page.getByText('This is the check in lunch.json')).toHaveCount(0);
  // The site itself serves the fonts.
  expect(requests.filter((url) => !url.startsWith(baseURL ?? ''))).toEqual([]);
});

// DEMO-070, DEM-004, ADR 0131.
test('DEMO-070: the page names an option that it doesn\'t know', async ({ page }) => {
  await open(page);
  await checkExample(page, LIST);
  const file = (await saveCase(page)).replace('"rfc9989"', '"rfc9989","spf_scope":"all"');
  await page.goto('./');
  await openCase(page, 'lunch.json', file);
  const note = page.getByText('This page doesn\'t know an option of the case: spf_scope. '
    + 'The result can differ from the one that was saved.');
  await expect(note).toBeVisible();
  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await expect(note).toBeVisible();
});

// DEMO-071, DEM-018, ADR 0131.
test('DEMO-071: a file that is no case leaves the form as it was', async ({ page }) => {
  await open(page);
  await openCase(page, 'lunch.eml', PASSES.message);
  await expect(page.getByRole('alert'))
    .toContainText('This page can\'t open lunch.eml as a case. document.syntax');
  await expect(page.getByRole('button', { name: LIST })).toHaveAttribute('aria-pressed', 'true');
  await check(page);
  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);
});
