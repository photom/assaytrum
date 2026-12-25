// Browser tests of DMARC by RFC 7489, with the copy of the Public Suffix List that the site serves.
// The scenarios are in docs/testing/demo.md.

import { expect, test } from '@playwright/test';
import type { Locator, Page, Route } from '@playwright/test';

import {
  check, checkExample, example, open, openCase, openEachStep, prepare, rows, saveCase, sentence,
  serve,
} from './support.ts';

const LIST = /\/public_suffix_list-[^/]*\.dat$/;
const EXAMPLE = 'Changed by a mailing list';

/** The steps that name the list. */
function naming(page: Page): Locator {
  return rows(page).filter({ hasText: 'The name of the list: "Public Suffix List 20' });
}

async function chooseOlderRules(page: Page): Promise<void> {
  await page.getByLabel('DMARC rules').selectOption('RFC 7489 (older)');
}

// DEMO-080, DEM-009, ADR 0136.
test('DEMO-080: a check by RFC 7489 loads the list and names it', async ({ page }) => {
  const problems: string[] = [];
  page.on('console', (message) => problems.push(message.text()));
  const loads: string[] = [];
  page.on('request', (request) => {
    if (LIST.test(request.url())) {
      loads.push(request.url());
    }
  });
  await open(page);
  await expect(page.getByText('Public Suffix List')).toHaveCount(0);
  await checkExample(page, EXAMPLE);
  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await chooseOlderRules(page);
  const note = page.locator('.rules p');
  await expect(note).toContainText(/its copy of the Public Suffix List of \d+ \p{L}+ 20\d\d\./u);
  await expect(note.getByRole('link', { name: 'Public Suffix List' })).toHaveAttribute('href', LIST);
  await expect(note.getByRole('link', { name: 'Mozilla Public License 2.0' })).toBeVisible();
  expect(loads).toEqual([]);

  await check(page);
  expect(loads).toHaveLength(1);
  await openEachStep(page);
  await expect(naming(page)).toHaveCount(1);
  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await check(page);
  expect(loads).toHaveLength(1);

  // A case has the answers of the list.
  const title = await sentence(page).innerText();
  const file = await saveCase(page);
  await page.goto('./');
  await openCase(page, 'lunch.json', file);
  await expect(sentence(page)).toHaveText(title);
  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await expect(page.getByLabel('DMARC rules')).toHaveValue('7489');
  await expect(note).toHaveCount(0);
  expect(loads).toHaveLength(1);
  expect(problems).toEqual([]);
});

// DEMO-081, DEM-009, DEM-014.
test('DEMO-081: a list that comes late or not at all', async ({ page }) => {
  const late: Route[] = [];
  await page.route(LIST, (route) => { late.push(route); });
  await open(page);
  await page.getByRole('button', { name: EXAMPLE }).click();
  await chooseOlderRules(page);
  await page.getByRole('button', { name: 'Check message' }).click();
  await expect(page.locator('.progress')).toHaveText('Loading the Public Suffix List.');
  await page.getByRole('button', { name: 'Stop' }).click();
  await expect(page.locator('.progress')).toHaveText('You stopped the check.');

  await page.getByRole('button', { name: 'Check message' }).click();
  await expect(page.locator('.progress')).toHaveText('Loading the Public Suffix List.');
  for (const route of late) {
    await route.abort();
  }
  await expect(page.getByRole('alert'))
    .toContainText('The page couldn\'t load its copy of the Public Suffix List.');
  await expect(page.getByLabel('DMARC rules')).toBeFocused();
  await page.unroute(LIST);
  await check(page);
});

// DEMO-082, DEM-009, DEM-016.
test('DEMO-082: a check with a DNS provider uses the list too', async ({ page }) => {
  const input = example('mailing-list');
  const requests = await serve(page, input.records);
  await prepare(page, input, 'Google');
  await chooseOlderRules(page);
  await check(page);
  expect(requests.length).toBeGreaterThan(2);
  await openEachStep(page);
  await expect(naming(page)).toHaveCount(1);
});
