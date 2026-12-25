// What the browser tests share.

import { readFile } from 'node:fs/promises';

import { expect } from '@playwright/test';
import type { Locator, Page, Request } from '@playwright/test';

import { EXAMPLES } from '../../src/examples.ts';
import type { Example } from '../../src/examples.ts';
import { replyTo } from '../lookup-support.ts';

/** The addresses of both DNS providers. */
export const PROVIDERS = /^https:\/\/(cloudflare-dns\.com|dns\.google)\//;

export function example(id: string): Example {
  const found = EXAMPLES.find((each) => each.id === id);
  expect(found, id).toBeDefined();
  return found as Example;
}

/** Opens the page and waits for its first screen. */
export async function open(page: Page): Promise<void> {
  await page.goto('./');
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
}

/** Chooses the example with the label `label` and checks it. */
export async function checkExample(page: Page, label: string): Promise<void> {
  await page.getByRole('button', { name: label }).click();
  await check(page);
}

/** Starts the check and waits for the result screen. */
export async function check(page: Page): Promise<void> {
  await page.getByRole('button', { name: 'Check message' }).click();
  await expect(page.getByRole('heading', { name: 'Steps' })).toBeVisible();
}

/** Opens `bytes` as a file, with the button that a user chooses. */
export async function openFile(
  page: Page, name: string, bytes: string, button = 'Open an .eml file',
): Promise<void> {
  const chooser = page.waitForEvent('filechooser');
  await page.getByRole('button', { name: button }).click();
  await (await chooser).setFiles({ name, mimeType: '', buffer: Buffer.from(bytes) });
}

export async function openCase(page: Page, name: string, bytes: string): Promise<void> {
  await openFile(page, name, bytes, 'Open a saved case');
}

/** Saves the case of the result, and gives the text of the file. */
export async function saveCase(page: Page): Promise<string> {
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Save as a case file' }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe('assaytrum-case.json');
  await expect(page.getByText('Your browser downloads the case as assaytrum-case.json.'))
    .toBeVisible();
  return readFile(await file.path(), 'utf8');
}

/** Fills in the envelope and the records of `input`, and turns the time checks off, since the
 * clock of the computer isn't at the time of the message. */
export async function fillRest(page: Page, input: Example): Promise<void> {
  await page.getByLabel('Client IP address').fill(input.clientIp);
  await page.getByLabel('HELO name').fill(input.helo);
  await page.getByLabel('MAIL FROM').fill(input.mailFrom);
  await page.getByLabel('RCPT TO').fill(input.rcptTo);
  await page.locator('#records').fill(input.records);
  await page.getByRole('checkbox', { name: 'Check dates and expiry' }).uncheck();
}

/** Answers for both providers with `records`, and gives the requests that reach them. */
export async function serve(page: Page, records: string): Promise<Request[]> {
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
export async function prepare(page: Page, input: Example, provider: string): Promise<void> {
  await open(page);
  await fillRest(page, input);
  await page.getByLabel('Message', { exact: true }).fill(input.message);
  await page.getByRole('button', { name: provider }).click();
}

/** The sentence of the result screen. */
export function sentence(page: Page): Locator {
  return page.getByRole('heading', { level: 1 });
}

/** The steps that the list shows. */
export function rows(page: Page): Locator {
  return page.locator('.tree .step-row');
}

/** Shows the steps of the full level, and opens each closed one from the top. The clicks run in
 * the page, because a trace has too many steps for a message to the browser about each. */
export async function openEachStep(page: Page): Promise<void> {
  await page.getByRole('button', { name: /^All \d+ steps$/ }).click();
  await page.locator('.tree').evaluate(async (tree) => {
    const closed = (): HTMLElement | null =>
      tree.querySelector<HTMLElement>('.step-row[aria-expanded="false"]');
    for (let row = closed(); row !== null; row = closed()) {
      row.click();
      // The page draws the change before the next task.
      await new Promise((resolve) => {
        setTimeout(resolve);
      });
    }
  });
  await expect(rows(page).and(page.locator('[aria-expanded="false"]'))).toHaveCount(0);
}
