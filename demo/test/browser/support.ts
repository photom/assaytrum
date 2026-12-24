// What the browser tests share.

import { expect } from '@playwright/test';
import type { Locator, Page } from '@playwright/test';

import { EXAMPLES } from '../../src/examples.ts';
import type { Example } from '../../src/examples.ts';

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
export async function openFile(page: Page, name: string, bytes: string): Promise<void> {
  const chooser = page.waitForEvent('filechooser');
  await page.getByRole('button', { name: 'Open an .eml file' }).click();
  await (await chooser).setFiles({ name, mimeType: 'message/rfc822', buffer: Buffer.from(bytes) });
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

/** The sentence of the result screen. */
export function sentence(page: Page): Locator {
  return page.getByRole('heading', { level: 1 });
}

/** The steps that the list shows. */
export function rows(page: Page): Locator {
  return page.locator('.tree .step-row');
}

/** Shows the steps of the full level, and chooses each of them from the top, so that each one
 * opens. */
export async function openEachStep(page: Page): Promise<void> {
  await page.getByRole('button', { name: /^All \d+ steps$/ }).click();
  for (let index = 0; index < await rows(page).count(); index += 1) {
    const row = rows(page).nth(index);
    if (await row.getAttribute('aria-expanded') !== 'true') {
      await row.click();
    }
  }
}
