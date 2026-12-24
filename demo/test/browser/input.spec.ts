// Browser tests of the message box and of opened files. The scenarios are in docs/testing/demo.md.

import { expect, test } from '@playwright/test';

import {
  check, example, fillRest, open, openEachStep, openFile, saveCase, sentence,
} from './support.ts';

const PASSES = example('passes');
const FROM_VOID = 'DMARC passes: this is from void.test';

// DEMO-001, DEM-008, STR-011, RFC 6376 §5.3. The hashes of the message cover its CRLFs.
test('DEMO-001: a pasted message gets CRLF line endings', async ({ page }) => {
  await open(page);
  await page.getByLabel('Message', { exact: true }).fill(PASSES.message);
  await expect(page.getByText('Pasting doesn\'t keep the original line endings.')).toBeVisible();
  await fillRest(page, PASSES);
  await check(page);
  await expect(sentence(page)).toHaveText(FROM_VOID);
});

// DEMO-003, DEM-008, STR-011.
test('DEMO-003: a file with CRLF line endings gives no warning', async ({ page }) => {
  await open(page);
  await openFile(page, 'lunch.eml', PASSES.message);
  await expect(page.getByText('Checking the exact bytes of lunch.eml.')).toBeVisible();
  await expect(page.getByText('which mail uses')).toHaveCount(0);
  await fillRest(page, PASSES);
  await check(page);
  await expect(sentence(page)).toHaveText(FROM_VOID);
});

// DEMO-004, DEMO-005, DEM-008, RFC 5321 §2.3.8, RFC 6376 §5.3.
test('DEMO-004, DEMO-005: the page offers to convert the line breaks of a file', async ({ page }) => {
  await open(page);
  await openFile(page, 'lunch.eml', PASSES.message.replaceAll('\r\n', '\n'));
  const count = PASSES.message.split('\r\n').length - 1;
  await expect(page.getByText(`${count} line breaks in this file aren't CRLF, which mail uses.`))
    .toBeVisible();
  await expect(page.getByRole('radio', { name: 'Check the bytes as they are' })).toBeVisible();
  await page.getByRole('radio', { name: 'Convert them to CRLF' }).check();
  await expect(page.getByText('Checking lunch.eml with converted line endings.')).toBeVisible();
  await fillRest(page, PASSES);
  await check(page);
  await expect(sentence(page)).toHaveText(FROM_VOID);
  expect(JSON.parse(await saveCase(page))).toHaveProperty('line_endings', 'lf');
});

// DEMO-006, DEM-008, HDR-012. Without a CRLF, the whole file is one line of the header section.
test('DEMO-006: the page checks the bytes of a file as they are', async ({ page }) => {
  await open(page);
  const message = PASSES.message.replaceAll('\r\n', '\n');
  await openFile(page, 'lunch.eml', message);
  await page.getByRole('radio', { name: 'Check the bytes as they are' }).check();
  await fillRest(page, PASSES);
  await check(page);
  await openEachStep(page);
  await expect(page.getByText(`CR: 0, LF: ${message.split('\n').length - 1}.`)).toBeVisible();
  await expect(page.locator('.source .number')).toHaveCount(1);
  expect(JSON.parse(await saveCase(page))).toHaveProperty('line_endings', 'crlf');
});

// DEMO-007, DEM-008, STR-011.
test('DEMO-007: a bare CR before a CRLF stays, and gives no warning', async ({ page }) => {
  await open(page);
  const message = PASSES.message.replace('at noon.\r\n', 'at noon.\r\nA\r\r\n');
  await openFile(page, 'lunch.eml', message);
  await expect(page.getByText('Checking the exact bytes of lunch.eml.')).toBeVisible();
  await expect(page.getByText('which mail uses')).toHaveCount(0);
  await fillRest(page, PASSES);
  await check(page);
  await openEachStep(page);
  await expect(page.getByText('CR: 1, LF: 0.').first()).toBeVisible();
});
