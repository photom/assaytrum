// Browser tests of the page as a whole: the keyboard, a narrow window, and what the site serves.
// The scenarios are in docs/testing/demo.md.

import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';

import { checkExample, open, openEachStep, sentence } from './support.ts';

/** The controls that the Tab key can reach, in the order of the page. */
const CONTROLS = 'a[href], button:enabled, input:enabled:not([hidden]), textarea, select';

/** Presses Tab until the focus is on the control `name`, and gives the number of the control with
 * the focus after each press. Each of them has to show the focus. */
async function tabTo(page: Page, name: string): Promise<number[]> {
  const visited: number[] = [];
  for (let press = 0; press < 80; press += 1) {
    await page.keyboard.press('Tab');
    const { index, text, outline } = await page.evaluate((controls) => {
      const active = document.activeElement;
      const outlineOf = active === null ? 'none' : getComputedStyle(active).outlineStyle;
      return {
        index: active === null ? -1 : [...document.querySelectorAll(controls)].indexOf(active),
        text: active?.textContent.trim() ?? '',
        outline: outlineOf,
      };
    }, CONTROLS);
    if (index === -1) {
      continue;
    }
    expect(outline, text).not.toBe('none');
    visited.push(index);
    if (text === name) {
      return visited;
    }
  }
  throw new Error(`the Tab key doesn't reach "${name}"`);
}

function expectPageOrder(visited: number[]): void {
  expect(visited).toEqual([...visited].sort((left, right) => left - right));
}

// DEMO-027, DEM-014.
test('DEMO-027: the page works with the keyboard alone', async ({ page }) => {
  await open(page);
  expectPageOrder(await tabTo(page, 'Forwarded with DKIM2'));
  await page.keyboard.press('Enter');
  const rest = await tabTo(page, 'Check message');
  expectPageOrder(rest);
  // The form between the examples and the button: the message, the envelope and the records.
  expect(rest.length).toBeGreaterThan(8);
  await page.keyboard.press('Enter');
  await expect(sentence(page)).toHaveText('DMARC fails, but DKIM2 leads back to void.test');
  await expect(sentence(page)).toBeFocused();

  expectPageOrder(await tabTo(page, 'Edit and check again'));
  const row = page.locator('.tree .step-row').first();
  while (!await row.evaluate((element) => element === document.activeElement)) {
    await page.keyboard.press('Tab');
  }
  await page.keyboard.press('Enter');
  await expect(row).toHaveAttribute('aria-current', 'true');
  await expect(page.locator('.step.chosen').getByRole('link').first()).toBeVisible();

  const edit = page.getByRole('button', { name: 'Edit and check again' });
  while (!await edit.evaluate((element) => element === document.activeElement)) {
    await page.keyboard.press('Shift+Tab');
  }
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'See why a message passes or fails' }))
    .toBeFocused();
});

// DEMO-093, DEM-014.
test('DEMO-093: a screen appears with the focus on its heading', async ({ page }) => {
  await open(page);
  const seen = await page.evaluateHandle(() => {
    const focused: boolean[] = [];
    let last = document.querySelector('h1');
    // The browser calls this right after a change, before the user can press a key.
    new MutationObserver(() => {
      const heading = document.querySelector('h1');
      if (heading !== last) {
        last = heading;
        focused.push(document.activeElement === heading);
      }
    }).observe(document.body, { childList: true, subtree: true });
    return focused;
  });
  await checkExample(page, 'Passes every check');
  await page.getByRole('button', { name: 'Edit and check again' }).click();
  await expect(page.getByRole('button', { name: 'Check message' })).toBeVisible();
  expect(await seen.jsonValue()).toEqual([true, true]);
});

// DEMO-028, DEM-014.
test.describe('in a narrow window', () => {
  test.use({ viewport: { width: 390, height: 844 } });
  for (const label of ['Changed by a mailing list', 'Passes every check', 'Forwarded with DKIM2']) {
    test(`DEMO-028: no screen scrolls sideways: ${label}`, async ({ page }) => {
      const width = (): Promise<number> => page.evaluate(() => document.documentElement.scrollWidth);
      await open(page);
      expect(await width()).toBe(390);
      await checkExample(page, label);
      expect(await width()).toBe(390);
      await openEachStep(page);
      expect(await width()).toBe(390);
    });
  }
  test('DEMO-028: the sign screen doesn\'t scroll sideways', async ({ page }) => {
    const width = (): Promise<number> => page.evaluate(() => document.documentElement.scrollWidth);
    await open(page);
    await page.getByRole('link', { name: 'Sign' }).click();
    await page.getByRole('button', { name: 'DKIM2' }).click();
    expect(await width()).toBe(390);
    await page.getByRole('radio', { name: 'ML-DSA-44' }).check();
    await page.getByRole('button', { name: 'Generate a key and sign' }).click();
    await expect(page.locator('.signed mark')).toBeVisible();
    expect(await width()).toBe(390);
  });
});

// DEMO-103, DEM-020, REP-004.
test('DEMO-103: the top of each screen links to the API reference and the source', async ({
  page,
}) => {
  const linked = async (): Promise<void> => {
    const top = page.getByRole('banner');
    await expect(top.getByRole('link', { name: 'API reference' }))
      .toHaveAttribute('href', 'https://photom.github.io/assaytrum/api/assaytrum/');
    await expect(top.getByRole('link', { name: 'Source on GitHub' }))
      .toHaveAttribute('href', 'https://github.com/photom/assaytrum');
  };
  await open(page);
  await linked();
  await checkExample(page, 'Passes every check');
  await linked();
  await page.getByRole('link', { name: 'Sign' }).click();
  await expect(page.getByRole('button', { name: 'Generate a key and sign' })).toBeVisible();
  await linked();
});

// DEMO-029, DEM-015.
test('DEMO-029: the site serves all that the page loads', async ({ page, baseURL }) => {
  const loaded: [string, number][] = [];
  const problems: string[] = [];
  page.on('response', (response) => loaded.push([response.url(), response.status()]));
  page.on('console', (message) => {
    if (message.type() === 'error') {
      problems.push(message.text());
    }
  });
  await page.addInitScript(() => {
    addEventListener('securitypolicyviolation', (event) => {
      console.error(`${event.violatedDirective} blocked ${event.blockedURI}`);
    });
  });
  await open(page);
  await checkExample(page, 'Changed by a mailing list');
  const fonts = await page.evaluate(async () => {
    await document.fonts.ready;
    return [...document.fonts].filter((font) => font.status === 'loaded').length;
  });
  expect(fonts).toBeGreaterThan(0);
  await expect(page.locator('meta[http-equiv="Content-Security-Policy"]')).toHaveCount(1);
  for (const ending of ['.js', '.css', '.wasm', '.woff2']) {
    expect(loaded.filter(([url]) => url.endsWith(ending)), ending).not.toEqual([]);
  }
  expect(loaded.filter(([url, status]) => !url.startsWith(baseURL ?? '') || status !== 200))
    .toEqual([]);
  expect(problems).toEqual([]);

  const links = page.getByRole('contentinfo').getByRole('link');
  const count = await links.count();
  // Two fonts, the npm packages, the Rust crates and Rust's standard library.
  expect(count).toBe(5);
  for (let index = 0; index < count; index += 1) {
    const address = await links.nth(index).getAttribute('href');
    const response = await page.request.get(address ?? '');
    expect(response.status(), address ?? '').toBe(200);
    expect(await response.text()).toMatch(/licen[sc]e/i);
  }
});
