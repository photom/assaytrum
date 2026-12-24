// Tests of the npm packages in the lockfile. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

interface Locked {
  license?: string;
  resolved?: string;
  integrity?: string;
}

const LICENSES = ['MIT', 'Apache-2.0', 'BSD-3-Clause', 'ISC'];

/** Whether `license` of the package `name` is compatible with the MIT license of assaytrum. */
function allowed(name: string, license: string | undefined): boolean {
  switch (license) {
    case undefined:
      return false;
    // The site serves the fonts with their license (DEM-015).
    case 'OFL-1.1':
      return name.startsWith('@fontsource/');
    // Vite uses this tool on the build machine. The site has no code of it.
    case 'MPL-2.0':
      return /^lightningcss(-|$)/.test(name);
    default:
      return LICENSES.includes(license);
  }
}

// DEMO-098, STB-002.
test('DEMO-098: each npm package has a compatible license and a hash', () => {
  const path = new URL('../package-lock.json', import.meta.url);
  const lockfile = JSON.parse(readFileSync(path, 'utf8')) as { packages: Record<string, Locked> };
  const wrong: string[] = [];
  let count = 0;
  for (const [place, { license, resolved, integrity }] of Object.entries(lockfile.packages)) {
    if (place === '') {
      continue; // The demo itself.
    }
    count += 1;
    const name = place.slice(place.lastIndexOf('node_modules/') + 'node_modules/'.length);
    if (!allowed(name, license)) {
      wrong.push(`${name} has the license ${license}`);
    }
    if (!resolved?.startsWith('https://registry.npmjs.org/') || !integrity?.startsWith('sha512-')) {
      wrong.push(`${name} doesn't come from the npm registry with a hash`);
    }
  }
  assert.ok(count > 0);
  assert.deepEqual(wrong, []);
});
