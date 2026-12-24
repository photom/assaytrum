import { readFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import type { Plugin } from 'vite';
import { PROVIDERS } from './src/providers.ts';
import { dayOf } from './suffix-list.ts';

/** The DNS-over-HTTPS servers, which are the only other sites that the page may ask. */
const SERVERS = Object.values(PROVIDERS).map(({ url }) => new URL(url).origin);

/** What the built page may load. The page has no inline script and no inline style (DEM-015). */
const POLICY = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "font-src 'self'",
  `connect-src 'self' ${SERVERS.join(' ')}`,
  "img-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
].join('; ');

/** Puts the policy into the built page. Vite's own server needs inline scripts. */
const policy: Plugin = {
  name: 'assaytrum-policy',
  apply: 'build',
  transformIndexHtml: () => [{
    tag: 'meta',
    attrs: { 'http-equiv': 'Content-Security-Policy', content: POLICY },
    injectTo: 'head-prepend',
  }],
};

/** The license files that the site serves, and where the build finds each (DEM-015). */
const LICENSES: [string, string][] = [
  ['atkinson-hyperlegible-next.txt', 'node_modules/@fontsource/atkinson-hyperlegible-next/LICENSE'],
  ['atkinson-hyperlegible-mono.txt', 'node_modules/@fontsource/atkinson-hyperlegible-mono/LICENSE'],
  ['rust-crates.txt', 'src/wasm/rust-crates.txt'],
  ['rust-library.html', 'src/wasm/rust-library.html'],
];

/** Copies the license files into the site. Vite writes the one of the npm packages itself. */
const licenses: Plugin = {
  name: 'assaytrum-licenses',
  apply: 'build',
  generateBundle() {
    for (const [name, path] of LICENSES) {
      const source = readFileSync(new URL(path, import.meta.url), 'utf8');
      this.emitFile({ type: 'asset', fileName: `licenses/${name}`, source });
    }
  },
};

const suffixList = readFileSync(
  new URL('public-suffix-list/public_suffix_list.dat', import.meta.url), 'utf8',
);

export default defineConfig({
  // The site can live below any path, such as /assaytrum/ on GitHub Pages.
  base: './',
  // The check screen shows the day before it loads the list (DEM-009).
  define: { SUFFIX_LIST_DAY: JSON.stringify(dayOf(suffixList)) },
  build: {
    target: 'es2024',
    // The policy forbids `data:` addresses.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    license: { fileName: 'licenses/npm-packages.txt' },
  },
  plugins: [policy, licenses],
});
