import { readFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import type { Plugin } from 'vite';

/** What the built page may load. The page has no inline script and no inline style (DEM-015). */
const POLICY = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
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

/** Copies the license of the fonts into the site (DEM-015). */
const licenses: Plugin = {
  name: 'assaytrum-licenses',
  apply: 'build',
  generateBundle() {
    for (const font of ['atkinson-hyperlegible-next', 'atkinson-hyperlegible-mono']) {
      const source = readFileSync(
        new URL(`node_modules/@fontsource/${font}/LICENSE`, import.meta.url), 'utf8',
      );
      this.emitFile({ type: 'asset', fileName: `licenses/${font}.txt`, source });
    }
  },
};

export default defineConfig({
  // The site can live below any path, such as /assaytrum/ on GitHub Pages.
  base: './',
  build: { target: 'es2024', assetsInlineLimit: 0, modulePreload: { polyfill: false } },
  plugins: [policy, licenses],
});
