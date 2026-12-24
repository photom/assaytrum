// Tests of the list of licenses in the site. The scenarios are in docs/testing/demo.md.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { linkedPackages, notices } from '../notices.ts';
import type { Metadata } from '../notices.ts';

function crate(id: string, kind = 'lib'): Metadata['packages'][number] {
  return {
    id, name: id, version: '1.0.0', source: 'registry', manifest_path: `/${id}/Cargo.toml`,
    targets: [{ kind: [kind] }],
  };
}

function node(id: string, deps: [string, string | null][]): Metadata['resolve']['nodes'][number] {
  return { id, deps: deps.map(([pkg, kind]) => ({ pkg, dep_kinds: [{ kind }] })) };
}

// DEMO-039, DEM-015.
test('DEMO-039: the list of licenses has the crates whose code is in the module', () => {
  const metadata: Metadata = {
    packages: [
      crate('page'), crate('hash'), crate('bytes'), crate('macro', 'proc-macro'),
      crate('parser'), crate('tool'), crate('bench'),
    ],
    resolve: {
      nodes: [
        node('page', [['hash', null], ['macro', null], ['tool', 'build'], ['bench', 'dev']]),
        node('hash', [['bytes', null]]), node('bytes', []), node('macro', [['parser', null]]),
        node('parser', []), node('tool', []), node('bench', []),
      ],
    },
  };
  assert.deepEqual(
    linkedPackages(metadata, 'page').map(({ name }) => name), ['bytes', 'hash', 'page'],
  );
});

// DEMO-039, DEM-015.
test('DEMO-039: each license text comes once, below the crates that have it', () => {
  const text = notices([
    { name: 'hash 1.0.0', texts: ['Apache\n', 'MIT, hash\n'] },
    { name: 'bytes 1.0.0', texts: ['Apache\n'] },
  ]);
  const parts = text.split(/\n-+\n\n/);
  assert.deepEqual(parts, ['hash 1.0.0, bytes 1.0.0\n\nApache\n', 'hash 1.0.0\n\nMIT, hash\n']);
  assert.throws(() => notices([{ name: 'bare 1.0.0', texts: [] }]), /bare 1\.0\.0 has no license/);
});
