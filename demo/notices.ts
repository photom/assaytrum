// Writes the licenses of the crates in the WebAssembly module (DEM-015). build-wasm.sh gives it the
// output of `cargo metadata`, and Vite puts the text into the site.

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { text } from 'node:stream/consumers';

export interface Metadata {
  packages: {
    id: string;
    name: string;
    version: string;
    /** Nothing for a crate of this repository. */
    source: string | null;
    manifest_path: string;
    targets: { kind: string[] }[];
  }[];
  resolve: {
    nodes: { id: string; deps: { pkg: string; dep_kinds: { kind: string | null }[] }[] }[];
  };
}

/** A crate and the texts of its license files. */
export interface Licensed {
  name: string;
  texts: string[];
}

const LICENSE_FILE = /^(licen[cs]e|copying|copyright|notice|unlicense)/i;

/** The packages whose code is in the module of `root`: its normal dependencies and theirs. A macro
 * crate and its dependencies run in the compiler only. */
export function linkedPackages(metadata: Metadata, root: string): Metadata['packages'] {
  const packages = new Map(metadata.packages.map((each) => [each.id, each]));
  const nodes = new Map(metadata.resolve.nodes.map((node) => [node.id, node]));
  const found = new Set<string>();
  const waiting = metadata.packages.filter((each) => each.name === root).map((each) => each.id);
  for (let id = waiting.pop(); id !== undefined; id = waiting.pop()) {
    const isMacro = packages.get(id)?.targets
      .some((target) => target.kind.includes('proc-macro')) === true;
    if (isMacro || found.has(id)) {
      continue;
    }
    found.add(id);
    for (const { pkg, dep_kinds: kinds } of nodes.get(id)?.deps ?? []) {
      if (kinds.some(({ kind }) => kind === null)) {
        waiting.push(pkg);
      }
    }
  }
  return metadata.packages.filter((each) => found.has(each.id))
    .sort((left, right) => left.name.localeCompare(right.name, 'en'));
}

/** The license texts, each once, below the names of the crates that come with it. */
export function notices(crates: Licensed[]): string {
  const users = new Map<string, string[]>();
  for (const { name, texts } of crates) {
    if (texts.length === 0) {
      throw new Error(`${name} has no license file`);
    }
    for (const each of texts) {
      users.set(each, [...(users.get(each) ?? []), name]);
    }
  }
  const parts = [...users].map(([each, names]) => `${names.join(', ')}\n\n${each.trim()}\n`);
  return parts.join(`\n${'-'.repeat(80)}\n\n`);
}

function licensesOf(manifest: string): string[] {
  const directory = dirname(manifest);
  return readdirSync(directory).filter((name) => LICENSE_FILE.test(name)).sort()
    .map((name) => readFileSync(join(directory, name), 'utf8'));
}

/** The licenses of assaytrum itself: its own, and that of the table from the Unicode database. */
function ownLicenses(): string[] {
  return ['../LICENSE', '../crates/assaytrum/src/idna/unicode/UNICODE-LICENSE']
    .map((path) => readFileSync(new URL(path, import.meta.url), 'utf8'));
}

if (import.meta.main) {
  const metadata = JSON.parse(await text(process.stdin)) as Metadata;
  const crates: Licensed[] = [{ name: 'assaytrum', texts: ownLicenses() }];
  for (const { name, version, source, manifest_path: manifest } of
    linkedPackages(metadata, 'assaytrum-wasm')) {
    if (source !== null) {
      crates.push({ name: `${name} ${version}`, texts: licensesOf(manifest) });
    }
  }
  process.stdout.write(notices(crates));
}
