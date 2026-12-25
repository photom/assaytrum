# Build and test the demo

Use this guide to run the browser demo on your own computer, to change it, or to try a change of the library in it. The demo is a static page in `demo/`. It calls assaytrum through WebAssembly, so a build has two parts: the bindings from Rust, and the page from TypeScript.

## Contents

- [Install the tools](#install-the-tools)
- [Build the bindings](#build-the-bindings)
- [Work on the page](#work-on-the-page)
- [Run the tests](#run-the-tests)
- [Build the site](#build-the-site)
- [Update the Public Suffix List](#update-the-public-suffix-list)
- [Related](#related)

## Install the tools

You need Rust through [rustup](https://rustup.rs/), and Node 26 or later. rustup reads `rust-toolchain.toml` and installs the right compiler together with the WebAssembly target.

The `wasm-bindgen` tool has to have the same version as the crate in `Cargo.lock`. Install that version, and repeat the command after an update of the crate:

```sh
cargo install --locked wasm-bindgen-cli --version "$(cargo pkgid wasm-bindgen | cut -d @ -f 2)"
```

Then install the npm packages that the lockfile names. None of them needs an install script:

```sh
cd demo
npm ci --ignore-scripts
```

Run the commands of the next sections in `demo/` too.

## Build the bindings

```sh
npm run wasm
```

This compiles `crates/assaytrum-wasm` and writes the module, its JavaScript and its TypeScript declarations to `demo/src/wasm/`. The licenses of the crates in the module go there too, and the site serves them. Run it again after each change to a Rust file. Git ignores the directory.

## Work on the page

```sh
npm run dev
```

Vite prints the address of the page and reloads it when you save a file. This page has no Content-Security-Policy, because Vite's development server needs inline scripts. Check a new script, style or font in the built site too.

If you choose Cloudflare or Google as the DNS source, the page sends its lookups to that provider, also from your own computer. The browser tests answer in place of both providers.

## Run the tests

```sh
npm run typecheck
npm test
```

The tests run in Node against the bindings that you built. They cover the message handling, the examples, the sentence, the paths and the highlights. Each test names a scenario of [demo.md](../testing/demo.md).

The browser tests run against the built site, in Chromium and Firefox. Playwright downloads both browsers once:

```sh
npx playwright install --with-deps chromium firefox
npm run build
npm run test:browser
```

Add `-- --project=firefox` to the last command to run them in one browser. If something else already listens on port 4173, Playwright takes it for the site. Stop it first.

## Build the site

```sh
npm run build
npm run preview
```

The first command checks the types and writes the site to `demo/dist/`. The second serves it, with the Content-Security-Policy, at the address that it prints. The links between its files are relative, so you can put them below any path of a web server.

The Pages workflow builds the same site from `main` and publishes it at <https://photom.github.io/assaytrum/>, with the API reference below `api/`. When you merge a pull request that changes the demo, the change goes public. For a pull request, the workflow builds the site without publishing it.

## Update the Public Suffix List

In RFC 7489 mode, the page takes public suffixes from the copy in `demo/public-suffix-list/`. Replace the copy with the current list, and look at the difference:

```sh
npm run suffix-list
git diff --stat public-suffix-list
```

The script downloads the list from publicsuffix.org, which asks for no more than one download a day. If the copy is of the same day, the script leaves it as it is. Run the tests, and open a pull request with the new copy.

A test checks the list with `test_psl.txt`, from the repository of the list. If it fails after an update, a rule that the file relies on may have changed. Take the file from the commit that the list names in its `COMMIT` line, and change the commit in [Third-party test data](../testing/README.md#third-party-test-data).

## Related

- [Design of the demo](../reference/design/demo.md): what each screen shows, and what leaves the browser
- [ADR 0127](../adr/0127-the-demo-lives-in-the-library-workspace-and-uses-typescript-preact-and-vite.md): why the demo uses TypeScript, Preact and Vite
- [ADR 0128](../adr/0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md): what the Content-Security-Policy allows
- [ADR 0136](../adr/0136-the-demo-serves-a-copy-of-the-public-suffix-list-as-a-file-of-its-own-and-compares-all-of-its-rules-in-lookup-form.md): how the page uses the Public Suffix List
