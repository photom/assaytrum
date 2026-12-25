# ADR 0127: The demo lives in the library's workspace and uses TypeScript, Preact and Vite

- Status: Accepted
- Date: 2026-12-24
- Affects: the repository layout, CI, GitHub Pages, the npm packages of the demo, REP-003, and the assaytrum-milter repository

## Context

The browser demo has two jobs: it shows what assaytrum does, and it works as a test bench for the library. It reads the trace, whose format changes together with the library. It needs WebAssembly bindings and a DNS-over-HTTPS resolver that the core must not contain, because the core depends on no browser crate (WSM-002).

The result screen shows one result in several forms at the same time: a sentence, a path to the From domain for each mechanism, the steps, and the message with the lines that the chosen step read. A choice in one part changes the others. Each value on the screen comes from a sender or a DNS publisher, so the page must show it as text and never as markup (DEM-010).

assaytrum-milter is the other consumer of the library. It is a program that an administrator deploys, with its own dependencies (rust-milter, Tokio, configuration) and its own release schedule.

## Options considered

Where the code lives:

- (a) The demo in its own repository, depending on a published assaytrum.
- (b) The demo in the assaytrum repository, as part of a Cargo workspace, with the browser code in its own crate.
- (c) assaytrum-milter in the same workspace as well.

What the page is written in:

- (d) TypeScript without a library, compiled by `tsc` alone. The page then keeps the parts of the screen in step with its own code.
- (e) TypeScript with Preact, built with Vite.
- (f) TypeScript with a larger framework and packages for components, state and styles.

How CI tests the page:

- (g) Playwright, which drives a browser against the built page as a user does.
- (h) `wasm-bindgen-test`, which runs Rust tests in a browser and never opens the page.

## Decision

Options (b), (e) and (g). assaytrum-milter stays in its own repository.

- `crates/assaytrum` is the core library, published to crates.io. It depends on no browser crate.
- `crates/assaytrum-wasm` holds the `wasm-bindgen` bindings and the DNS-over-HTTPS resolver. It is not published at first.
- `demo/` holds the static site. A GitHub Actions workflow builds it and publishes it to GitHub Pages, with no `gh-pages` branch.
- CI builds the core and `assaytrum-wasm` for `wasm32-unknown-unknown` on every change, and runs Playwright tests against the built page in Chromium and Firefox, so a library change that breaks the demo fails its own pull request.
- The page is written in TypeScript with Preact, and Vite builds it. Preact is the only library that the page loads for its interface. Vite, the TypeScript compiler and the test tools run at build time only.
- The site serves its fonts itself. They come from npm packages, and Vite copies them into the site. The site also holds the licenses of the fonts, of Preact and of the crates in the WebAssembly module.
- `package-lock.json` is in the repository, and CI installs the packages that it names.
- The demo stays small. Another library for the interface needs a new ADR.
- assaytrum-milter depends on the published assaytrum crate and never on its internals.

Preact fits the page for three reasons:

- It writes a value into the page as text unless the code asks for markup, so DEM-010 holds without an escaping step.
- A component states what the screen shows for a state, so one value for the chosen step sets what each part of the result screen shows.
- It has no dependencies of its own.

`wasm-bindgen` writes TypeScript declarations for its bindings, so a changed binding fails the compilation of the page.

## Consequences

Positive:
- A change to the trace format updates the library and the demo in one commit.
- GitHub Pages publishes from this public repository on a free plan.
- The page needs no other origin for its code, styles and fonts, so its Content-Security-Policy can refuse them all ([ADR 0128](0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md)).

Negative:
- The repository carries JavaScript tooling next to the Rust crates. Vite brings packages of its own that run on the build machine, and Dependabot raises npm updates too.
- `cargo deny` doesn't see npm packages, so their licenses and advisories need a check of their own.
- If the demo grows into a large front-end application with its own contributors, it moves to its own repository, and that move needs a new ADR.

## References

- [requirements.md: Repository and deliverables](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#repository-and-deliverables)
- [requirements.md: Browser demo](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#browser-demo)
