# ADR 0128: The page of the demo carries a Content-Security-Policy that allows only its own site and the DNS providers

- Status: Accepted
- Date: 2026-12-24
- Affects: the built page of `demo/`, DEM-003, DEM-010, DEM-015, and the browser tests

## Context

The page shows values that senders and DNS publishers control (TRC-013), and it holds the whole message that the user checks. Preact writes each value as text, so none of them becomes markup (DEM-010, [ADR 0127](0127-the-demo-lives-in-the-library-workspace-and-uses-typescript-preact-and-vite.md)). If a later change breaks that rule, a Content-Security-Policy still keeps the browser from running a script out of a message, and from sending the message to another site.

GitHub Pages sends no response header that a site chooses. A policy can also sit in a `<meta>` element of the page. There, a browser ignores `frame-ancestors`, `sandbox` and `report-uri`, so the page can't say who may put it in a frame.

## Options considered

- (a) A policy in a `<meta>` element that forbids everything it doesn't name.
- (b) No policy, and the rules of DEM-010 alone.
- (c) A host that lets the site set response headers, in place of GitHub Pages.

## Decision

Option (a). The built page carries this policy as its first element in the head:

| Directive | Value | Reason |
|---|---|---|
| `default-src` | `'none'` | Whatever has no directive of its own is forbidden |
| `script-src` | `'self' 'wasm-unsafe-eval'` | The scripts of the site, and WebAssembly, which needs the second value. JavaScript's `eval` stays forbidden |
| `style-src`, `font-src`, `img-src` | `'self'` | The files of the site |
| `connect-src` | `'self'`, and the DNS-over-HTTPS providers that the page offers | The page fetches its WebAssembly module from the site. Queries go to the providers only (DEM-003) |
| `base-uri`, `form-action` | `'none'` | Injected markup can't change where links and forms lead |
| `require-trusted-types-for` | `'script'` | A browser that supports it refuses text where markup or a script is expected |

- The page has no inline script and no inline style.
- The page offers a fixed list of providers. A field for any other URL would need a `connect-src` that allows each HTTPS host.
- The development server of Vite needs inline scripts, so only the built page carries the policy. The browser tests run against the built page.

Option (b) leaves a single barrier between a sender's text and the page. Option (c) adds a second place that publishes, for `frame-ancestors` alone. The page has no login and changes nothing on a server, so a frame around it gives an attacker little.

## Consequences

Positive:
- A mistake in the page that turns a value into markup runs no script.
- A file from another site doesn't load, so the browser tests notice when a change adds one.

Negative:
- Any site can show the page in a frame.
- A new provider changes the policy too.

## References

- [requirements.md: Browser demo](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#browser-demo)
- [threat-model.md](../reference/design/threat-model.md)
- [Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)
