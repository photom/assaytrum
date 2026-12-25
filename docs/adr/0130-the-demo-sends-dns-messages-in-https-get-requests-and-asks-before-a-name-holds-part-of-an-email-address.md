# ADR 0130: The demo sends DNS messages in HTTPS GET requests, and asks before a name holds part of an email address

- Status: Accepted
- Date: 2026-12-24
- Affects: `crates/assaytrum-wasm`, `demo/`, DEM-002, DEM-003, and what a DNS provider learns from a check

## Context

A page can't send a DNS query, but it can send an HTTPS request to a DNS-over-HTTPS server. The page offers Cloudflare and Google (DEM-002). A check asks its questions in several rounds, because an SPF record decides which names come next (ADR 0017).

The provider sees each name and the user's IP address. Most names come from domains that are in public DNS anyway. SPF macros are the exception: `%{l}` puts the part before the @ of the MAIL FROM address into a name, and `%{s}` the whole address (RFC 7208 §7.2). A record that the check reaches through such a name can repeat the part with `%{d}`. The person who pastes a message doesn't expect that part of an address in it leaves the browser (DEM-003).

`assaytrum-wasm` drives its checks with its own loop (ADR 0048). The answer to a question tells apart records, a missing name, a name without such records, and a temporary failure (DNS-002).

## Options considered

What the page sends:

- (a) DNS messages of RFC 1035 in the media type `application/dns-message` of RFC 8484.
- (b) The JSON form that each provider has besides. No RFC defines it.

Who makes and reads the DNS messages:

- (c) `assaytrum-wasm`, with its own code.
- (d) The TypeScript of the page.
- (e) A DNS crate or an npm package.

How the page treats a name with part of an address:

- (f) It says so before the first lookup, and sends each name.
- (g) It asks the user before it sends such a name.
- (h) It never sends one.

## Decision

Options (a), (c) and (g).

The request:

- The page sends an HTTPS GET request for each question, with the DNS message in the variable `dns` (RFC 8484 §4.1). The message has the ID 0, asks for recursion, and has no EDNS option.
- The request has no cookies and no referrer. The browser follows no redirect and keeps no copy of the response, so a second check asks again.
- `assaytrum-wasm` makes the URL. The page calls `fetch` with it, and hands back the status, the media type and the body. The binding needs no crate for promises that way.
- A lookup may take 10 seconds. The page repeats none, and the user can stop the check.

The answer to the question:

| Response | Answer |
|---|---|
| RCODE 0, with records of the type asked for, at the name or at the end of its CNAME records | The records, in the order of the response |
| RCODE 0, without such records | No records |
| RCODE 3 | The name doesn't exist. After CNAME records, this holds for the last name (RFC 2308 §2.1) |
| Any other RCODE, a message with the TC bit, a message that answers another question or that doesn't follow RFC 1035, an HTTP status other than 2xx, another media type, no connection, or no response in 10 seconds | A temporary failure with the reason |

The question to the user:

- Before a name goes out that holds the part before the @, the page shows the name, the part in it, the term of the SPF record that asks for it, and the provider. The user skips the lookup or sends it, and can let the decision stand for the rest of the check.
- The page learns this from the trace: `spf.target` has the `domain-spec` and the name that it expands to, and comes before the question.
- A skipped lookup is a temporary failure with the reason that the user skipped it. SPF then gives `temperror`, and the rest of the check goes on.
- The page doesn't ask when MAIL FROM is empty. The part is `postmaster` then (RFC 7208 §2.4), which is nobody's address.

With option (b), the page would need a reader for each provider, and would depend on a form that a provider can change. With option (d), the code that reads a stranger's octets would be outside the Rust tests. Option (e) brings a full DNS client for five record types. With option (f), the user learns the name too late to stop it. Option (h) leaves SPF without a result for a record that a real receiver evaluates.

## Consequences

Positive:

- One reader serves both providers, and any other server that follows RFC 8484.
- The page sends part of an address only after the user agreed to that name, or to all names of the check.

Negative:

- The binding has a reader for DNS messages to maintain. It reads octets from the network, so its tests include random input.
- A provider has to allow requests from pages of other origins. When it doesn't, each lookup with it gives a temporary failure.
- The trace says that a lookup was skipped only in the text of the temporary failure.

## References

- [RFC 1035 §4.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1)
- [RFC 2308 §2.1](https://www.rfc-editor.org/rfc/rfc2308.html#section-2.1) and [§2.2](https://www.rfc-editor.org/rfc/rfc2308.html#section-2.2)
- [RFC 7208 §2.4](https://www.rfc-editor.org/rfc/rfc7208.html#section-2.4), [§7.2](https://www.rfc-editor.org/rfc/rfc7208.html#section-7.2) and [§11.6](https://www.rfc-editor.org/rfc/rfc7208.html#section-11.6)
- [RFC 8484 §4](https://www.rfc-editor.org/rfc/rfc8484.html#section-4), [§6](https://www.rfc-editor.org/rfc/rfc8484.html#section-6) and [§8.2](https://www.rfc-editor.org/rfc/rfc8484.html#section-8.2)
- [ADR 0017](0017-the-core-does-no-io-and-the-caller-drives-it.md), [ADR 0048](0048-the-resolver-the-suffix-source-and-the-signer-return-futures-that-are-send.md), [ADR 0127](0127-the-demo-lives-in-the-library-workspace-and-uses-typescript-preact-and-vite.md) and [ADR 0128](0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md)
- [Requirements: Browser demo](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#browser-demo)
