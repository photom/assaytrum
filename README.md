# assaytrum

Email sender authentication for Rust: SPF, DKIM (v1 and DKIM2) and DMARC. assaytrum verifies all of them, signs with DKIM and DKIM2, and records a trace that explains every step, so you can see why a message passed or failed. It runs natively and in WebAssembly.

To try it without installing anything, open the [demo](https://photom.github.io/assaytrum/). It checks a message in your browser and shows each step.

The first release is 0.1.0, and the API can still change before 1.0.0. The [releases page](https://github.com/photom/assaytrum/releases) lists what each release changes. The tutorial [Sign a message and check it](docs/tutorials/sign-and-check-a-message.md) takes you from an empty project to the trace of a failed check.

## Contents

- [What it covers](#what-it-covers)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Security](#security)
- [License](#license)
- [The name](#the-name)

## What it covers

| Area | Specifications |
|---|---|
| SPF verification | RFC 7208 |
| DKIM verification and signing | RFC 6376 with RFC 8301, RFC 8463 and RFC 8616 |
| DKIM2 verification and signing, an experimental feature | `draft-ietf-dkim-dkim2-spec-12` and `draft-ietf-dkim-dkim2-dns-04` |
| DMARC evaluation | RFC 9989, and RFC 7489, which it obsoletes |
| Generating and parsing Authentication-Results | RFC 8601, and `draft-gondwana-dkim2-authres-03` for the `dkim2` method |

assaytrum leaves these out:

- ARC, which DKIM2 aims to replace, and Sender ID, ADSP and BIMI
- Sending DMARC reports: the library reads `rua` and `ruf` and sends nothing
- A DNS resolver and SMTP: the core has no network code
- MIME parsing, and with it the check of DKIM2 delivery status notifications ([ADR 0011](docs/adr/0011-assaytrum-reads-no-mime-structure.md))
- Received-SPF header fields: SPF results go into Authentication-Results
- Messages with LF line endings: the caller converts them to CRLF first, as the demo does

## Repository layout

| Path | Contents |
|---|---|
| `crates/assaytrum` | The core library. It does no I/O of its own: its callers supply the message as a stream, the time, DNS answers and signatures. |
| `crates/assaytrum-wasm` | WebAssembly bindings for the browser demo, which also make its DNS-over-HTTPS messages and read the answers. Not published at first. |
| `demo` | The browser demo: a page in TypeScript that checks a message and explains each step. |

## Documentation

- [Sign a message and check it](docs/tutorials/sign-and-check-a-message.md): a tutorial with two short programs
- [Glossary](docs/reference/glossary.md): the words that assaytrum's documents use with a meaning of their own
- [Trace format](docs/reference/trace-format.md) and [trace codes](docs/reference/trace-codes.md): the events a trace is made of, and the codes they carry
- [Architecture](docs/explanation/architecture.md): how the parts fit together, and why, in an external view for callers and an internal view of the code
- [Detailed design](docs/reference/design/README.md): the rules that assaytrum follows, each with an ID, and its modules, domain model, lifecycles, concurrency, limits and threat model
- [API reference](https://photom.github.io/assaytrum/api/assaytrum/): each type and method, its validation rules and its error codes
- [Answer DNS questions with your DNS client](docs/how-to/answer-dns-questions.md): how a check gets its records
- [Answer public suffix questions from a list](docs/how-to/answer-public-suffix-questions.md): what a DMARC check by RFC 7489 asks your program
- [Sign with a key in a key service](docs/how-to/sign-with-a-key-service.md): how to sign when your program doesn't hold the private key
- [Forward a changed message with DKIM2](docs/how-to/forward-a-changed-message.md): what a mailing list does before it sends a message on
- [Run a check again from its trace](docs/how-to/run-a-check-again.md): what another DNS record would have done for a message
- [Handle DMARC test modes](docs/how-to/handle-dmarc-test-modes.md): what to do with a DMARC result when the domain is testing
- [Handle DMARC threats](docs/how-to/handle-dmarc-threats.md): what to do with a message whose From fields give DMARC no single domain
- [Handle DMARC temporary errors](docs/how-to/handle-dmarc-temporary-errors.md): what to do with a message when DNS kept DMARC from telling whether it passes or fails
- [Build and test the demo](docs/how-to/build-the-demo.md): how to run the page on your own computer
- [Release a version](docs/how-to/release-a-version.md): how to create a GitHub release and publish the crate on crates.io
- [Architecture decision records](docs/adr/README.md)
- [Test scenarios](docs/testing/README.md), written before the tests

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). The IDNA table generated from the Unicode Character Database comes under the Unicode License v3, see [UNICODE-LICENSE](crates/assaytrum/src/idna/unicode/UNICODE-LICENSE), so the `assaytrum` package is licensed `MIT AND Unicode-3.0`.

## The name

assaytrum joins *assay*, testing a metal to find what it holds, and *-trum*, the Latin suffix that forms the names of instruments, as in *aratrum*, a plough. It reads as "the instrument that runs the assay". The library tests a message as an assay office tests gold before the office strikes a hallmark.
