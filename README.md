# assaytrum

Email sender authentication for Rust: SPF, DKIM (v1 and DKIM2) and DMARC. assaytrum verifies all of them, signs with DKIM and DKIM2, and records a trace that explains every step, so you can see why a message passed or failed. It runs natively and in WebAssembly.

assaytrum is at the design stage and has no release yet.

## Contents

- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Security](#security)
- [License](#license)
- [The name](#the-name)

## Repository layout

| Path | Contents |
|---|---|
| `crates/assaytrum` | The core library. It does no I/O of its own: its callers supply the message as a stream, the time, DNS answers and signatures. |
| `crates/assaytrum-wasm` | WebAssembly bindings and a DNS-over-HTTPS resolver for the browser demo. Not published at first. |

## Documentation

- [Requirements](docs/reference/requirements.md): what assaytrum must do, with an ID for each requirement
- [Glossary](docs/reference/glossary.md): the words that assaytrum's documents use with a meaning of their own
- [Trace format](docs/reference/trace-format.md) and [trace codes](docs/reference/trace-codes.md): the events a trace is made of, and the codes they carry
- [Architecture](docs/explanation/architecture.md): how the parts fit together, and why, in an external view for callers and an internal view of the code
- [Detailed design](docs/reference/design/README.md): modules, domain model, lifecycles, concurrency, limits and threat model
- [API reference](https://photom.github.io/assaytrum/api/assaytrum/): each type and method, its validation rules and its error codes
- [Handle DMARC test modes](docs/how-to/handle-dmarc-test-modes.md): what to do with a DMARC result when the domain is testing
- [Handle DMARC threats](docs/how-to/handle-dmarc-threats.md): what to do with a message whose From fields give DMARC no single domain
- [Architecture decision records](docs/adr/README.md)
- [Test scenarios](docs/testing/README.md), written before the tests

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). The IDNA table generated from the Unicode Character Database comes under the Unicode License v3, see [UNICODE-LICENSE](crates/assaytrum/src/idna/unicode/UNICODE-LICENSE), so the `assaytrum` package is licensed `MIT AND Unicode-3.0`.

## The name

assaytrum is made of two parts:

- *assay*: testing a metal to find what it holds. A hallmark is the mark that an assay office strikes on gold or silver once the metal has passed the assay; the word hallmark comes from Goldsmiths' Hall in London, where the assaying and the marking took place.
- *-trum*: the Latin suffix that forms the nouns of instruments, as in *aratrum*, a plough, from *arare*, to plough. New Latin still uses it to coin names for tools.

So assaytrum reads as "the instrument that runs the assay". The project was first called hallmark, after the mark; the new name points at the test behind it, which is what the library does to a message.
