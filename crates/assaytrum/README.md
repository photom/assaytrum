# assaytrum

Email sender authentication for Rust: SPF, DKIM (v1 and DKIM2) and DMARC. assaytrum verifies all of them, signs with DKIM and DKIM2, and records a trace that explains every step, so you can see why a message passed or failed. It runs natively and in WebAssembly.

To try it without writing code, open the [demo](https://photom.github.io/assaytrum/). It checks a message in your browser and shows each step.

## Contents

- [What your program supplies](#what-your-program-supplies)
- [DKIM2](#dkim2)
- [Versions](#versions)
- [Documentation](#documentation)
- [Security](#security)
- [License](#license)

## What your program supplies

assaytrum does no I/O of its own. Your program passes it the message as a stream, the time and the DNS answers, and for signing, a key or a signer. The tutorial [Sign a message and check it](https://github.com/photom/assaytrum/blob/main/docs/tutorials/sign-and-check-a-message.md) does this in two short programs.

assaytrum reports results and doesn't decide what happens to a message. Your program accepts, defers or rejects it.

## DKIM2

DKIM2 is still an IETF draft, so it sits behind the Cargo feature `unstable-dkim2`. Its API and behavior can change in any release while the feature lasts. The feature is off by default.

## Versions

The version is below 1.0.0, so the API can still change. A release that breaks code outside `unstable-dkim2` raises the second number, such as from 0.1 to 0.2. The [changelog](https://github.com/photom/assaytrum/blob/main/CHANGELOG.md) lists what each release changes.

## Documentation

- [API reference](https://docs.rs/assaytrum): each type and method, its validation rules and its error codes
- [Answer DNS questions with your DNS client](https://github.com/photom/assaytrum/blob/main/docs/how-to/answer-dns-questions.md)
- [Answer public suffix questions from a list](https://github.com/photom/assaytrum/blob/main/docs/how-to/answer-public-suffix-questions.md)
- [Sign with a key in a key service](https://github.com/photom/assaytrum/blob/main/docs/how-to/sign-with-a-key-service.md)
- [Handle DMARC temporary errors](https://github.com/photom/assaytrum/blob/main/docs/how-to/handle-dmarc-temporary-errors.md), [threats](https://github.com/photom/assaytrum/blob/main/docs/how-to/handle-dmarc-threats.md) and [test modes](https://github.com/photom/assaytrum/blob/main/docs/how-to/handle-dmarc-test-modes.md)
- [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md) and [trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md)
- [All documents](https://github.com/photom/assaytrum#documentation)

## Security

Report vulnerabilities privately, as described in [SECURITY.md](https://github.com/photom/assaytrum/blob/main/SECURITY.md).

## License

MIT, see [LICENSE](https://github.com/photom/assaytrum/blob/main/LICENSE). The IDNA table generated from the Unicode Character Database comes under the Unicode License v3, see [UNICODE-LICENSE](https://github.com/photom/assaytrum/blob/main/crates/assaytrum/src/idna/unicode/UNICODE-LICENSE), so the package is licensed `MIT AND Unicode-3.0`.
