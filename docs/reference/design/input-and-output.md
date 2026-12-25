# Input and output

What a caller passes to a check or a signing, what comes back, and how both stream. [Lifecycle](lifecycle.md) gives the order of the calls, [Domain model](domain-model.md) the types, and the [API reference](https://photom.github.io/assaytrum/api/assaytrum/) each method.

## Contents

- [All I/O goes through the caller](#all-io-goes-through-the-caller)
- [Kinds of check](#kinds-of-check)
- [Input](#input)
- [The verification time](#the-verification-time)
- [Output](#output)

## All I/O goes through the caller

```mermaid
flowchart LR
    src["Caller's source: MTA, file or browser"] -->|"body chunks"| core["Check or signing: hash states and a bounded buffer"]
    dns["Caller's resolver"] <-->|"questions and answers"| core
    signer["Caller's signer"] <-->|"signing requests and signatures"| core
    core -->|"trace chunks"| sink["Caller's sink: MTA, file or browser"]
    core -->|"results and header fields"| sink
```

| Rule | Requirements |
|---|---|
| The core opens no socket and no file, reads no clock and no environment variable, and draws no random number. DNS answers, the time and signatures come from the caller | IO-001, [ADR 0017](../../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| Input and output that can be large stream through interfaces that the caller drives or supplies as parameters. [The resolver](dns.md) and [the signer](signers.md) are the caller's too | IO-002 |
| The caller drives the stream: it pushes input chunks and pulls output chunks. One interface serves async code, blocking code and the browser, and the library never waits for I/O | STR-003 |
| For callers that don't need async, the library has adapters that take a standard blocking reader or writer as a parameter | STR-004 |
| An error of the caller's reader or writer stops the adapter with an error that names the stream. It never becomes a protocol result such as `fail` | STR-006 |

## Kinds of check

A verifying caller runs SPF, DKIM, DKIM2 or DMARC on its own, or several of them in one check, which passes the SPF and DKIM results to DMARC (GEN-001).

## Input

| Input | Rule | Requirements |
|---|---|---|
| Envelope | The client IP address, the HELO name, MAIL FROM and the RCPT TO addresses. The DKIM2 chain of custody uses MAIL FROM and RCPT TO (draft-12 §14.4). SPF also takes the name of the receiving host, for `%{r}` | GEN-002, REC-014 |
| Message | Bytes in the form of RFC 5322. It streams, and a caller that has all of it can pass it in one piece | GEN-002, GEN-003 |
| Header fields | One raw header section, or [one field at a time](header-section.md#inputs) | STR-008 |
| Body | Chunks of any size. Memory doesn't grow with the body, since the core keeps hash states and a bounded buffer | STR-001 |
| Body chunk | The core keeps no reference to a chunk after the call that took it returns, so a caller that counts memory for each command, such as a milter engine, can free the chunk then | STR-007 |

[Body canonicalization](canonicalization.md) covers line endings and how one pass serves each body hash.

## The verification time

The verification time is a parameter (TIM-001). It is the time at which the message was received, also when a verifying caller checks a stored message later:

| Used for | Time | Specification |
|---|---|---|
| DKIM `t=` and `x=` | When the message first reached the verifier's administrative domain, if that is reliably known | RFC 6376 §3.5 |
| DKIM2 `t=` | When the message was accepted over SMTP | draft-12 §14.3 |
| SPF `%{t}` | The same time, in seconds since 1970 | RFC 7208 §7.3 |

A verifying caller can turn off the checks that compare a signature with this time, for [DKIM](dkim.md#time-checks) and for [DKIM2](dkim2.md#the-timestamps). The option exists on every target, native and WebAssembly, so native tests cover it (TIM-006).

## Output

| Output | Rule | Requirements |
|---|---|---|
| Results | Each result is a typed value that carries a machine-readable reason: which mechanism matched, why a signature failed, or which domain aligned | GEN-004 |
| Trace | The caller reads it in chunks of bounded size | STR-002, [Trace format](../trace-format.md) |
| Header fields to add | Each has the form that the caller asks for: LF or CRLF between folded lines, with or without a leading space. It comes out whole or in chunks of bounded size, since a DKIM2 field can be large: Message-Instance fields record the changes to a message, and one ML-DSA-44 signature takes 3,228 base64 characters (draft-12 §3.5) | STR-002, STR-009 |
| Streamed output | It holds the same bytes as output read at once, whatever the chunk sizes | STR-005 |

assaytrum returns these and acts on nothing (GEN-006). The caller rejects or quarantines a message (RFC 9989 §5.4) and [deletes header fields](authentication-results.md#reading-a-field). It also makes every choice that a specification leaves to the receiver, such as what a test mode means ([ADR 0020](../../adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md)).
