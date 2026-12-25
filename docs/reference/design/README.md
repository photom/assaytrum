# Detailed design

The detailed design of assaytrum: its crates and modules, its domain model, the lifecycle of each object, its concurrency model, its limits, its threat model, its input and output, DNS and signers, the flows that parse and canonicalize a message, the flows of SPF, DKIM, DKIM2 and DMARC, the Authentication-Results field, and the browser demo. These documents state the [requirements](#requirements), the rules that assaytrum follows. [Architecture](../../explanation/architecture.md) explains why the parts fit together the way they do, in an external and an internal view, the [API reference](https://photom.github.io/assaytrum/api/assaytrum/) gives each method with its validation rules and error codes, and the [ADRs](../../adr/README.md) record each decision.

## Contents

- [Context](#context)
- [Documents](#documents)
- [Requirements](#requirements)
- [Conventions](#conventions)

## Context

```mermaid
flowchart LR
    msg["Message, envelope and options"] --> core["assaytrum core"]
    time["Verification time"] --> core
    core -->|"DNS questions"| resolver["Resolver supplied by the verifying caller"]
    resolver -->|"DNS answers"| core
    core -->|"Data to sign"| signer["Signer supplied by the signing caller"]
    signer -->|"Signatures"| core
    core --> out["Results, trace and Authentication-Results"]
    milter["assaytrum-milter"] -->|"uses the published crate"| core
    wasm["assaytrum-wasm and the browser demo"] -->|"uses the workspace crate"| core
```

Everything that the core doesn't compute itself comes from its caller. [Input and output](input-and-output.md) lists what goes in and what comes out.

## Documents

| Document | Content | Diagrams |
|---|---|---|
| [crates.md](crates.md) | The external side of the module design: the crates of the workspace, the public interface, the traits a caller implements, features, targets and Rust versions, and outside crates | Flowchart |
| [modules.md](modules.md) | The internal side of the module design: layers and bounded contexts, modules, the inside of the check, of the signing and of each protocol context, trace code owners, dependency rules, SOLID | Flowcharts, sequence diagram |
| [domain-model.md](domain-model.md) | Bounded contexts, entities, value objects and invariants | Context map, class diagrams |
| [lifecycle.md](lifecycle.md) | States and transitions of a check, a signing, their requests, each signature, the canonicalizer, the trace output and the driver, and how long each object lives | Sequence diagrams, state diagrams, flowchart |
| [concurrency.md](concurrency.md) | Threads, `Send` and `Sync`, parallel checks, the driver's concurrency, cancellation and memory | Flowchart, sequence diagram |
| [limits.md](limits.md) | Every limit: its default, its range, where assaytrum checks it and what happens when input reaches it | Flowchart |
| [threat-model.md](threat-model.md) | Assets, actors, trust boundaries, threats and their mitigations | Data flow diagram |
| [input-and-output.md](input-and-output.md) | What a caller passes to a check or a signing, the verification time, what comes back, and how both stream | Flowchart |
| [dns.md](dns.md) | DNS questions and their names, answers, temporary failures, the path from a TXT answer to a record, and the snapshot resolver | Flowchart |
| [signers.md](signers.md) | The signer that a signing caller supplies, what it signs with each algorithm, the memory signer, and private keys | Sequence diagram |
| [parsers.md](parsers.md) | The rules that every parser shares, and the fuzz targets | Flowchart |
| [header-section.md](header-section.md) | The steps from the header input to header fields and malformed lines, fields from a milter, bare CR and LF, and the header limits | Flowcharts, state diagram |
| [addresses.md](addresses.md) | The two address parsers, local parts, domain names and their lookup form, and the addresses in the trace | Flowchart |
| [tag-lists.md](tag-lists.md) | The parse of a tag=value list, its value decoders, and the outcome of each error | Flowchart |
| [canonicalization.md](canonicalization.md) | The body pipeline and its state machine, the `l=` cut, the places in the body, and the header forms of DKIM and DKIM2 | Flowcharts, state diagram |
| [spf.md](spf.md) | `check_host()`, the terms, evaluation without recursion, the counters and limits, macros and results | Flowchart, state diagram |
| [dkim.md](dkim.md) | One signature from its field to its result, the field and key checks, time checks, cautions and hints, and signing | Flowcharts, sequence diagram |
| [dkim2.md](dkim2.md) | The verifier actions of draft-12 §14, recipe rebuilds, output states and signing | Flowchart, state diagram, sequence diagram |
| [dmarc.md](dmarc.md) | The author domain, policy discovery in both modes, public suffixes, identifiers, alignment, the policy tag, test mode and results | Flowcharts, sequence diagram |
| [authentication-results.md](authentication-results.md) | The Authentication-Results field that assaytrum writes: the order of results, the result and properties of each method, reasons, comments, quoting and folding | Flowchart |
| [demo.md](demo.md) | The browser demo: its screens and what each one shows, DNS lookups, public suffixes, saved cases, and test keys | Flowchart, sequence diagram |

## Requirements

A requirement is a rule that assaytrum follows, and it has an ID such as STR-001. The section that states the rule names the ID next to it, and this section is the home of the ID. Every other place that needs the rule cites the ID. A link whose text is an ID leads to the home, and CI checks that ([ADR 0137](../../adr/0137-each-requirement-stands-once-next-to-its-id-in-the-document-that-describes-its-part.md)). A new requirement takes a new number, and no number is used twice.

| Prefix | About | Documents that hold the rules |
|---|---|---|
| ADS | Addresses and domain names | [addresses.md](addresses.md), [spf.md](spf.md), [dkim2.md](dkim2.md) |
| AR | The Authentication-Results field | [authentication-results.md](authentication-results.md), [header-section.md](header-section.md) |
| CHK | How a check and a signing run | [lifecycle.md](lifecycle.md) |
| DEM | The browser demo | [demo.md](demo.md) |
| DK2 | DKIM2 | [dkim2.md](dkim2.md), [crates.md](crates.md) |
| DKS | DKIM signing | [dkim.md](dkim.md) |
| DKV | DKIM verification | [dkim.md](dkim.md), [canonicalization.md](canonicalization.md) |
| DMC | DMARC | [dmarc.md](dmarc.md) |
| DNS | DNS questions and answers | [dns.md](dns.md) |
| GEN | What a check takes and returns | [input-and-output.md](input-and-output.md), [dns.md](dns.md) |
| HCN | Canonical forms of header fields | [canonicalization.md](canonicalization.md) |
| HDR | The parsers of header fields | [header-section.md](header-section.md), [tag-lists.md](tag-lists.md), [parsers.md](parsers.md), [authentication-results.md](authentication-results.md) |
| IO | I/O through the caller | [input-and-output.md](input-and-output.md) |
| PAR | Rules of every parser | [parsers.md](parsers.md) |
| REC | DNS records | [dns.md](dns.md), [spf.md](spf.md), [dmarc.md](dmarc.md), [dkim.md](dkim.md), [dkim2.md](dkim2.md) |
| REP | The repository and what it publishes | [crates.md](crates.md), [demo.md](demo.md) |
| SAF | Hostile input | [parsers.md](parsers.md), [limits.md](limits.md) |
| SEC | Private keys | [signers.md](signers.md) |
| SGN | Signers | [signers.md](signers.md), [header-section.md](header-section.md) |
| SPF | SPF | [spf.md](spf.md) |
| STB | Versions and licenses | [crates.md](crates.md) |
| STR | Streams | [input-and-output.md](input-and-output.md), [canonicalization.md](canonicalization.md), [header-section.md](header-section.md), [lifecycle.md](lifecycle.md) |
| TIM | The verification time | [input-and-output.md](input-and-output.md), [dkim.md](dkim.md), [authentication-results.md](authentication-results.md) |
| TRC | The trace | [Trace format](../trace-format.md), [Trace codes](../trace-codes.md), [Test scenarios](../../testing/README.md) |
| TST | Tests | [Test scenarios](../../testing/README.md), [parsers.md](parsers.md) |
| WSM | WebAssembly | [crates.md](crates.md) |

## Conventions

| Item | Convention |
|---|---|
| Names in `code` | The names the API uses, in the Ubiquitous Language of [domain-model.md](domain-model.md) |
| Terms | As [Glossary](../glossary.md) defines them |
| IDs such as STR-001 | [Requirements](#requirements) |
| IDs such as INV-001 or THR-001 | Invariants and threats defined in these documents, unique within their prefix |
| Diagrams | Mermaid |
| Code | None: these are reference documents. Examples belong in tutorials and how-to guides |
