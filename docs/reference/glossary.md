# Glossary

This page defines the words that hallmark's documents, doc comments and test scenarios use with a meaning of their own. Words that an RFC or draft defines, such as organizational domain, alignment or selector, keep that meaning and aren't listed here. Each entry names the public type that carries the term, if one does, and the document that fixes its meaning. The [API reference](https://photom.github.io/hallmark/api/hallmark/) gives each type's fields and variants, and [domain-model.md](design/domain-model.md#glossary) places each type in its bounded context.

## Contents

- [Callers and calls](#callers-and-calls)
- [Requests and answers](#requests-and-answers)
- [Trace](#trace)
- [Documents and replay](#documents-and-replay)
- [Names, values and limits](#names-values-and-limits)
- [Architecture](#architecture)

## Callers and calls

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Core | The code of the `hallmark` crate that checks and signs. It opens no sockets or files, reads no clock or environment variables, and draws no random numbers, so everything it reads comes from its callers | | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| Verifying caller | The program that runs a check: it passes the envelope and the message, answers the check's questions, and decides what to do with the results. hallmark-milter, the demo and the tests are verifying callers | | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md), [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Signing caller | The program that runs a signing: it passes the message, supplies the signer, and adds the header fields that come out | | [ADR 0042](../adr/0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md), [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Caller | A verifying caller or a signing caller, where a rule holds for both | | [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Check | One run of the kinds of check that the verifying caller picked, over one message. The kinds share one set of DNS answers and one trace | `Check` | [ADR 0047](../adr/0047-one-check-type-runs-any-set-of-checks-and-shares-their-dns-answers.md), [lifecycle.md](design/lifecycle.md#check) |
| Kind of check | SPF for the HELO name, SPF for MAIL FROM, DKIM, DKIM2 or DMARC | `Kind` | [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Signing | One run of DKIM signing, DKIM2 signing or both, over one message | `Signing` | [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md), [lifecycle.md](design/lifecycle.md#signing) |
| Mode | The DMARC rules a check follows: RFC 9989 mode, the default, or RFC 7489 mode, which the verifying caller picks for each check | `DmarcMode` | [ADR 0040](../adr/0040-dmarc-supports-rfc-7489-and-dmarcbis-with-dmarcbis-the-default.md) |
| Verification time | The time the caller gives a check, in seconds since 1970-01-01T00:00:00Z. A signing takes it as its signing time | `VerificationTime` | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| Driver | The library function that runs a check (`drive`) or a signing (`drive_signing`) to the end. It hands each request to the resolver, the suffix source or the signer, and each answer back | `drive`, `drive_signing` | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md), [lifecycle.md](design/lifecycle.md#driver) |
| Resolver | What a verifying caller implements so that the driver can answer DNS questions | `Resolver` | [crates.md](design/crates.md#traits-the-caller-implements) |
| Suffix source | What a verifying caller implements so that the driver can answer public suffix questions in RFC 7489 mode | `SuffixSource` | [ADR 0038](../adr/0038-in-rfc-7489-mode-the-caller-answers-public-suffix-questions.md) |
| Signer | What a signing caller supplies to sign the data of each signing request. The signer keeps the key, and the core never sees it | `Signer` | [ADR 0042](../adr/0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md) |
| Memory signer | The library's signer for keys held in memory, which the tests and the demo use | `MemorySigner` | [ADR 0042](../adr/0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md) |
| Signer statement | The algorithm and public key that a signer states before it signs. The core checks the key, and checks each signature against it when the signing caller turns verification on | `SignerStatement` | [ADR 0042](../adr/0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md) |
| Write-once slot | A slot inside a check or a signing that holds one value or none and keeps the first value it gets. Inputs and answers sit in such slots, so none changes once it arrives | | [ADR 0063](../adr/0063-checks-and-signings-fix-their-evaluations-when-created-and-each-input-once-it-arrives.md) |

## Requests and answers

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Request | Something a check or a signing needs from its caller: a question, a public suffix question or a signing request | `Request`, `SigningRequest` | [lifecycle.md](design/lifecycle.md#requests) |
| Question | A DNS question that a check asks: a record type and a name in lookup form, with an ID that its answer names | `Question` | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| Question table | The table inside a check that holds each question type and name once, numbers the questions, and passes each answer to every step that needs it | | [ADR 0063](../adr/0063-checks-and-signings-fix-their-evaluations-when-created-and-each-input-once-it-arrives.md), [domain-model.md](design/domain-model.md#invariants) |
| Public suffix question | A question in RFC 7489 mode for the public suffix of a domain, which the verifying caller answers from the list of its choice | `SuffixQuestion` | [ADR 0038](../adr/0038-in-rfc-7489-mode-the-caller-answers-public-suffix-questions.md) |
| Signing request | The algorithm and the data it signs, which a signing hands to the signing caller's signer | `SigningRequest` | [ADR 0042](../adr/0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md) |
| Answer | What a resolver gives for a question: records found, the name doesn't exist, no records of that type, or a temporary failure. A verifying caller that stops waiting answers with a temporary failure | `Answer` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md), [lifecycle.md](design/lifecycle.md#requests) |
| Protocol result | A result that an RFC or draft defines, such as SPF `softfail` or DMARC `fail`. A caller error, a signer error or a stream error is never a protocol result | | [domain-model.md](design/domain-model.md#invariants) (INV-010), [ADR 0042](../adr/0042-signing-goes-through-a-signer-the-caller-supplies-and-the-caller-can-have-each-signature-verified.md) |

## Trace

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Trace | The record of a check or a signing. The code that makes each decision writes it as events while the check or the signing runs, and nothing rebuilds it afterwards | | [ADR 0031](../adr/0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md), [trace-format.md](trace-format.md) |
| Step | One node of the trace's tree: what one piece of code checked, its inputs and its outcome. Each step goes out as one event | | [trace-format.md](trace-format.md#events) |
| Event | One step written as one I-JSON text in the trace's JSON text sequence | `Event` | [ADR 0033](../adr/0033-trace-events-are-i-json-texts-in-a-json-text-sequence.md), [trace-format.md](trace-format.md#events) |
| Position | A step's place in the tree: the child numbers on the path from the root. It depends only on the inputs | `Position` | [trace-format.md](trace-format.md#positions) |
| Root event | The event at the position `[]`, with the code `trace`. It gives the trace level, the number of other events, and whether the trace was cut short | | [trace-format.md](trace-format.md#the-root-event) |
| Slot | One of the fixed positions under the root: one for each kind of check and of signing, and one for the header section | | [trace-codes.md](trace-codes.md#slots-under-the-root) |
| Code | The string that names what a step recorded, such as `dkim.body_hash` | | [ADR 0034](../adr/0034-trace-step-codes-are-strings-listed-in-a-reference-page.md), [trace-codes.md](trace-codes.md) |
| Event kind | Fact, caution or hint. A fact states what the check found. A caution is a fact that a specification warns about, and cites the warning. A hint is a labeled guess about the cause. Cautions and hints never change a result | `EventKind` | [trace-format.md](trace-format.md#events) |
| Trace level | How much of the trace goes out: off, summary or full. The full level sends every event. The summary level sends the root event, then, for each kind of check or signing that ran, the path from its top step to the steps that decided its result, and every caution | `Level` | [trace-format.md](trace-format.md#levels-and-order) |
| Cut short | Said of a trace that reached a size limit. The root event says so, and the result stays what it would have been with no trace | | [trace-format.md](trace-format.md#the-root-event), [limits.md](design/limits.md) |
| Sorted trace | The events of a trace sorted by position, each parent before its children. It is the same for the same inputs, whatever order the events went out in | | [trace-format.md](trace-format.md#positions) |
| Data value | Bytes from the message, the envelope, DNS or the caller, or a value made from them, with the parties that control them | `Data` | [trace-format.md](trace-format.md#values) |
| Parties | Who controls the bytes of a data value: `caller`, `dns`, `sender`, or more than one of them | `Parties` | [trace-format.md](trace-format.md#values) |
| Place | A point in the body or the header section, by offset and line, as the trace records the body instead of its content | `Place` | [trace-format.md](trace-format.md#the-body) |

## Documents and replay

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Document | A snapshot or a demo case: one I-JSON text holding one object, with the trace format's version and a `type` | | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| Fixed form | The one form of bytes in which hallmark writes every event, snapshot and demo case, so the same content always gives the same bytes | | [trace-format.md](trace-format.md#bytes) |
| Snapshot | The DNS answers of one check, one for each question type and name, and in RFC 7489 mode its public suffix answers | `Snapshot` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md), [trace-format.md](trace-format.md#snapshots) |
| Snapshot resolver | The resolver that answers from one snapshot. A question the snapshot lacks gets a temporary failure that says so, unless the snapshot answers as complete zone data | `SnapshotResolver` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| Replay | Running a check again offline, with the same inputs and the snapshot resolver in place of DNS | | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| Demo case | A document that holds everything a replay needs: the message, its line endings, the envelope, the time, the options and a snapshot. It never holds a private key | | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md), [trace-format.md](trace-format.md#demo-cases) |
| Pasted records | DNS records that a demo user types into the page, one per line in the presentation format of RFC 1035 §5.1 | `PastedRecords` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| Complete zone data | How the snapshot resolver answers from a snapshot whose `zone` is true, as one from pasted records is: as if its records were the whole zone. A name with no records and none below it doesn't exist. A name with records of other types, or with records below it, has no records of the asked type | | [ADR 0070](../adr/0070-a-snapshot-says-when-it-answers-as-complete-zone-data.md), [trace-format.md](trace-format.md#snapshots) |

## Names, values and limits

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| As written | Byte for byte as the message, the envelope or DNS gives the value, with no change of case and no conversion | | [ADR 0014](../adr/0014-hallmark-looks-up-header-domains-as-written-whatever-ascii-they-hold.md), [ADR 0067](../adr/0067-dkim-value-keywords-match-only-as-written.md) |
| Lookup form | The form of a domain name that hallmark asks DNS about: its non-ASCII labels converted to A-labels, its ASCII labels as written. A domain has one only if the conversion succeeds and its labels fit RFC 1035, and hallmark asks no question for a domain without one | `Domain` | [ADR 0012](../adr/0012-hallmark-converts-domain-names-to-a-labels-with-its-own-rfc-5891-code.md), [ADR 0014](../adr/0014-hallmark-looks-up-header-domains-as-written-whatever-ascii-they-hold.md), [domain-model.md](design/domain-model.md#invariants) (INV-006) |
| Field form | How a header field value from a milter is laid out: LF or CRLF between folded lines, and whether a leading space was removed | `FieldForm` | [header-section.md](design/header-section.md#fields-from-a-milter) |
| Malformed line | A line of the header section that isn't a header field | | [header-section.md](design/header-section.md#what-a-line-becomes), [ADR 0029](../adr/0029-the-dkim2-header-hash-leaves-out-lines-that-are-not-header-fields.md) |
| Limit | A bound on a size, a count or a depth, with a default and a range. Limits keep hostile input from using memory or time without bound | `Limit`, `Limits`, `DocumentLimits` | [limits.md](design/limits.md) |

## Architecture

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Layer | One of the five tiers that the modules of the `hallmark` crate sit in: the kernel, the supporting contexts, the protocol contexts, the application and the adapters. A module uses modules of the layers below its own, and of its own layer only those that the layer table allows | | [ADR 0059](../adr/0059-the-modules-of-the-hallmark-crate-are-bounded-contexts-in-five-layers.md), [modules.md](design/modules.md#layers) |
| Kernel | The bottom layer: the shared parsers and helpers, the limits, the verification time, the write-once slot, and the trace recorder and event model. Every other layer may use it | | [ADR 0059](../adr/0059-the-modules-of-the-hallmark-crate-are-bounded-contexts-in-five-layers.md), [modules.md](design/modules.md#layers) |
| Supporting context | A bounded context of the second layer that the protocols build on: Message, Tag lists, Addresses and domain names, Exchange, or Cryptography. It uses only the kernel and its own modules, so no supporting context uses another | | [ADR 0059](../adr/0059-the-modules-of-the-hallmark-crate-are-bounded-contexts-in-five-layers.md), [modules.md](design/modules.md#layers) |
| Protocol context | SPF, DKIM, DKIM2 or DMARC. It uses the kernel and the supporting contexts, and never another protocol context | | [ADR 0059](../adr/0059-the-modules-of-the-hallmark-crate-are-bounded-contexts-in-five-layers.md), [modules.md](design/modules.md#inside-a-protocol-context) |
| Application | The layer above the protocols: the check and the signing, which run them, Authentication-Results, the public canonicalizer and the English renderer | | [ADR 0059](../adr/0059-the-modules-of-the-hallmark-crate-are-bounded-contexts-in-five-layers.md), [modules.md](design/modules.md#layers) |
| Adapter | Code of the top layer that connects the core to a caller: the driver and its traits, the blocking adapters, snapshots and the memory signer | | [ADR 0059](../adr/0059-the-modules-of-the-hallmark-crate-are-bounded-contexts-in-five-layers.md), [modules.md](design/modules.md#layers) |
| Body pipeline | The part of a check or a signing that passes each body chunk once through every canonicalizer the signatures need, one for each distinct mode and `l=`, and through each rebuild of an earlier DKIM2 version. It hands out canonical bytes, and DKIM and DKIM2 hash them | | [canonicalization.md](design/canonicalization.md#the-body-pipeline) |
