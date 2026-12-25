# Glossary

This page defines the words that assaytrum's documents, doc comments and test scenarios use with a meaning of their own. Words that an RFC or draft defines, such as organizational domain, alignment or selector, keep that meaning and aren't listed here. Each entry names the public type that carries the term, if one does, and the document that fixes its meaning. The [API reference](https://photom.github.io/assaytrum/api/assaytrum/) gives each type's fields and variants, and [domain-model.md](design/domain-model.md#glossary) places each type in its bounded context.

## Contents

- [Callers and calls](#callers-and-calls)
- [Requests and answers](#requests-and-answers)
- [Trace](#trace)
- [Documents and replay](#documents-and-replay)
- [Names, values and limits](#names-values-and-limits)
- [Checks](#checks)

## Callers and calls

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Core | The code of the `assaytrum` crate that checks and signs. It opens no sockets or files, reads no clock or environment variables, and draws no random numbers, so everything it reads comes from its callers | | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| Layer | One of the five tiers that the modules of the `assaytrum` crate sit in, from the bottom: the kernel, the supporting contexts, the protocol contexts, the application and the adapters. A module uses only what its layer allows. The layer table in modules.md says what each layer holds and may use | | [ADR 0059](../adr/0059-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers.md), [modules.md](design/modules.md#layers) |
| Verifying caller | The program that runs a check: it passes the envelope and the message, answers the check's questions, and decides what to do with the results. assaytrum-milter, the demo and the tests are verifying callers | | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md), [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Signing caller | The program that runs a signing: it passes the message, supplies the signer, and adds the header fields that come out | | [ADR 0071](../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Caller | A verifying caller or a signing caller, where a rule holds for both | | [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Check | One run of the kinds of check that the verifying caller picked, over one message. The kinds share one set of DNS answers and one trace | `Check` | [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md), [lifecycle.md](design/lifecycle.md#check) |
| Kind of check | SPF for the HELO name, SPF for MAIL FROM, DKIM, DKIM2 or DMARC | `Kind` | [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md) |
| Signing | One run of DKIM signing, DKIM2 signing or both, over one message | `Signing` | [ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md), [lifecycle.md](design/lifecycle.md#signing) |
| Mode | The DMARC rules a check follows: RFC 9989 mode, the default, or RFC 7489 mode, which the verifying caller picks for each check | `DmarcMode` | [ADR 0040](../adr/0040-dmarc-supports-rfc-7489-and-dmarcbis-with-dmarcbis-the-default.md) |
| Verification time | The time the caller gives a check, in seconds since 1970-01-01T00:00:00Z. A signing takes it as its signing time | `VerificationTime` | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| Driver | The library function that runs a check (`drive_check`) or a signing (`drive_signing`) to the end. It hands each request to the resolver, the suffix source or the signer, and each answer back | `drive_check`, `drive_signing` | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md), [lifecycle.md](design/lifecycle.md#driver) |
| Resolver | What a verifying caller implements so that the driver can answer DNS questions | `Resolver` | [crates.md](design/crates.md#traits-the-caller-implements) |
| Suffix source | What a verifying caller implements so that the driver can answer public suffix questions in RFC 7489 mode | `SuffixSource` | [ADR 0077](../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) |
| Signer | What a signing caller supplies to sign the data of each signing request. The signer keeps the key, and the core never sees it | `Signer` | [ADR 0071](../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md) |
| Memory signer | The library's signer for keys held in memory, which the tests and the demo use | `MemorySigner` | [ADR 0071](../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md) |
| Signer statement | The algorithm and the public key that a signer states before it signs, so that the core knows them without the private key. The signing caller gets it from its signer, puts it in each `DkimSigning` or DKIM2 signer, and publishes its public key in the `p=` of the key record. The core checks the key, writes `a=` from the algorithm, and checks each signature against the key when the signing caller turns verification on. The memory signer gives an RSA key as a SubjectPublicKeyInfo | `SignerStatement` | [ADR 0071](../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md), [ADR 0107](../adr/0107-the-memory-signer-states-an-rsa-key-as-a-subjectpublickeyinfo-and-finds-a-key-by-its-decoded-public-key.md) |
| Statement | Short for signer statement, as the API reference and the scenarios use it, such as "`add_rsa_key` gives its statement". It isn't a term of the RFCs | `SignerStatement` | [Signer statement](#callers-and-calls) |
| Write-once slot | A slot inside a check or a signing that holds one value or none and keeps the first value it gets. Inputs and answers sit in such slots, so none changes once it arrives | | [ADR 0101](../adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md) |
| Body pipeline | The part of a DKIM or DKIM2 aggregate, for verification or for signing, that passes each body chunk once through every canonicalizer its signatures need, one for each distinct mode and `l=`, and through each rebuild of an earlier DKIM2 version. It hands out canonical bytes, and DKIM and DKIM2 hash them | | [canonicalization.md](design/canonicalization.md#the-body-pipeline) |

## Requests and answers

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Request | Something a check or a signing needs from its caller: a question, a public suffix question or a signing request | `Request`, `SigningRequest` | [lifecycle.md](design/lifecycle.md#requests) |
| Question | A DNS question that a check asks: a record type and a name in lookup form, with an ID that its answer names | `Question` | [ADR 0017](../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| Question table | The table inside a check that holds each question type and name once, numbers the questions, and passes each answer to every step that needs it | | [ADR 0101](../adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md), [domain-model.md](design/domain-model.md#invariants) |
| Public suffix question | A question in RFC 7489 mode for the public suffix of a domain, which the verifying caller answers from the list of its choice | `SuffixQuestion` | [ADR 0077](../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) |
| Signing request | The algorithm and the data it signs, which a signing hands to the signing caller's signer | `SigningRequest` | [ADR 0071](../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md) |
| Answer | What a resolver gives for a question: records found, the name doesn't exist, no records of that type, or a temporary failure. A verifying caller that stops waiting answers with a temporary failure | `Answer` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md), [lifecycle.md](design/lifecycle.md#requests) |
| Protocol result | A result that an RFC or draft defines, such as SPF `softfail` or DMARC `fail`. A caller error, a signer error or a stream error is never a protocol result | | [domain-model.md](design/domain-model.md#invariants) (INV-010), [ADR 0071](../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md) |

## Trace

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Trace | The record of a check or a signing. The code that makes each decision writes it as events while the check or the signing runs, and nothing rebuilds it afterwards | | [ADR 0031](../adr/0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md), [trace-format.md](trace-format.md) |
| Step | One node of the trace's tree: what one piece of code checked, its inputs and its outcome. Each step goes out as one event | | [trace-format.md](trace-format.md#events) |
| Event | One step written as one I-JSON text in the trace's JSON text sequence | `Event` | [ADR 0142](../adr/0142-trace-events-are-i-json-texts-in-a-json-text-sequence-and-two-reference-pages-describe-them.md), [trace-format.md](trace-format.md#events) |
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
| Fixed form | The one form of bytes in which assaytrum writes every event, snapshot and demo case, so the same content always gives the same bytes | | [trace-format.md](trace-format.md#bytes) |
| Snapshot | The DNS answers of one check, one for each question type and name, and in RFC 7489 mode its public suffix answers | `Snapshot` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md), [trace-format.md](trace-format.md#snapshots) |
| Snapshot resolver | The resolver that answers from one snapshot. A question the snapshot lacks gets a temporary failure that says so, unless the snapshot answers as complete zone data | `SnapshotResolver` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| Replay | Running a check again offline, with the same inputs and the snapshot resolver in place of DNS | | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| Demo case | A document that holds everything a replay needs: the message, its line endings, the envelope, the time, the options and a snapshot. It never holds a private key | `DemoCase` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md), [trace-format.md](trace-format.md#demo-cases) |
| Pasted records | DNS records that a demo user types into the page, one per line in the presentation format of RFC 1035 §5.1 | `PastedRecords` | [ADR 0035](../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| Complete zone data | How the snapshot resolver answers from a snapshot whose `zone` is true, as one from pasted records is: as if its records were the whole zone. A name with no records and none below it doesn't exist. A name with records of other types, or with records below it, has no records of the asked type | | [ADR 0070](../adr/0070-a-snapshot-says-when-it-answers-as-complete-zone-data.md), [trace-format.md](trace-format.md#snapshots) |

## Names, values and limits

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| As written | Byte for byte as the message, the envelope or DNS gives the value, with no change of case and no conversion | | [ADR 0014](../adr/0014-assaytrum-looks-up-header-domains-as-written-whatever-ascii-they-hold.md), [ADR 0067](../adr/0067-dkim-value-keywords-match-only-as-written.md) |
| Lookup form | The form of a domain name that assaytrum asks DNS about: its non-ASCII labels converted to A-labels, its ASCII labels as written. A domain has one only if the conversion succeeds and its labels fit RFC 1035, and assaytrum asks no question for a domain without one. A caller converts its own names with `lookup_form` before it compares them with those of a check | `Domain`, `lookup_form` | [ADR 0012](../adr/0012-assaytrum-converts-domain-names-to-a-labels-with-its-own-rfc-5891-code.md), [ADR 0014](../adr/0014-assaytrum-looks-up-header-domains-as-written-whatever-ascii-they-hold.md), [ADR 0135](../adr/0135-a-public-function-gives-the-lookup-form-of-a-domain-name-and-its-error-names-the-broken-rule.md), [domain-model.md](design/domain-model.md#invariants) (INV-006) |
| ASCII DNS form | Another name for the lookup form, in plain words. assaytrum's documents, its code (`Domain::lookup`) and the trace (`lookup`, `lookup_form`) say lookup form, the name RFC 5891 §5 gives the protocol. A domain may have no lookup form, while "ASCII DNS form" can read as if every domain had one | `Domain` | [Lookup form](#names-values-and-limits) |
| Readable domain | A domain in a From field that has a lookup form, so DMARC can look it up. From fields that give no single readable domain are a DMARC threat | `FromThreat` | [dmarc.md](design/dmarc.md#author-domain), [ADR 0075](../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| Field form | How a header field value from a milter is laid out: LF or CRLF between folded lines, and whether a leading space was removed | `FieldForm` | [header-section.md](design/header-section.md#fields-from-a-milter) |
| Malformed line | A line of the header section that isn't a header field | | [header-section.md](design/header-section.md#what-a-line-becomes), [ADR 0029](../adr/0029-the-dkim2-header-hash-leaves-out-lines-that-are-not-header-fields.md) |
| Requirement | A rule that assaytrum follows, with an ID such as SPF-006. The section that states the rule, next to the ID, is the home of the ID, and every other place cites the ID. The IDs of test scenarios look the same and have prefixes of their own, such as SPR-001 | | [Detailed design](design/README.md#requirements), [ADR 0137](../adr/0137-each-requirement-stands-once-next-to-its-id-in-the-document-that-describes-its-part.md) |
| Limit | A bound on a size, a count or a depth, with a default and a range. Limits keep hostile input from using memory or time without bound | `Limit`, `Limits`, `DocumentLimits` | [limits.md](design/limits.md) |
| Zeroed | Overwritten with zeros before the memory is freed, so that nobody can read the old value from it. assaytrum zeroes its own copies of a private key, and the stack after a call that worked with an Ed25519, P-384 or ML-DSA-44 key | | SEC-001, [ADR 0122](../adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md) |

## Checks

| Term | Meaning | Type | Defined in |
|---|---|---|---|
| Field check | One check of a DKIM-Signature field before its key is looked up, such as the version, the algorithm or the domain check. assaytrum runs them in a fixed order, and the first that fails gives the signature PERMFAIL | `DkimFieldCheck` | [dkim.md](design/dkim.md#field-checks) |
| Domain check | The field check `domain_mismatch`: the domain of `i=` must be the `d=` domain or a subdomain of it, compared in lookup form. A `d=` with no lookup form passes it, so a later check fails it: the DNS-name check, unless one before it fails first. An `i=` domain with no lookup form fails it | `DkimFieldCheck::DomainMismatch` | [dkim.md](design/dkim.md#field-checks), RFC 6376 §6.1.1 |
| DNS-name check | The field check `name`: `d=`, `s=` and the key name `s._domainkey.d` must have lookup forms whose labels and length fit DNS, so assaytrum can ask for the key. It runs after the other checks of the field's values, and before the time checks against the verification time | `DkimFieldCheck::Name` | [dkim.md](design/dkim.md#field-checks), ADS-004 |
| Unfinished result | An SPF result `temperror` for MAIL FROM, or a DKIM signature with TEMPFAIL, as DMARC sees it: a result that a temporary error kept from saying yes or no. When its domain could align and no aligned identifier passed, DMARC gives `temperror` | `DmarcReason::UnfinishedResult` | [dmarc.md](design/dmarc.md#unfinished-results), DMC-013 |
| Draft text | The human-readable string that draft-12 §14 gives for a DKIM2 result other than PASS or LOCALPASS, with its placeholders filled in. A case for which the draft gives no string has no draft text | `Dkim2Result::draft_text` | [dkim2.md](design/dkim2.md#output-states), DK2-013 |
| Text of a DKIM2 result | The string that a DKIM2 result other than PASS carries for a person: its draft text, or where it has none, a string of assaytrum's own in the same form | `Dkim2Result::text` | [dkim2.md](design/dkim2.md#the-text-of-a-result), [ADR 0117](../adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md) |
| LOCALPASS | The DKIM2 state of a message that passes every check and has a null body recipe. It isn't a pass: the verifying caller refuses the message unless it trusts every signing domain that the result names | `Dkim2State::Localpass` | [dkim2.md](design/dkim2.md#null-body-recipes), [ADR 0120](../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md), draft-12 §14.1 |
| Revision | The changes that a system made to a message, as the signing caller gives them to DKIM2 signing. The signing caller describes them itself, or lets assaytrum compare the message as it arrived with the message as it goes out | `Revision` | [dkim2.md](design/dkim2.md#comparing-two-messages), [ADR 0126](../adr/0126-a-function-compares-the-original-and-the-edited-message-and-describes-the-changes-for-dkim2-signing.md), draft-12 §2.3 |
| Null body recipe | The recipe `{"b":null}`, with which a system says that nobody can rebuild the body as it was before its change | `Dkim2NullRecipe` | [dkim2.md](design/dkim2.md#null-body-recipes), draft-12 §2.11, §5.2 |
| Signing domain for the change | The `d=` of the signature that the system behind a change added: the lowest `i=` whose `m=` is at least the `m=` of the Message-Instance that records the change | `Dkim2NullRecipe::domain` | [dkim2.md](design/dkim2.md#null-body-recipes), draft-12 §11.2 |
