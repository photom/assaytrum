# DNS questions and answers

How a check asks for DNS records, the names it asks for, the answers it takes, what a failed question does to a result, and the resolver that answers from a snapshot. [Lifecycle](lifecycle.md#requests) gives the states of a question.

## Contents

- [Questions](#questions)
- [Question names](#question-names)
- [Answers](#answers)
- [Temporary failures](#temporary-failures)
- [From a TXT answer to a record](#from-a-txt-answer-to-a-record)
- [The snapshot resolver](#the-snapshot-resolver)

## Questions

| Rule | Requirements |
|---|---|
| A check hands its DNS questions to the verifying caller, which resolves them and hands the answers back. A question asks for TXT, A, AAAA, MX or PTR records | DNS-001, [ADR 0017](../../adr/0017-the-core-does-no-io-and-the-caller-drives-it.md) |
| A check never waits for an answer, so the verifying caller can resolve with any async runtime, in blocking code or in the browser. The driver `drive_check` runs a check to the end with a resolver that the verifying caller implements, and it depends on no async runtime | DNS-003 |
| SPF questions are ready as soon as the check has the envelope, before the message. The questions for DKIM and DKIM2 keys, DKIM2 Domain Policy Records and DMARC policy records are ready once the header fields are complete, so the verifying caller can resolve them while the body arrives | DNS-005 |
| Each question has an ID, unique within the check, and each answer names the question it answers | DNS-007 |
| A check asks for each type and name once, also when several kinds need the records, and every step that needs the answer reads the same one. Reusing an answer changes none of the counts of RFC 7208 §4.6.4: each term counts the lookups that it causes | DNS-007 |

## Question names

The check builds each name itself (DNS-008). Every name goes out in lookup form (ADS-002) and within the limits of ADS-004. When a name has no such form, no question goes out, and the design of the protocol says what the check gives.

| For | Type | Name | Specification |
|---|---|---|---|
| An SPF record | TXT | The `<domain>` of `check_host()` | RFC 7208 §4.4 |
| The terms of an SPF record | A, AAAA, MX or TXT | The target name after macro expansion, cut from the left to 253 characters | RFC 7208 §5, §6.1 and §7.3 |
| An SPF explanation | TXT | The target name of `exp=`, cut the same way | RFC 7208 §6.2 and §7.3 |
| SPF `ptr` and `%{p}` | PTR | The client's address in reverse, under `in-addr.arpa` or `ip6.arpa` | RFC 7208 §5.5, RFC 1035 §3.5, RFC 3596 §2.5 |
| The hosts that SPF `mx`, `ptr` and `%{p}` reach | A or AAAA | The name in the MX or PTR record | RFC 7208 §5.4 and §5.5 |
| A DKIM or DKIM2 key | TXT | `<selector>._domainkey.<domain>` | RFC 6376 §3.6.2.1, dns-04 §3 |
| A DKIM2 Domain Policy Record | TXT | `_domainkey.<domain>` | dns-04 §5 |
| A DMARC policy record | TXT | `_dmarc.<domain>`, and in RFC 9989 mode the names of the DNS tree walk | RFC 9989 §4.5 and §4.10, RFC 7489 §6.6.3 |
| Whether the author domain exists (REC-032) | A | The author domain | RFC 9989 §4.7 |

## Answers

SPF void lookups and temporary errors depend on which of these answers a question gets (DNS-002):

| Answer | Meaning |
|---|---|
| Records | The name has records of the asked type |
| Name not found | The name doesn't exist (NXDOMAIN) |
| No records | The name exists and has no records of the asked type (NODATA) |
| Temporary failure | The resolver got no answer, as after a timeout or SERVFAIL. It can carry the resolver's own description, which the trace records as the resolver gave it (DNS-009) |

Each type of record has one shape, whichever resolver the verifying caller uses (DNS-006):

| Record | Shape |
|---|---|
| TXT | Its character-strings, in order and not joined (RFC 1035 §3.3 and §3.3.14). A record with no strings, which §3.3.14 doesn't allow, reads as the empty text |
| A, AAAA | An address |
| MX | A preference and an exchange name |
| PTR | A name |

The core joins the strings of a TXT record with nothing between them, so a resolver needs to know none of the rules that ask for it (RFC 7208 §3.3, RFC 6376 §3.6.2.2, RFC 9989 §4.5, dns-04 §3).

The core reads no clock. The verifying caller's resolver applies time limits, such as the one RFC 7208 §4.6.4 asks for, and answers with a temporary failure when the time is up (DNS-009).

## Temporary failures

A temporary failure gives the temporary error of the protocol that asked, such as `temperror` for SPF or TEMPFAIL for a DKIM signature. It never turns into a pass or a fail (GEN-005). RFC 7208 has a rule of its own for these questions:

| Question | After a temporary failure |
|---|---|
| The PTR question of `ptr` | The mechanism doesn't match (RFC 7208 §5.5) |
| The PTR question of `%{p}` | The macro expands to `unknown` (RFC 7208 §7.3) |
| The address question of a name that `ptr` or `%{p}` validates | The check skips that name (RFC 7208 §5.5) |
| The TXT question of `exp=` | The result `fail` stands and has no explanation (RFC 7208 §6.2) |

## From a TXT answer to a record

```mermaid
flowchart LR
    answer["TXT answer: each record as its strings"] --> join["Join the strings of each record"]
    join --> pick["Keep the records that the check selects"]
    pick -->|"none, or more than the check allows"| rule["The check's rule for that case"]
    pick -->|"a record to read"| parse["Parse the record"]
    parse -->|"syntax error"| err["The check's rule for a broken record, with the grammar rule and the byte offset"]
    parse --> typed["Typed record with byte ranges"]
```

| Rule | Requirements |
|---|---|
| Each protocol reads its records with a parser of its own, under the rules that every parser shares | PAR-001 to PAR-005 |
| A check keeps only the records that its specification selects, and the trace records each record it dropped and why | REC-001 |
| A byte that the grammar of a record doesn't allow is a syntax error for the check that selected the record, and never a reason to drop it. A non-ASCII byte in an SPF record is an example (RFC 7208 §3.1) | REC-001 |

These sections give the selection and the grammar of each record:

| Record | Design |
|---|---|
| SPF record | [SPF](spf.md#record-grammar) |
| DKIM key record | [DKIM](dkim.md#key-checks) |
| DKIM2 key record, Domain Policy Record | [DKIM2](dkim2.md#dkim2-key-records) |
| DMARC policy record | [DMARC](dmarc.md#record) |

## The snapshot resolver

The library has a resolver that answers from a snapshot: the questions of a check, each with the answer it got. Tests, bug reports and a shared case of the demo use it. [Trace format](../trace-format.md#snapshots) gives the document.

| Rule | Requirements |
|---|---|
| The library extracts a snapshot from a trace. In RFC 7489 mode the snapshot also holds the public suffix answers | DNS-004, DMC-010, TRC-008, [ADR 0035](../../adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md) |
| The resolver matches a question by its type and its name, without regard to ASCII case | DNS-004, RFC 4343 §2 |
| A question that the snapshot lacks gets a temporary failure that says so. A public suffix question that it lacks gets the answer that no suffix is available, with a description that says so | DNS-004, DNS-009 |
| The library also makes a snapshot from pasted records, one per line in the presentation format of RFC 1035 §5.1: an absolute owner name, an optional TTL and class, the type, and the data | DNS-010 |
| Pasted records act as the complete zone data. A name with no records and none below it doesn't exist. A name with records of other types, or with records below it, has no records of the asked type | DNS-010, RFC 8020 §2, RFC 9989 §3.2.13, [ADR 0070](../../adr/0070-a-snapshot-says-when-it-answers-as-complete-zone-data.md) |
| A line that doesn't match the format gives an error with its line and offset, and no record | DNS-010, PAR-001 |
