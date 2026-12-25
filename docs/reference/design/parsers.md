# Parsers

The rules that every parser of assaytrum shares, whichever input it reads: header fields, addresses, tag lists, DNS records, recipe JSON, pasted records, or the documents of the library. [Header section](header-section.md), [Tag lists](tag-lists.md), [Addresses](addresses.md), [SPF](spf.md#record-grammar) and [DMARC](dmarc.md#record) give the grammars.

## Contents

- [Rules of every parser](#rules-of-every-parser)
- [From input to a result](#from-input-to-a-result)
- [Fuzz targets](#fuzz-targets)

## Rules of every parser

| Rule | Requirements |
|---|---|
| assaytrum parses structured input by hand from the ABNF of its specification. Code in the repository uses only short, well-established regular expressions, such as one that matches a run of digits, because people find long ones hard to read | TST-006, [ADR 0010](../../adr/0010-header-parsers-follow-the-abnf-and-never-repair-input.md) |
| Where the ABNF and the prose of a specification disagree, a parser takes the stricter reading, unless an ADR gives a reason for the other one | [ADR 0141](../../adr/0141-where-the-abnf-and-the-prose-of-a-specification-disagree-assaytrum-takes-the-stricter-reading.md) |
| Input that doesn't match its grammar gives an error, never a repaired value. The error names the rule that failed, the byte offset, and the input that the parser read, such as a header field or a DNS record, and the trace records it | PAR-001, HDR-010, ADR 0010 |
| Each parsed value keeps the byte range it came from, so a trace step can point at the text it read | PAR-002 |
| Numbers are read with overflow checks. A number outside the range that its grammar or its protocol allows gets the protocol's rule: an SPF CIDR length over 32 is `permerror` (RFC 7208 §4.6 and §5.6), and [Value decoders](tag-lists.md#value-decoders) gives the rule of each number in a tag list | PAR-003 |
| A parser checks its [limits](limits.md) as it reads | PAR-004 |
| A parser reads from left to right without recursion, and counts nesting against a limit: comments in comments (RFC 5322 §3.2.2) against `comment_depth`, and arrays and objects in JSON against `recipe_depth` or `document_depth` | PAR-005, HDR-011 |
| No input makes the library panic: no message, no DNS answer and no record. Clippy denies the constructs that panic, and fuzzing looks for the rest | SAF-001, [ADR 0004](../../adr/0004-no-input-makes-assaytrum-panic.md) |

## From input to a result

```mermaid
flowchart LR
    input["Input, as it arrived"] --> parser["Parser, within its limits"]
    parser -->|"matches the grammar"| value["Typed value with byte ranges"]
    parser -->|"breaks a rule"| error["Error: rule, offset, input"]
    parser -->|"reaches a limit"| limit["Error: limit"]
    value --> check["The check goes on"]
    error --> rule["The protocol's rule for a malformed value"]
    limit --> rule
    error --> trace["Trace step"]
    limit --> trace
```

The parser doesn't choose a result. The check that reads the value applies the rule that its protocol has for a malformed one, and the design of each protocol gives that rule. A parse error inside a check is never an error to the caller. The functions that read a document for the caller, such as a snapshot, pasted records or an Authentication-Results field, return the error.

## Fuzz targets

Every parser has a fuzz target (SAF-003), and so has the code that hashes, rebuilds or compares what an attacker can write. CI runs the targets for a short time on each change, and for longer every week (TST-005, [ADR 0069](../../adr/0069-fuzz-targets-run-with-cargo-fuzz-and-reach-the-internal-parsers-through-a-hidden-fuzzing-feature.md)).

| Target in `fuzz/fuzz_targets/` | Reads |
|---|---|
| `header_section` | The header section, and the header canonicalizers |
| `tags` | Tag=value lists and each value decoder |
| `header_addresses` | Header addresses |
| `envelope_addresses` | Envelope paths, HELO names, and the DKIM tags that hold a domain name or an address |
| `domain_name` | Domain names on their way to the lookup form |
| `spf_record`, `ipv6_address` | SPF records, and the IPv6 addresses in them |
| `key_record`, `rsa_key_data` | DKIM and DKIM2 key records, Domain Policy Records, and RSA key data |
| `dmarc_record`, `dmarc_uris` | DMARC records, and the URIs in `rua` and `ruf` |
| `authentication_results` | Authentication-Results fields |
| `json_text` | JSON, as I-JSON and as DKIM2 recipes |
| `trace`, `snapshot`, `demo_case` | Traces, snapshots and demo cases |
| `pasted_records` | DNS records in the presentation format |
| `body` | The body canonicalizers |
| `body_versions`, `header_versions` | DKIM2 recipes, and the earlier versions of a message that they rebuild |
| `compared_messages` | Two versions of a message, compared for signing |
| `dns_response` | DNS messages from a DNS-over-HTTPS server, in the demo |
| `suffix_list` | The copy of the Public Suffix List, in the demo |
| `pasted_key` | Private keys that a user pastes into the demo |

The last three read the public modules of `assaytrum-wasm`, which is never published, so they need no hidden entry point.
