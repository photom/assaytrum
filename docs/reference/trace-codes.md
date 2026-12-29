# Trace codes

The codes that trace events carry, and the slots under the root of the tree (TRC-011, [ADR 0034](../adr/0034-trace-step-codes-are-strings-listed-in-a-reference-page.md)). [Trace format](trace-format.md) describes the events themselves.

## Contents

- [How to read an entry](#how-to-read-an-entry)
- [Rules](#rules)
- [English texts](#english-texts)
- [Slots under the root](#slots-under-the-root)
- [Codes](#codes)
  - [`trace`](#trace)
- [SPF](#spf)
  - [The SPF tree](#the-spf-tree)
  - [`spf.helo` and `spf.mail_from`](#spfhelo-and-spfmail_from)
  - [`spf.check_host`](#spfcheck_host)
  - [`spf.domain_invalid`](#spfdomain_invalid)
  - [`spf.records`](#spfrecords)
  - [`spf.record`](#spfrecord)
  - [`spf.parse`](#spfparse)
  - [`spf.term`](#spfterm)
  - [`spf.target`](#spftarget)
  - [`spf.limit.lookups`](#spflimitlookups)
  - [`spf.limit.void_lookups`](#spflimitvoid_lookups)
  - [`spf.limit.mx`](#spflimitmx)
  - [`spf.limit.check`](#spflimitcheck)
  - [`spf.default`](#spfdefault)
  - [`spf.explanation`](#spfexplanation)
- [DKIM verification](#dkim-verification)
  - [The DKIM tree](#the-dkim-tree)
  - [`dkim.verify`](#dkimverify)
  - [`dkim.signature`](#dkimsignature)
  - [`dkim.tags` and `dkim.tag`](#dkimtags-and-dkimtag)
  - [`dkim.fields`](#dkimfields)
  - [`dkim.expiration` and `dkim.timestamp`](#dkimexpiration-and-dkimtimestamp)
  - [`dkim.key`](#dkimkey)
  - [`dkim.key_record`](#dkimkey_record)
  - [`dkim.header_hash`](#dkimheader_hash)
  - [`dkim.h_name`](#dkimh_name)
  - [`dkim.signature_field`](#dkimsignature_field)
  - [`dkim.body_hash`](#dkimbody_hash)
  - [`dkim.l_exceeds`](#dkiml_exceeds)
  - [`dkim.verification`](#dkimverification)
  - [`dkim.header_changed`](#dkimheader_changed)
  - [DKIM cautions](#dkim-cautions)
- [DKIM2 verification](#dkim2-verification)
  - [The DKIM2 tree](#the-dkim2-tree)
  - [`dkim2.verify`](#dkim2verify)
  - [`dkim2.fields`](#dkim2fields)
  - [`dkim2.field` and `dkim2.tag`](#dkim2field-and-dkim2tag)
    - [DKIM2 field rules](#dkim2-field-rules)
  - [`dkim2.timestamps` and `dkim2.timestamp`](#dkim2timestamps-and-dkim2timestamp)
  - [`dkim2.custody`](#dkim2custody)
  - [`dkim2.envelope`](#dkim2envelope)
  - [`dkim2.domain_match`](#dkim2domain_match)
  - [`dkim2.link`](#dkim2link)
  - [`dkim2.signatures` and `dkim2.signature`](#dkim2signatures-and-dkim2signature)
  - [`dkim2.sig_set`](#dkim2sig_set)
  - [`dkim2.key`](#dkim2key)
    - [DKIM2 key problems](#dkim2-key-problems)
  - [`dkim2.key_record`](#dkim2key_record)
  - [`dkim2.hashes` and `dkim2.instance`](#dkim2hashes-and-dkim2instance)
  - [`dkim2.header_hash`](#dkim2header_hash)
  - [`dkim2.taken_field` and `dkim2.left_out_line`](#dkim2taken_field-and-dkim2left_out_line)
  - [`dkim2.body_hash`](#dkim2body_hash)
  - [`dkim2.hash_set`](#dkim2hash_set)
  - [`dkim2.recipe` and `dkim2.recipe_step`](#dkim2recipe-and-dkim2recipe_step)
  - [`dkim2.raw_line` and `dkim2.added_line_ending`](#dkim2raw_line-and-dkim2added_line_ending)
  - [`dkim2.from` and `dkim2.from_version`](#dkim2from-and-dkim2from_version)
    - [DKIM2 From problems](#dkim2-from-problems)
    - [DKIM2 From field rules](#dkim2-from-field-rules)
  - [`dkim2.policy` and `dkim2.policy_record`](#dkim2policy-and-dkim2policy_record)
    - [DKIM2 policy cases](#dkim2-policy-cases)
  - [`dkim2.result` and `dkim2.null_recipe`](#dkim2result-and-dkim2null_recipe)
  - [DKIM2 cautions](#dkim2-cautions)
- [DMARC](#dmarc)
  - [The DMARC tree](#the-dmarc-tree)
  - [`dmarc`](#dmarc-1)
  - [`dmarc.author`](#dmarcauthor)
  - [`dmarc.mailbox`](#dmarcmailbox)
  - [`dmarc.result`](#dmarcresult)
  - [`dmarc.discovery`](#dmarcdiscovery)
  - [`dmarc.suffix`](#dmarcsuffix)
  - [`dmarc.query`](#dmarcquery)
  - [`dmarc.txt_record`](#dmarctxt_record)
  - [`dmarc.record`](#dmarcrecord)
  - [`dmarc.tag`](#dmarctag)
  - [`dmarc.alignment`](#dmarcalignment)
  - [`dmarc.org_domain`](#dmarcorg_domain)
  - [`dmarc.identifier`](#dmarcidentifier)
  - [`dmarc.unfinished`](#dmarcunfinished)
  - [`dmarc.policy`](#dmarcpolicy)
  - [`dmarc.pct_ignored`](#dmarcpct_ignored)
- [DKIM signing](#dkim-signing)
  - [The signing tree](#the-signing-tree)
  - [`dkim.sign`](#dkimsign)
  - [`dkim.sign.signature`](#dkimsignsignature)
  - [`dkim.sign.h`](#dkimsignh)
  - [`dkim.sign.body_hash`](#dkimsignbody_hash)
  - [`dkim.sign.request`](#dkimsignrequest)
  - [`dkim.sign.check`](#dkimsigncheck)
  - [`dkim.sign.field`](#dkimsignfield)
- [DKIM2 signing](#dkim2-signing)
  - [The DKIM2 signing tree](#the-dkim2-signing-tree)
  - [`dkim2.sign`](#dkim2sign)
  - [`dkim2.sign.instance`](#dkim2signinstance)
  - [`dkim2.sign.signature` and `dkim2.sign.sig_set`](#dkim2signsignature-and-dkim2signsig_set)
- [Header section](#header-section)
  - [`header.section`](#headersection)
  - [`header.bare_cr_lf`](#headerbare_cr_lf)
  - [`header.no_line_ending`](#headerno_line_ending)
  - [`header.rebuilt`](#headerrebuilt)
  - [`header.malformed`](#headermalformed)
- [Body](#body)
  - [`body.cut`](#bodycut)
  - [`body.empty_lines`](#bodyempty_lines)
  - [`body.crlf_added`](#bodycrlf_added)
  - [`body.wsp_runs` and `body.wsp_trailing`](#bodywsp_runs-and-bodywsp_trailing)
  - [`body.bare_cr_lf`](#bodybare_cr_lf)
- [Domain names](#domain-names)
  - [Domain name rules](#domain-name-rules)
- [DNS](#dns)
  - [`dns.txt`](#dnstxt)
  - [`dns.a` and `dns.aaaa`](#dnsa-and-dnsaaaa)
  - [`dns.mx`](#dnsmx)
  - [`dns.ptr`](#dnsptr)
- [Hints](#hints)
  - [`dkim.hint.body_changed`](#dkimhintbody_changed)
  - [`dkim.hint.list_header_change`](#dkimhintlist_header_change)
  - [`dkim.hint.simple_header_change`](#dkimhintsimple_header_change)
  - [`dkim2.hint.quoted_local_part`](#dkim2hintquoted_local_part)
  - [`dmarc.hint.forwarded`](#dmarchintforwarded)

## How to read an entry

Each code has an entry with these fields:

| Field | Meaning |
|---|---|
| Kind | `fact`, `caution` or `hint` (TRC-003) |
| Position | The step's place in the tree |
| Parameters | Each parameter's name and type ([Trace format](trace-format.md#values)), in the order they appear in `params`, and for a data value who controls it |
| Outcomes | The outcomes the step can have, or none |
| Cites | The sections the step cites, or none |
| English | The texts that the library's English renderer makes ([English texts](#english-texts)) |
| Requirement | The requirement that calls for the step, when one names it |

## Rules

- Each step has a kind, a code and, when the code has them, an outcome and parameters, such as a domain name, a tag value or a count. A person reads a text made from the code and the parameters. The library makes the English one, and a caller can make one in another language (TRC-011).
- A code is lowercase ASCII, with parts joined by `.` and words within a part joined by `_`. The first part names the area: `trace`, `spf`, `dkim`, `dkim2`, `dmarc`, `dns`, `header` or `body`.
- An outcome is lowercase. Results keep the names that their specification gives them, such as `permerror` (RFC 7208 §2.6) or `permfail` (RFC 6376 §3.9).
- The human-readable strings of draft-12 §14 go in a parameter named `draft_text`, in the words the draft gives them (DK2-013, TRC-011).
- A code is never reused or renamed. Adding a code, an outcome, a parameter or a keyword that a parameter can have is a minor version change, and removing or changing one is a major one ([Trace format](trace-format.md#versions)).
- A code enters this page with the scenarios that need it, before the code that records it is written.
- The unit tests read this page. They compare it with the tables of codes in the crate and with each step that a test records, so an entry gives each parameter as its name, a colon and its type.

## English texts

[`Event::render_english`](https://photom.github.io/assaytrum/api/assaytrum/struct.Event.html#method.render_english) makes one text from each event ([ADR 0112](../adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md), [ADR 0113](../adr/0113-the-english-text-of-a-trace-event-shows-each-value-from-outside-in-quotes-with-escapes.md)). The wording can change in any release, so a program reads the code and the parameters instead.

The English row of an entry holds the texts of the code in quotes, with semicolons between them. A text can have a condition after it, on the outcome or on a parameter. It applies to a step that meets the condition and has every parameter that the text names in braces. `{outcome}` stands for the outcome.

The renderer takes the first text that applies. It then adds each text that applies and starts with a space, in the order of the row.

| Type | In the text |
|---|---|
| count, number, keyword, boolean, address | As in the trace, without quotes |
| position | The child numbers in brackets, such as `[3,1]` |
| hash | The base64 text, without quotes |
| place | The offset and the line, such as `offset 3, line 2`, and the canonical offset when the place has one |
| data | The bytes in double quotes. `"` and `\` have a `\` before them. A character that doesn't print is an escape such as `\n` or `\u{202e}`, and so is a combining mark at the start. A byte outside UTF-8 is `\x` and two hex digits |
| list | The values with commas between them, or `none` for an empty list. A list inside a list is in brackets |

Some events have no text that applies, such as one with a code that this version of the library doesn't know. They give the code, the outcome and the parameters, as in `arc.seal: pass (count 3, domain "void.test")`. A parameter that the library doesn't list is there as its JSON text.

## Slots under the root

Each kind of check and of signing has a fixed slot under the root, which it keeps whether or not the others run in the same call, and the header section has one too. So a position names the same step in every call (GEN-001, DMC-005). A check's trace uses the slots `[1]` to `[5]` and `[8]`, and a signing's trace the slots `[6]` to `[8]` ([ADR 0062](../adr/0062-verification-and-signing-have-separate-entry-types.md)).

| Position | Code | Step |
|---|---|---|
| `[]` | `trace` | The root of every trace |
| `[1]` | `spf.helo` | The SPF check of the HELO identity (SPF-002, RFC 7208 §2.3) |
| `[2]` | `spf.mail_from` | The SPF check of the MAIL FROM identity (SPF-001, RFC 7208 §2.4) |
| `[3]` | `dkim.verify` | DKIM verification, with each signature as a child in the order of the header section |
| `[4]` | `dkim2.verify` | DKIM2 verification |
| `[5]` | `dmarc` | DMARC evaluation |
| `[6]` | `dkim.sign` | DKIM signing, with each signature it makes as a child |
| `[7]` | `dkim2.sign` | DKIM2 signing |
| `[8]` | `header.section` | The header section, when a check or a signing in the call reads it |

The entries for these slots and for the steps below them come with the scenarios of each kind of check and signing. [SPF](#spf) has the first two, [DKIM verification](#dkim-verification) the third, [DKIM2 verification](#dkim2-verification) the fourth, [DMARC](#dmarc) the fifth, [DKIM signing](#dkim-signing) the sixth, [DKIM2 signing](#dkim2-signing) the seventh, and [Header section](#header-section) the eighth.

## Codes

### `trace`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | `[]` |
| Parameters | `level`: keyword, `summary` or `full`; `events`: count; `cut_short`: boolean |
| Outcomes | none |
| Cites | none |
| English | "Trace at the {level} level. Events: {events}."; " A size limit cut the trace short." when `cut_short` is `true` |

## SPF

The steps of an SPF check (RFC 7208), as [SPF](design/spf.md) describes them. Scenarios STEP-010, STEP-013, STEP-021, STEP-022 and STEP-080 to STEP-093 in [trace.md](../testing/trace.md), and the SPF record scenarios, check them.

### The SPF tree

Each identity has its slot under the root, and its first child is the outermost `check_host()`. An `include` or a `redirect` puts an inner `check_host()` under its term. Within a `check_host()` step, each child has a fixed number, so the number of a step depends only on the record (TRC-012). A step that didn't happen leaves its number unused.

```mermaid
flowchart TD
    slot["spf.helo or spf.mail_from"] --> ch["1: spf.check_host"]
    ch --> inv["1: spf.domain_invalid"]
    ch --> txt["2: dns.txt"]
    ch --> recs["3: spf.records"]
    recs --> rec["one spf.record for each TXT record"]
    ch --> parse["4: spf.parse"]
    ch --> term["4 + i: spf.term for the i-th term of the record"]
    term --> kids["target name, lookups, inner check_host, limit"]
    ch --> def["5 + n: spf.default, where the record has n terms"]
    ch --> exp["6 + n: spf.explanation"]
```

| Parent | Child number | Step |
|---|---|---|
| `spf.helo`, `spf.mail_from` | 1 | `spf.check_host`, the outermost |
| `spf.check_host` | 1 | `spf.domain_invalid`, when the domain fails initial processing |
| `spf.check_host` | 2 | `dns.txt`, the record lookup |
| `spf.check_host` | 3 | `spf.records`, the record selection |
| `spf.check_host` | 4 | `spf.parse` |
| `spf.check_host` | 4 + i | `spf.term` for the i-th term of the record, mechanism or modifier, counted from 1. A term that didn't run, such as one after the term that matched, has no step |
| `spf.check_host` | 5 + n | `spf.default`, where the record has n terms |
| `spf.check_host` | 6 + n | `spf.explanation`, under the `check_host()` whose `exp=` applies (RFC 7208 §6.2) |
| `spf.term` | 1, 2, … | In the order that RFC 7208 evaluates the term: a limit that stops it before any question, `spf.target`, the lookups in the order the term asks them, with the exchanges of an MX answer and the names of a PTR answer in answer order, an inner `spf.check_host`, and a limit that an answer reached |
| `spf.explanation` | 1, 2, … | `spf.target`, the TXT lookup, then the lookups that `%{p}` in the fetched text makes: the PTR lookup, and the address lookups of its names in answer order |
| `spf.target` | 1, 2, … | The lookups that `%{p}` makes, in the order it asks them |

An answer that several steps read sits under each of them (TRC-008).

### `spf.helo` and `spf.mail_from`

| Field | `spf.helo` | `spf.mail_from` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | `[1]` | `[2]` |
| Parameters | `ip`: address, the client; `sender`: data, from the sender, the `<sender>` of `check_host()`; `domain`: data, from the sender, its `<domain>`, or the HELO name as written when it doesn't parse | `ip`: address, the client; `sender`: data, from the sender, the `<sender>` of `check_host()`; `domain`: data, from the sender, its `<domain>`. When the domain of MAIL FROM can't be read, both give MAIL FROM as written, and when MAIL FROM is `<>` and the HELO name doesn't parse, `domain` gives that name as written. For a MAIL FROM that isn't a path and whose domain could be read: `rule`: keyword, the rule of the envelope parser that it broke, as [`spf.domain_invalid`](#spfdomain_invalid) names it; `offset`: count, the octet of MAIL FROM where it broke the rule, from 0 |
| Outcomes | `none`, `neutral`, `pass`, `fail`, `softfail`, `temperror`, `permerror` | `none`, `neutral`, `pass`, `fail`, `softfail`, `temperror`, `permerror` |
| Cites | `RFC 7208 §2.3` | `RFC 7208 §2.4` |
| English | "SPF for the HELO identity {sender}, from {ip}: {outcome}." | "SPF for the MAIL FROM identity {sender}, from {ip}: {outcome}."; " MAIL FROM doesn't parse ({rule} at octet {offset}), but its domain does." |
| Requirement | SPF-001, SPF-002, ADS-023 | SPF-001, SPF-002, ADS-023, ADS-031 |

### `spf.check_host`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `spf.helo` or `spf.mail_from`, or a child of the `include` or `redirect` term that started it |
| Parameters | `domain`: data, the `<domain>`, from the sender at the top and from the parties of its target name below an `include` or a `redirect`. At the top, a MAIL FROM whose domain can't be read, or a HELO name that doesn't parse, as written |
| Outcomes | `none`, `neutral`, `pass`, `fail`, `softfail`, `temperror`, `permerror` |
| Cites | `RFC 7208 §4` |
| English | "check_host() for {domain}: {outcome}." |
| Requirement | SPF-001 |

### `spf.domain_invalid`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `spf.check_host` |
| Parameters | `rule`: keyword, `single_label` for a `<domain>` that isn't a multi-label domain name, whether the HELO name, the MAIL FROM domain or the target of an `include` or `redirect`; `domain_literal` for a HELO name or MAIL FROM domain that is an address literal; for a MAIL FROM whose domain can't be read or a HELO name that doesn't parse, the rule of the envelope parser that failed: `path`, `mailbox`, `dot_string`, `quoted_string`, `domain`, `address_literal` or `ehlo`, or `address_size` or `helo_size` for one longer than its limit; or a keyword of [Domain name rules](#domain-name-rules); `offset`: count, for a rule of the envelope parser, the octet of the value as written where the parser stopped, from 0, or for a limit the first octet past it; `label` and `code_point`: counts, as [Domain name rules](#domain-name-rules) gives them |
| Outcomes | `none` |
| Cites | `RFC 7208 §4.3`, then `RFC 7208 §2.3` on the HELO identity for `single_label`, `domain_literal` or a rule of the envelope parser, then `RFC 5321 §4.1.3` for `domain_literal`, `RFC 5321 §4.1.1.2` for a rule of the envelope parser on MAIL FROM or `RFC 5321 §4.1.1.1` on a HELO name, or the cites of the rule |
| English | "The domain is an address literal, so the result is none." when `rule` is `domain_literal`; "The value doesn't parse ({rule} at octet {offset}), so the result is none."; "The domain isn't a valid domain name ({rule}), so the result is none." |
| Requirement | ADS-002, ADS-004, ADS-022, ADS-023, ADS-031 |

### `spf.records`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 3 of `spf.check_host`, present when the TXT lookup found records. Each `spf.record` is a child, in the order of the answer |
| Parameters | `selected`: count, the records left after selection |
| Outcomes | `one`, `none`, `several` |
| Cites | `RFC 7208 §4.5` |
| English | "SPF records among the TXT records: {selected}." |
| Requirement | SPF-007, REC-001 |

### `spf.record`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | A child of `spf.records`, one for each TXT record, in the order of the answer |
| Parameters | `record`: data, from DNS, the record with its strings joined (DNS-006); `version`: data, from DNS, the record up to its first space, as published |
| Outcomes | `selected`, `dropped` |
| Cites | `RFC 7208 §4.5` |
| English | "The record {record} is selected." when the outcome is `selected`; "The record {record} is dropped: it begins with {version}, not v=spf1." |
| Requirement | SPF-007, REC-001, [ADR 0021](../adr/0021-spf-reads-v-spf1-without-regard-to-case-and-allows-c-r-and-t-only-in-explanations.md) |

### `spf.parse`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 4 of `spf.check_host` |
| Parameters | When the outcome is `permerror`: `rule`: keyword, the ABNF rule of RFC 7208 that failed, `US-ASCII` for a byte outside US-ASCII (RFC 7208 §3.1), `macro-letter` for `c`, `r` or `t` outside explanation text (RFC 7208 §7.2, ADR 0021), `transformers` for a digit transformer of zero (RFC 7208 §7.3), or `redirect` or `exp` for a modifier that appears twice; `offset`: count, the byte offset in the record |
| Outcomes | `parsed`, `permerror` |
| Cites | `RFC 7208 §4.6`, `RFC 7208 §3.1` for a byte outside US-ASCII, `RFC 7208 §7.1` to `§7.3` for a macro, and `RFC 7208 §6` for a modifier that appears twice |
| English | "The record parses." when the outcome is `parsed`; "The record doesn't parse: {rule} at byte {offset}." |
| Requirement | REC-010 to REC-013, PAR-001 |

### `spf.term`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 4 + i of `spf.check_host`, for the i-th term of the record |
| Parameters | `text`: data, from DNS, the term as written; `name`: keyword, the mechanism or modifier in lowercase, or `unknown` for a modifier that assaytrum ignores; `qualifier`: keyword, for a mechanism only, the result it gives: `pass`, `fail`, `softfail` or `neutral`; `lookups`: count, the terms that caused DNS lookups so far, this one included; `void_lookups`: count, the void lookups so far |
| Outcomes | `match` and `no_match` for a mechanism, `applied` and `ignored` for a modifier, and `temperror` and `permerror` for a term that stopped the evaluation |
| Cites | The section of its mechanism or modifier: `RFC 7208 §5.1` to `RFC 7208 §5.7`, `RFC 7208 §6.1` for `redirect`, `RFC 7208 §6` for an unknown modifier. An ignored `redirect` also cites `RFC 7208 §5.1` |
| English | "The term {text}: {outcome}. Lookups so far: {lookups}, void lookups: {void_lookups}."; " The record holds all, so redirect has no effect." when the outcome is `ignored` and `name` is `redirect` |
| Requirement | SPF-004, REC-011, TRC-002 |

`exp=` gets no term step. Its effect is the `spf.explanation` step.

### `spf.target`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of a term or of `spf.explanation` that names a target |
| Parameters | `spec`: data, from DNS, the `domain-spec` as written, or the default domain of the term; `name`: data, the target name after macro expansion and the cut to 253 characters, from DNS, and from the sender too when a macro expanded a value from the envelope; `rule`: keyword, when the outcome is `invalid`: `empty_label` or `label_length`, `local_part_not_ascii` when `%{s}` or `%{l}` expanded a local part outside ASCII (ADS-023), or `helo_not_ascii` when `%{h}` expanded a HELO name outside ASCII |
| Outcomes | `valid`, `invalid` |
| Cites | `RFC 7208 §7.3`, then `RFC 7208 §4.3` for `empty_label` and `label_length`, or `RFC 8616 §4` for `local_part_not_ascii` and `helo_not_ascii` |
| English | "The target {spec} expands to {name}."; " The name is invalid ({rule}), so no question goes out for it." when the outcome is `invalid` |
| Requirement | SPF-005, REC-014, REC-015, TRC-013, [ADR 0022](../adr/0022-an-spf-target-name-that-macro-expansion-makes-invalid-matches-nothing.md) |

### `spf.limit.lookups`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | The first child of the term that went over the limit |
| Parameters | `term`: position, the term; `count`: count, the terms that cause DNS lookups, this one included |
| Outcomes | `permerror` |
| Cites | `RFC 7208 §4.6.4` |
| English | "This is term {count} that causes a DNS lookup, over the limit of 10." |
| Requirement | SPF-006 |

### `spf.limit.void_lookups`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | The last child of the term whose answer went over the limit |
| Parameters | `term`: position, the term; `count`: count, the void lookups; `limit`: count, the value of `spf_void_lookup_count` |
| Outcomes | `permerror` |
| Cites | `RFC 7208 §4.6.4` |
| English | "This is void lookup {count}, over the limit of {limit}." |
| Requirement | SPF-006 |

### `spf.limit.mx`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | The child after the `dns.mx` step of an `mx` term |
| Parameters | `term`: position, the term; `count`: count, the MX records in the answer |
| Outcomes | `permerror` |
| Cites | `RFC 7208 §4.6.4` |
| English | "The MX answer has {count} records, over the limit of 10." |
| Requirement | SPF-006, REC-017 |

### `spf.limit.check`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Where the refused question's lookup would be: for a term's own question, an `mx` exchange's or a `ptr` name's, a child of the term; for the TXT question of an `include` or `redirect` target, the place of the inner record's `dns.txt`; for the TXT question of the outermost record, the place of its `dns.txt`. A question of `%{p}` in a term's or a `redirect`'s target leaves no target, so the step takes the place of the target's `spf.target`, and the `%{p}` lookups made before it stay under it. A refused question of an explanation gets no `spf.limit.check`: [`spf.explanation`](#spfexplanation) gives the reason `limit` |
| Parameters | `term`: position, the term, or the `include` or `redirect` whose target's TXT question reached the limit, absent for the outermost record's TXT question; `limit`: keyword, the limit reached, such as `dns_question_count` ([Limits](design/limits.md)) |
| Outcomes | `permerror` |
| Cites | none |
| English | "The DNS question reached the limit {limit}." |
| Requirement | SAF-002 |

### `spf.default`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 5 + n of `spf.check_host`, where the record has n terms |
| Parameters | none |
| Outcomes | `neutral` |
| Cites | `RFC 7208 §4.7` |
| English | "No mechanism matched and no redirect applies, so the result is neutral." |
| Requirement | SPF-003 |

### `spf.explanation`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 6 + n of the `spf.check_host` whose `exp=` applies |
| Parameters | `text`: data, from DNS, the TXT record as fetched, when there was one record; `explanation`: data, the text after macro expansion, from DNS, and from the sender too when a macro expanded a value from the envelope; `reason`: keyword, when the outcome is `unexplained`: `invalid_target`, `dns_error`, `limit`, `no_record`, `several_records`, `not_ascii`, `control_character` or `syntax`; `limit`: keyword, for the reason `limit`, the limit that refused a question of the explanation: `dns_question_count` ([Limits](design/limits.md)) |
| Outcomes | `explained`, `unexplained` |
| Cites | `RFC 7208 §6.2` |
| English | "A third party explains the result: {explanation}" when the outcome is `explained`; "The result has no explanation ({reason})." |
| Requirement | REC-016, TRC-013 |

A reader shows `explanation` as text from a third party, as RFC 7208 §6.2 asks.

## DKIM verification

The steps of DKIM verification (RFC 6376 §6), as [DKIM](design/dkim.md) and [Canonicalization](design/canonicalization.md) describe them. The scenarios in the DKIM sections of [trace.md](../testing/trace.md), STEP-100 to STEP-110 among them, and the key record and canonicalization scenarios that name a trace step, check them.

### The DKIM tree

`dkim.verify` holds one `dkim.signature` for each DKIM-Signature field, in header order. Within a signature, each child has a fixed number, and a step that didn't happen leaves its number unused.

```mermaid
flowchart TD
    verify["dkim.verify"] --> sig["k: dkim.signature for the k-th DKIM-Signature field"]
    sig --> tags["1: dkim.tags"]
    sig --> fields["2: dkim.fields"]
    sig --> exp["3: dkim.expiration"]
    sig --> ts["4: dkim.timestamp"]
    sig --> key["5: dkim.key"]
    sig --> hh["6: dkim.header_hash"]
    sig --> bh["7: dkim.body_hash"]
    sig --> ver["8: dkim.verification"]
```

| Parent | Child number | Step |
|---|---|---|
| `dkim.verify` | k | `dkim.signature` for the k-th DKIM-Signature field, counted from the top of the header section |
| `dkim.signature` | 1 | `dkim.tags` |
| `dkim.signature` | 2 | `dkim.fields`, the field checks other than time |
| `dkim.signature` | 3 | `dkim.expiration`, when the field has `x=` |
| `dkim.signature` | 4 | `dkim.timestamp`, when the field has `t=` |
| `dkim.signature` | 5 | `dkim.key` |
| `dkim.signature` | 6 | `dkim.header_hash` |
| `dkim.signature` | 7 | `dkim.body_hash` |
| `dkim.signature` | 8 | `dkim.verification` |
| `dkim.tags` | 1, 2, … | `dkim.tag` for each tag, in the order of the field |
| `dkim.key` | 1 | `dns.txt`, the key lookup |
| `dkim.key` | 1 + j | `dkim.key_record` for the j-th TXT record, counted in ascending order of the record's octets, so the order of the answer changes no position (REC-052) |
| `dkim.key` | 2 + r | `dkim.caution.several_key_records`, where the answer has r records |
| `dkim.header_hash` | 1 to m | `dkim.h_name` for each name in `h=`, in order |
| `dkim.header_hash` | m + 1 | `dkim.signature_field` |
| `dkim.header_hash` | m + 2 | `dkim.caution.from_not_oversigned` |
| `dkim.h_name` | 1 | `dkim.caution.own_field` |
| `dkim.body_hash` | 1 to 6 | `body.cut`, `body.empty_lines`, `body.crlf_added`, `body.wsp_runs`, `body.wsp_trailing`, `body.bare_cr_lf` |
| `dkim.body_hash` | 7 | `dkim.l_exceeds` |
| `dkim.body_hash` | 8 | `dkim.caution.l_tag` |
| `dkim.body_hash` | 9 | `dkim.hint.body_changed` |
| `dkim.verification` | 1 | `dkim.header_changed` |
| `dkim.verification` | 2 | `dkim.hint.list_header_change` |
| `dkim.verification` | 3 | `dkim.hint.simple_header_change` |
| `dkim.verification` | 4 | `dkim.caution.short_key` |

### `dkim.verify`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | `[3]` |
| Parameters | `signatures`: count, when the outcome is `checked`, the DKIM-Signature fields in the header section; `limit`: keyword, when the outcome is `permerror`, the `HeaderLimit` that stopped DKIM: `header_field_count`, `header_field_size` or `header_section_size` |
| Outcomes | `checked`, `permerror` |
| Cites | `RFC 6376 §6` |
| English | "DKIM verification. DKIM-Signature fields: {signatures}." when the outcome is `checked`; "A header limit ({limit}) stopped DKIM before any signature." |
| Requirement | DKV-001, DKV-004, SAF-002 |

### `dkim.signature`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child k of `dkim.verify`, for the k-th DKIM-Signature field |
| Parameters | `domain`: data, from the sender, `d=` as written, when its value keeps its rule; `selector`: data, from the sender, `s=`; `algorithm`: data, from the sender, `a=` as written; `limit`: keyword, `dkim_signature_count`, when the field comes after the limit and isn't checked |
| Outcomes | `success`, `permfail`, `tempfail` |
| Cites | `RFC 6376 §6.1` |
| English | "The signature by {domain} with the selector {selector}: {outcome}."; "The signature: {outcome}."; " It comes after the limit {limit}, so no check reads it." |
| Requirement | DKV-001, DKV-004 |

### `dkim.tags` and `dkim.tag`

| Field | `dkim.tags` | `dkim.tag` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 1 of `dkim.signature` | A child of `dkim.tags`, one for each tag, in the order of the field |
| Parameters | When the outcome is `permfail`: `rule`: keyword, the rule that failed, as [Tag-list and value rules](#tag-list-and-value-rules) names it; `tag`: data, from the sender, the name of a tag named twice or whose value broke its rule; `offset`: count, the byte offset in the raw field of the octet that broke the rule, of the name where it occurs again, or of the start of an `i=` value whose decoded octets break the address rules | `name`: data, from the sender; `value`: data, from the sender, as written; `start` and `end`: counts, the byte range of the value in the raw field, `end` not included (PAR-002) |
| Outcomes | `parsed`, `permfail` | none |
| Cites | `RFC 6376 §3.2`, `RFC 6376 §6.1.1`, and `RFC 6376 §3.5` when a value broke its rule | none |
| English | "The tag list parses, and each value decodes." when the outcome is `parsed`; "The tag {tag} breaks {rule} at byte {offset}."; "The tag list breaks {rule} at byte {offset}." | "{name}={value}" |
| Requirement | HDR-006, HDR-007, PAR-001, PAR-002 | PAR-002 |

#### Tag-list and value rules

The tag list comes first, and then each tag that RFC 6376 defines decodes in the order of the field. The first rule that fails gives the keyword. Each keyword is the name of the ABNF rule in RFC 6376, or in RFC 5321 for the parts of an address, except `duplicate`, which names the rule of RFC 6376 §3.2 that "Tags with duplicate names MUST NOT occur within a single tag-list".

| Keyword | Where it fails |
|---|---|
| `tag-list`, `tag-spec`, `tag-name`, `tag-value` | The tag list (RFC 6376 §3.2) |
| `duplicate` | A tag named twice, with `tag` |
| `sig-v-tag`, `sig-l-tag`, `sig-t-tag`, `sig-x-tag` | The digits of `v=`, `l=`, `t=` or `x=` |
| `sig-a-tag-alg` | `a=` |
| `base64string` | `b=` or `bh=`, with its padding (ADR 0066) |
| `sig-c-tag` | `c=` |
| `domain-name` | `d=`, or the domain of `i=` |
| `selector` | `s=` |
| `Dot-string`, `Quoted-string` | The local part of `i=` |
| `sig-i-tag` | The `@` of `i=` |
| `hdr-name`, `sig-h-tag` | A name in `h=` or `z=`, or the colon between names in `h=` |
| `sig-z-tag-copy` | The colon after a name in `z=` |
| `hex-octet`, `dkim-quoted-printable` | A quoted-printable value: `i=`, a copy in `z=`, or the argument of a method in `q=` |
| `sig-q-tag-method` | A method in `q=` |

### `dkim.fields`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of `dkim.signature` |
| Parameters | `check`: keyword, when the outcome is `permfail`, the check that failed: `missing_tag`, `version`, `algorithm`, `canonicalization`, `domain_mismatch`, `from_not_signed`, `time_order` or `name`, as `DkimFieldCheck` names them. For `canonicalization`, also `unrecognized`: data, from the sender, the unrecognized name as written; `start` and `end`: counts, its byte range in the raw field, `end` not included (PAR-002) |
| Outcomes | `passed`, `permfail` |
| Cites | `RFC 6376 §6.1.1`, and `RFC 8301 §3.1` for `algorithm`, `RFC 6376 §3.4` for `canonicalization`, `RFC 6376 §3.5` for `time_order` |
| English | "The field checks pass." when the outcome is `passed`; "The field check {check} fails." |
| Requirement | DKV-002, HDR-007, ADS-013, TIM-003 |

### `dkim.expiration` and `dkim.timestamp`

| Field | `dkim.expiration` | `dkim.timestamp` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 3 of `dkim.signature`, when the field has `x=` | Child 4 of `dkim.signature`, when the field has `t=` |
| Parameters | `x`: number, as written; `time`: count, the verification time in seconds since 1970; `would`: keyword, when the outcome is `skipped`, what the check would have given: `passed` or `permfail` | `t`: number, as written; `time`: count; `would`: keyword, as for `dkim.expiration` |
| Outcomes | `passed`, `permfail`, `skipped` | `passed`, `permfail`, `skipped` |
| Cites | `RFC 6376 §3.5`, `RFC 6376 §6.1.1` | `RFC 6376 §3.5` |
| English | "Time checks are off. The check would have given {would}." when the outcome is `skipped`; "The signature expires at {x}, and the verification time is {time}: {outcome}." | "Time checks are off. The check would have given {would}." when the outcome is `skipped`; "The signature was made at {t}, and the verification time is {time}: {outcome}." |
| Requirement | TIM-001, TIM-002, TIM-004, HDR-013 | TIM-001, TIM-002, TIM-004, HDR-013 |

A `t=` or `x=` of more than 12 digits counts as infinite (HDR-013), and the parameter keeps the digits as written.

### `dkim.key`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 5 of `dkim.signature` |
| Parameters | `selected`: count, the records left after assaytrum dropped those that don't apply, unless the key question failed, the limit stopped the lookup, or the check refused the question; `limit`: keyword, `key_record_count` when more records than the limit are left after the drop for the version ([Key checks](design/dkim.md#key-checks)), or `dns_question_count` when the check refused the key question, which then has no `dns.txt` step ([Limits](design/limits.md)) |
| Outcomes | `found`: at least one record passed its key checks; `no_key`: no record is left, because the name has none or every record was dropped; `tempfail`: the key question failed; `permfail`: more records than `key_record_count` are left after the drop for the version, the check refused the key question past `dns_question_count`, or records are left and every one failed its key checks |
| Cites | `RFC 6376 §3.6.2.2`, `RFC 6376 §6.1.2` |
| English | "The key question failed." when the outcome is `tempfail`; "The selector has more key records than the limit {limit}, without those dropped for their version." when `limit` is `key_record_count`; "The key question reached the limit {limit}."; "The key lookup: {outcome}. Records left: {selected}." |
| Requirement | DKV-005, REC-050, REC-052, SAF-002 |

### `dkim.key_record`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 + j of `dkim.key`, for the j-th record in ascending order of its octets |
| Parameters | `record`: data, from DNS, the record with its strings joined (DNS-006); `flags`: list of keywords, the `t=` flags assaytrum knows, `y` and `s`, in that order; `form`: keyword, `rsa_public_key`, `subject_public_key_info` or `ed25519`, when the key data decodes; `bits`: count, the bits of an RSA modulus; `reason`: keyword, for `dropped`: `version` or `service`, for `permfail`: the check that failed, as `DkimKeyCheck` names it, such as `revoked`, and for `failed`: `body_hash` or `signature`; `limit`: keyword, `rsa_key_bits` when the reason is `key_size` for a modulus over that limit, and `rsa_exponent_bits` when the reason is `exponent_size`; `rule`: keyword, when the record is malformed, the rule it broke, as [Key record rules](#key-record-rules) names it; `offset`: count, with the rule, the byte offset in the record (PAR-001); `identity` and `domain`: data, from the sender, when the reason is `domain_mismatch`, the domain of `i=` and the `d=` domain, as written |
| Outcomes | `verified`, `failed`, `permfail`, `dropped` |
| Cites | `RFC 6376 §3.6.1`, `RFC 6376 §6.1.2`, and `RFC 8301 §3.2` for `key_size`, `RFC 6376 §8.13` for `exponent_size` |
| English | "The key record {record}: {outcome}."; " The reason is {reason}."; " It breaks {rule} at byte {offset}." |
| Requirement | DKV-003, DKV-005, REC-050, REC-051, REC-052, [ADR 0025](../adr/0025-a-dkim-selector-with-several-key-records-passes-if-any-of-them-verifies-the-signature.md), [ADR 0026](../adr/0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md), [ADR 0043](../adr/0043-rsa-public-exponents-have-a-size-limit-in-dkim-and-must-be-65537-in-dkim2.md) |

#### Key record rules

A malformed key record gives the reason `syntax` with the rule that failed. Each keyword is the name of the rule in RFC 6376 §3.2 and §3.6.1, as erratum 5137 corrects them, except `duplicate`, the rule of §3.2 that "Tags with duplicate names MUST NOT occur within a single tag-list".

| Keyword | Where it fails |
|---|---|
| `tag-list`, `tag-spec`, `tag-name`, `tag-value` | The tag list (RFC 6376 §3.2) |
| `duplicate` | A tag named twice |
| `key-v-tag` | A `v=` that isn't the first tag |
| `key-h-tag`, `key-k-tag`, `key-s-tag`, `key-t-tag` | A name in `h=`, `k=`, `s=` or `t=` |
| `key-n-tag` | `n=`, a `qp-section` |
| `key-p-tag` | `p=`, a `base64string`, or a record without `p=` |

Key data that doesn't decode to its form also gives `syntax`, with no rule: the form of RSA key data comes from ASN.1 DER, not from the record's grammar.

### `dkim.header_hash`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 6 of `dkim.signature`, when a key record passed its key checks, or child 3 of `dkim.sign.signature` |
| Parameters | `canonicalization`: keyword, `simple` or `relaxed`; `hash`: hash, the SHA-256 hash of the header hash input |
| Outcomes | none |
| Cites | `RFC 6376 §3.7` |
| English | "The header hash, with {canonicalization} canonicalization: {hash}." |
| Requirement | HCN-001 to HCN-003, HCN-009 |

### `dkim.h_name`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child i of `dkim.header_hash`, for the i-th name in `h=` |
| Parameters | `name`: data, the name as written in `h=`, from the sender in verification and from the caller in signing; `instance`: count, when a field was selected, its place among the fields of that name, counted from the bottom of the header section; `field`: data, from the sender, the selected field in canonical form |
| Outcomes | `selected`, `none`, `own_field` |
| Cites | `RFC 6376 §5.4`, and `RFC 6376 §3.5` for `none` |
| English | "{name} selects {field}." when the outcome is `selected`; "{name} has no field left, so it adds nothing." when the outcome is `none`; "{name} selects the signature's own field." |
| Requirement | DKV-011, HCN-004, HCN-009, [ADR 0028](../adr/0028-dkim-h-selection-counts-the-signatures-own-dkim-signature-field.md) |

### `dkim.signature_field`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child m + 1 of `dkim.header_hash`, where `h=` has m names |
| Parameters | `field`: data, the DKIM-Signature field in canonical form, with the `b=` value and the white space around it deleted, from the sender in verification and from the caller in signing |
| Outcomes | none |
| Cites | `RFC 6376 §3.7` |
| English | "The signature field as hashed: {field}" |
| Requirement | HCN-003, HCN-009 |

### `dkim.body_hash`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 7 of `dkim.signature`, when a key record passed its key checks |
| Parameters | `canonicalization`: keyword, `simple` or `relaxed`; `computed`: hash; `stated`: data, from the sender, `bh=` as written; `octets`: count, the canonical octets hashed; `l`: number, `l=` as written, when the field has one; `unsigned`: count, the canonical octets after the `l=` cut, when the field has `l=` |
| Outcomes | `match`, `mismatch` |
| Cites | `RFC 6376 §3.4.3`, `RFC 6376 §3.4.4`, `RFC 6376 §6.1.3` |
| English | "The body hash, with {canonicalization} canonicalization over {octets} octets: {outcome}." |
| Requirement | DKV-001, DKV-006, TRC-010 |

### `dkim.l_exceeds`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 7 of `dkim.body_hash` |
| Parameters | `l`: number, `l=` as written; `octets`: count, the canonical body's length; `excess`: count, how many octets `l=` exceeds it by, left out when `l=` is too large to hold (HDR-013) |
| Outcomes | none |
| Cites | `RFC 6376 §3.5` |
| English | "l= goes past the end of the canonical body, which RFC 6376 §3.5 forbids signers to do."; " Octets past the end: {excess}." |
| Requirement | DKV-008, [ADR 0009](../adr/0009-a-dkim-l-tag-larger-than-the-body-gets-no-special-rule.md) |

### `dkim.verification`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 8 of `dkim.signature`, when the body hash matched |
| Parameters | `key`: position, the `dkim.key_record` that verified the signature, or the one whose reason the signature takes |
| Outcomes | `verified`, `failed` |
| Cites | `RFC 6376 §6.1.3` |
| English | "The signature over the header hash: {outcome}." |
| Requirement | DKV-001, REC-052 |

### `dkim.header_changed`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dkim.verification`, when the body hash matched and the signature failed |
| Parameters | none |
| Outcomes | none |
| Cites | `RFC 6376 §6.1.3` |
| English | "The body hash matches, but the signature over the header hash failed: a signed header field, the DKIM-Signature field or the key changed after signing. DKIM keeps nothing that tells which field changed." |
| Requirement | DKV-012 |

### DKIM cautions

A caution never changes the result (TRC-003). The first three fire only on a signature that passes.

| Code | Position | Parameters | Cites | English | Requirement |
|---|---|---|---|---|---|
| `dkim.caution.short_key` | Child 4 of `dkim.verification` | `bits`: count | `RFC 8301 §3.2` | "The signature passed with a {bits}-bit RSA key." | DKV-010 |
| `dkim.caution.l_tag` | Child 8 of `dkim.body_hash` | `unsigned`: count | `RFC 6376 §8.2` | "The signature passed with l=, so content added after the signed octets leaves it valid. Octets left unsigned: {unsigned}." | DKV-010 |
| `dkim.caution.from_not_oversigned` | Child m + 2 of `dkim.header_hash` | none | `RFC 6376 §5.4`, `RFC 6376 §8.15` | "h= names From no more times than the message has From fields, so a From field added later leaves the signature valid." | DKV-010 |
| `dkim.caution.several_key_records` | Child 2 + r of `dkim.key`, when more than one record is left after the drops | `records`: count, the records left | `RFC 6376 §3.6.2.2`, `draft-ietf-dkim-dkim2-dns-04 §3` | "The selector has {records} key records." | REC-052 |
| `dkim.caution.own_field` | Child 1 of `dkim.h_name` | none | `RFC 6376 §3.5`, `RFC 6376 §3.7`, `RFC 6376 §5.4` | "The signer broke the MUST NOT of RFC 6376, unless a DKIM-Signature field below this one was removed or moved after signing." | HCN-004 |

Each caution has the kind `caution` and no outcomes.

## DKIM2 verification

The steps of DKIM2 verification (draft-12 §14), as [DKIM2](design/dkim2.md) describes them. The scenarios in the DKIM2 section of [trace.md](../testing/trace.md), STEP-186 to STEP-196 among them, check them.

### The DKIM2 tree

`dkim2.verify` holds one step for each verifier action of draft-12 §14.2 to §14.8, in the order of the sections, with the key questions of §14.5 under the signatures of §14.6, then `dkim2.result` for the output state of §14.1. Each has a fixed number, and a step that didn't happen leaves its number unused.

```mermaid
flowchart TD
    verify["dkim2.verify"] --> fields["1: dkim2.fields"]
    fields --> field["k: dkim2.field for the k-th DKIM2 field"]
    field --> tag["t: dkim2.tag for the t-th tag"]
    fields --> order["K + n: dkim2.caution.field_order for the n-th kind out of order"]
    verify --> times["2: dkim2.timestamps"]
    times --> time["k: dkim2.timestamp for the k-th lowest i="]
    verify --> custody["3: dkim2.custody"]
    custody --> envelope["1: dkim2.envelope"]
    custody --> match["1 + k: dkim2.domain_match"]
    custody --> step["1 + n + k: dkim2.link"]
    verify --> sigs["4: dkim2.signatures"]
    sigs --> sig["k: dkim2.signature for the k-th lowest i="]
    sig --> sigset["s: dkim2.sig_set for the s-th sig-set of s="]
    sigset --> key["1: dkim2.key"]
    key --> txt["1: dns.txt"]
    key --> keyrec["1 + j: dkim2.key_record for the j-th record"]
    verify --> hashes["5: dkim2.hashes"]
    hashes --> instance["k: dkim2.instance for m=k"]
    instance --> headerhash["1: dkim2.header_hash"]
    headerhash --> taken["t: dkim2.taken_field for the t-th field taken"]
    headerhash --> leftout["T + j: dkim2.left_out_line for the j-th line left out"]
    leftout --> notfield["1: dkim2.caution.not_a_field"]
    instance --> bodyhash["2: dkim2.body_hash"]
    bodyhash --> bodysteps["1 to 6: the body.* steps, under the highest m="]
    instance --> hashset["2 + s: dkim2.hash_set for the s-th hash-set of h="]
    instance --> recipe["2 + S + r: dkim2.recipe for the r-th recipe, after the S hash-sets"]
    recipe --> recipestep["j: dkim2.recipe_step for the j-th step"]
    recipestep --> note["n: dkim2.raw_line or dkim2.added_line_ending for the n-th note of a c step"]
    verify --> from["6: dkim2.from"]
    from --> fromversion["k: dkim2.from_version for version k"]
    fromversion --> policy["1: dkim2.policy, with match subdomain"]
    policy --> policytxt["1: dns.txt"]
    policy --> policyrec["1 + j: dkim2.policy_record for the j-th record"]
    verify --> result["7: dkim2.result"]
    result --> nullrecipe["k: dkim2.null_recipe for the k-th null body recipe"]
```

| Parent | Child number | Step |
|---|---|---|
| `dkim2.verify` | 1 | `dkim2.fields`, the checks of draft-12 §14.2, when the header section has a DKIM2 field |
| `dkim2.verify` | 2 | `dkim2.timestamps`, the checks of §14.3 |
| `dkim2.verify` | 3 | `dkim2.custody`, the chain of custody of §14.4 |
| `dkim2.verify` | 4 | `dkim2.signatures`, the signatures of §14.6, each sig-set with its key question of §14.5 |
| `dkim2.verify` | 5 | `dkim2.hashes`, the hashes of §14.7, each Message-Instance with its recipes |
| `dkim2.verify` | 6 | `dkim2.from`, the From check of §14.8, each version with its policy question |
| `dkim2.verify` | 7 | `dkim2.result`, the output state of §14.1 |
| `dkim2.fields` | k | `dkim2.field` for the k-th DKIM2 field, Message-Instance or DKIM2-Signature, counted from the top of the header section |
| `dkim2.fields` | K + n | `dkim2.caution.field_order` for the n-th kind of field that is out of order, Message-Instance before DKIM2-Signature, where K is the count of DKIM2 fields |
| `dkim2.field` | t | `dkim2.tag` for the t-th tag, in the order of the field |
| `dkim2.timestamps` | k | `dkim2.timestamp` for the DKIM2-Signature field with the k-th lowest `i=` |
| `dkim2.custody` | 1 | `dkim2.envelope`, the envelope against the highest signature |
| `dkim2.custody` | 1 + k | `dkim2.domain_match` for the signature with the k-th lowest `i=` |
| `dkim2.custody` | 1 + n + k | `dkim2.link` for the signature with the (k + 1)-th lowest `i=`, where n is the number of signatures |
| `dkim2.envelope` | 1 | `dkim2.hint.quoted_local_part`, when a path that failed differs from the recorded one only in quoting |
| `dkim2.signatures` | k | `dkim2.signature` for the DKIM2-Signature field with the k-th lowest `i=` |
| `dkim2.signature` | s | `dkim2.sig_set` for the s-th sig-set of `s=`, in the order of the field |
| `dkim2.sig_set` | 1 | `dkim2.key`, the key of the set's selector, when its sig-name names an algorithm |
| `dkim2.key` | 1 | `dns.txt`, the key question |
| `dkim2.key` | 1 + j | `dkim2.key_record` for the j-th TXT record, counted in ascending order of the record's octets, so the order of the answer changes no position |
| `dkim2.hashes` | k | `dkim2.instance` for the Message-Instance field with `m=k`, which §14.2 makes the field with the k-th lowest `m=` |
| `dkim2.instance` | 1 | `dkim2.header_hash`, the header hash of the instance's version, when the version was built |
| `dkim2.instance` | 2 | `dkim2.body_hash`, the body hash of the instance's version, when the version was built |
| `dkim2.instance` | 2 + s | `dkim2.hash_set` for the s-th hash-set of `h=`, in the order of the field, when the instance's version was built |
| `dkim2.instance` | 2 + S + r | `dkim2.recipe` for the r-th recipe of `r=`, the header recipes in the order of `h` and then the body recipe, where S is the count of hash-sets of `h=`, when the instance's version was built and `m=` is 2 or more |
| `dkim2.header_hash` | t | `dkim2.taken_field` for the t-th field that the hash took, in the order it took them |
| `dkim2.header_hash` | T + j | `dkim2.left_out_line` for the j-th line of the header section that the hash left out, counted from the top, where T is the count of fields taken |
| `dkim2.left_out_line` | 1 | `dkim2.caution.not_a_field`, when the line isn't a header field |
| `dkim2.body_hash` | 1 to 6 | The steps of [Body](#body), under the instance with the highest `m=` only |
| `dkim2.recipe` | j | `dkim2.recipe_step` for the j-th step, in the order of the recipe |
| `dkim2.recipe_step` | n | `dkim2.raw_line` or `dkim2.added_line_ending` for the n-th note of a `c` step of the body recipe, in the order of the lines they name |
| `dkim2.from` | k | `dkim2.from_version` for version k, the message that the Message-Instance field with `m=k` describes |
| `dkim2.from_version` | 1 | `dkim2.policy`, the Domain Policy Record of the From domain, when `d=` matches the From domain as its subdomain |
| `dkim2.policy` | 1 | `dns.txt`, the policy question, when one went out and the check didn't refuse it |
| `dkim2.policy` | 1 + j | `dkim2.policy_record` for the j-th TXT record, counted in ascending order of the record's octets, so the order of the answer changes no position |
| `dkim2.result` | k | `dkim2.null_recipe` for the null body recipe with the k-th lowest `m=`, when the result names its null body recipes |

`dkim2.result` holds the state of the message, and the step that decided it carries its own outcome and `draft_text`.

### `dkim2.verify`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | `[4]` |
| Parameters | `instances`: count, when the outcome is `checked`, the Message-Instance fields in the header section; `signatures`: count, when the outcome is `checked`, the DKIM2-Signature fields in the header section; `limit`: keyword, when the outcome is `permerror`, the `HeaderLimit` that stopped DKIM2: `header_field_count`, `header_field_size` or `header_section_size` |
| Outcomes | `checked`, `permerror` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14` |
| English | "DKIM2 verification. Message-Instance fields: {instances}, DKIM2-Signature fields: {signatures}." when the outcome is `checked`; "A header limit ({limit}) stopped DKIM2 before any field." |
| Requirement | DK2-003, DK2-013, SAF-002 |

The step is on the decided path. The counts take in every field of each kind, also past `message_instance_count` or `dkim2_signature_count`, which `dkim2.fields` reports. A message with no DKIM2 field gives `checked` with both counts 0. After a header limit, `dkim2.result` is the only other step.

### `dkim2.fields`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dkim2.verify` or of `dkim2.sign`, when the header section has a DKIM2 field |
| Parameters | When the outcome is `permerror`, one of: `field`: count, the child number of the `dkim2.field` that failed its own checks and decided; `rule`: keyword, for fields that each passed their own checks and break a rule together: `instance_missing`, `instance_duplicated`, `signature_missing`, `signature_duplicated` or `not_signed`, then `number`: number, the `m=` or `i=` that the rule names, and `draft_text`: data, from the sender, the string of draft-12 §14.2; `limit`: keyword, `message_instance_count` or `dkim2_signature_count`, for more fields of a kind than the limit allows, which leaves every field unread, or `dkim2_sig_set_count`, for more signatures in the DKIM2-Signature fields together than it allows (SAF-002) |
| Outcomes | `valid`, `permerror` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14.2`, and `draft-ietf-dkim-dkim2-spec-12 §9.1`, `draft-ietf-dkim-dkim2-spec-12 §10.1` and `draft-ietf-dkim-dkim2-spec-12 §10.2` for a numbering rule |
| English | "The DKIM2 fields are valid." when the outcome is `valid`; "DKIM2 field {field} is invalid."; "The DKIM2 fields break {rule} at {number}."; "The DKIM2 fields go over {limit}." |
| Requirement | DK2-003, DK2-007, DK2-013, SAF-002 |

The fields of each kind are counted first. Within the limits, each field is read on its own and gets its own `dkim2.field`, whichever field decides. A Message-Instance field that fails decides before a DKIM2-Signature field, and a field nearer the top of the header section before one below it, as the checks run. The rules that the fields break together come after, in the order of the list above.

### `dkim2.field` and `dkim2.tag`

| Field | `dkim2.field` | `dkim2.tag` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child k of `dkim2.fields`, for the k-th DKIM2 field | A child of `dkim2.field`, one for each tag, in the order of the field, when the tag list parses |
| Parameters | `kind`: keyword, `message_instance` or `signature`; `number`: number, `m=` of a Message-Instance field or `i=` of a DKIM2-Signature field as written, when the tag list parses and the value is `1*DIGIT`. When the outcome is `permerror`: `rule`: keyword, as [DKIM2 field rules](#dkim2-field-rules) names it, or `limit`: keyword, the limit that the field went over: `recipe_size`, `recipe_depth` or `recipe_step_count` for a Message-Instance field, `rt_entry_count` or `address_size` for a DKIM2-Signature field (SAF-002); `tag`: data, from the sender, the name of the tag whose value broke its rule or went over the limit, of a tag named twice, of a tag name with an uppercase letter, or of the tag that `unexpected_tag` or `exploded_first` names; `missing`: keyword, for `missing_tag`, the name of the required tag that the field lacks; `offset`: count, the byte offset in the raw field of the octet that broke the rule, of the name where it occurs again, or of the name with an uppercase letter, when the rule has a place in the field as written. Once `r=`, `mf=` or `rt=` decodes, a fault in what it decodes to has no such place, so the step has no `offset`, and the `dkim2.tag` of the tag gives the range of the value. `unexpected_tag` and `exploded_first` have no `offset` either: they name a tag as a whole, and its `dkim2.tag` gives its place; `json_offset`: count, the byte offset in the JSON that `r=` decodes to, where it breaks RFC 8259, where a value other than an object starts, or where an array or object opens deeper than `recipe_depth`; `step`: data, from the sender, the recipe step that broke its rule, as compact JSON; `path`: data, from the sender, the path that a base64string of `mf=` or `rt=` decodes to, when it breaks a rule of RFC 5321; `path_offset`: count, the byte offset in `path` where it breaks the rule. Then `draft_text`: data, from the sender, the string of draft-12 §14.2, when the field has `number` to name it by ([ADR 0080](../adr/0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)) | `name`: data, from the sender; `value`: data, from the sender, as written; `start` and `end`: counts, the byte range of the value in the raw field, `end` not included (PAR-002) |
| Outcomes | `valid`, `permerror` | none |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §8`, `draft-ietf-dkim-dkim2-spec-12 §14.2`, and `draft-ietf-dkim-dkim2-spec-12 §9` for a Message-Instance field or `draft-ietf-dkim-dkim2-spec-12 §10` for a DKIM2-Signature field, and, for a fault in `r=`, `draft-ietf-dkim-dkim2-spec-12 §9.2`, then `draft-ietf-dkim-dkim2-spec-12 §5` when the recipes break their schema or the rules of §5.1 and §5.2, `draft-ietf-dkim-dkim2-spec-12 §12.5` for `exploded_first`, and `RFC 5321 §4.1.2` for a path that breaks a rule of RFC 5321 | none |
| English | "The {kind} field {number}: {outcome}."; "The {kind} field: {outcome}."; " It lacks the tag {missing}."; " It breaks {rule}."; " It goes over {limit}."; " The tag is {tag}."; " The place is byte {offset}."; " The place is byte {json_offset} of the JSON in r=."; " The place is byte {path_offset} of the path." | "{name}={value}" |
| Requirement | ADS-001, DK2-003, DK2-007, DK2-013, HDR-006, PAR-001, PAR-002, SAF-002 | PAR-002 |

#### DKIM2 field rules

The tag list comes first, then the tag names, then each tag that draft-12 defines decodes in the order of the field, and then the required tags are checked. A DKIM2-Signature field then checks `nd=` against `mf=` and `rt=`, and then the exploded flag. The first rule that fails gives the keyword. A keyword is the name of the ABNF rule in draft-12, in RFC 8259 for the JSON that `r=` decodes to, or in RFC 5321 for a path that `mf=` or `rt=` decodes to, except the keywords in snake case, which name a rule that the draft states in prose.

| Keyword | Where it fails |
|---|---|
| `tag-list`, `tag-spec`, `tag-name`, `tag-value` | The tag list (draft-12 §8) |
| `duplicate` | A tag named twice, with `tag` (draft-12 §8) |
| `uppercase_name` | A tag name with an uppercase letter, with `tag` ([ADR 0079](../adr/0079-a-tag-name-with-an-uppercase-letter-makes-a-dkim2-header-field-a-syntax-error.md)) |
| `mi-m-tag` | The digits of `m=` in a Message-Instance field |
| `hash-name` | An algorithm name in `h=` |
| `hash-set` | The colon after an algorithm name or a header hash in `h=` |
| `hash-any` | A hash set in `h=` that neither `,`, `\|` nor the end of the value follows |
| `base64string` | A hash in `h=`, a signature in `s=`, a path in `mf=` or `rt=`, or the value of `r=`, with its padding ([ADR 0066](../adr/0066-base64-values-decode-only-in-their-canonical-form.md)) |
| `duplicate_algorithm` | An algorithm in `h=` that an earlier hash set names (draft-12 §9.3) |
| `JSON-text` | The JSON that `r=` decodes to breaks RFC 8259, with `json_offset` |
| `object` | That JSON is a value other than an object (draft-12 §9.2), with `json_offset` |
| `no_recipe` | The object holds neither `h` nor `b` (draft-12 §5) |
| `header_recipes` | `h` isn't an object with at least one member, each an array of steps (draft-12 §5) |
| `body_recipe` | `b` is neither an array of steps nor `null` (draft-12 §5) |
| `uppercase_key` | A key outside a step holds an uppercase letter ([ADR 0079](../adr/0079-a-tag-name-with-an-uppercase-letter-makes-a-dkim2-header-field-a-syntax-error.md)) |
| `field_name` | A key of `h` isn't a header field name (draft-12 §5.1, RFC 5322 §3.6.8) |
| `unsigned_field` | `h` names a field that draft-12 §4 or §6.2 leaves unsigned (draft-12 §5.1) |
| `recipe_step` | A step breaks the schema of draft-12 §5 or the rules of §5.1 and §5.2, with `step` |
| `sig-i-tag`, `sig-m-tag`, `sig-t-tag` | The digits of `i=`, `m=` or `t=` in a DKIM2-Signature field (draft-12 §10.1, §10.2, §10.4) |
| `Domain` | `d=` or `nd=` (draft-12 §10.7, §10.8), or the domain of a path that `mf=` or `rt=` decodes to, with `path` and `path_offset`, or of a MAIL FROM or RCPT TO, as `path_rule` of `dkim2.envelope` |
| `sig-name` | A signature algorithm name in `s=` |
| `selector` | A selector in `s=`, by the Domain rule of RFC 5321 §4.1.2 |
| `sig-set` | The colon after a selector or a signature algorithm name in `s=` |
| `sig-any` | A sig-set in `s=` that neither `,`, `\|` nor the end of the value follows |
| `duplicate_selector` | A selector in `s=` that an earlier sig-set names (draft-12 §10.9) |
| `nonce-value` | `n=`, with more than 64 octets or an octet outside the rule (draft-12 §10.3) |
| `sig-f-tag-data` | A place in `f=` where a flag must start |
| `sig-f-tag` | A flag in `f=` that neither `,` nor the end of the value follows |
| `Path`, `Mailbox`, `Dot-string`, `Quoted-string`, `address-literal`, `Snum`, `IPv4-address-literal`, `IPv6-hex`, `IPv6-addr` | A path that `mf=` or `rt=` decodes to (RFC 5321 §4.1.2, §4.1.3), with `path` and `path_offset`, or a MAIL FROM or RCPT TO, as `path_rule` of `dkim2.envelope` |
| `missing_tag` | A tag that the field requires, with `missing`: `m` or `h` for a Message-Instance field (draft-12 §9); `i`, `m`, `t`, `d` or `s`, or `mf` or `rt` in a field without `nd=`, for a DKIM2-Signature field (draft-12 §10) |
| `unexpected_tag` | `nd=` with `mf=` or `rt=`, which it excludes, with `tag` `mf` if the field has it, else `rt` (draft-12 §10.7) |
| `exploded_first` | The exploded flag in `f=` of the field with `i=1`, with `tag` `f` (draft-12 §12.5) |

### `dkim2.timestamps` and `dkim2.timestamp`

| Field | `dkim2.timestamps` | `dkim2.timestamp` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 2 of `dkim2.verify`, when the DKIM2 fields are valid | Child k of `dkim2.timestamps`, for the DKIM2-Signature field with the k-th lowest `i=` |
| Parameters | `time`: count, the verification time in seconds since 1970; `signature`: count, when the outcome is `fail`, the child number of the `dkim2.timestamp` that decided: the lowest `i=` that failed | `number`: number, `i=` as written; `t`: number, `t=` as written; `stale`: keyword, when the check finds `t=` out of bounds: `expired` for more than 14 days before the verification time, `future` for more than one day after it; `draft_text`: data, from the sender, the string of draft-12 §14.3, when the outcome is `fail`; `would`: keyword, when the outcome is `skipped`, what the check would have given: `passed` or `fail` |
| Outcomes | `passed`, `fail`, and `skipped` when time checks are off | `passed`, `fail`, `skipped` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14.3` | `draft-ietf-dkim-dkim2-spec-12 §14.3` |
| English | "The DKIM2 timestamps at the verification time {time}: {outcome}."; " Child {signature} decided."; " Time checks are off." when the outcome is `skipped` | "Time checks are off. The check would have given {would}." when the outcome is `skipped`; "The DKIM2-Signature field {number} was made at {t}: {outcome}."; " It is {stale}." |
| Requirement | TIM-001, TIM-002, TIM-004, DK2-013 | TIM-002, TIM-004, HDR-013, DK2-013 |

Every DKIM2-Signature field gets its `dkim2.timestamp`, whichever one decides. A `t=` too large for 64 bits counts as `future` (HDR-013), and the parameter keeps the digits as written.

### `dkim2.custody`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 3 of `dkim2.verify`, when the timestamps pass or time checks are off, or child 2 of `dkim2.sign`, when nothing before it stopped signing |
| Parameters | `check`: count, when the outcome is `awaiting` or `fail`, the child number of the step that decided: the `dkim2.envelope` that awaits, or the check that broke a rule |
| Outcomes | `holds`; `awaiting`, when the `nd=` of the highest signature names a domain that the verifying caller signs as, and no other check of the chain breaks a rule; `fail` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14.4` |
| English | "The chain of custody: {outcome}."; " Child {check} decided." |
| Requirement | DK2-013, [ADR 0085](../adr/0085-the-dkim2-chain-of-custody-follows-the-order-of-section-14-4-and-an-nd-in-the-highest-signature-awaits-a-caller-that-signs-as-it.md), [ADR 0086](../adr/0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md) |

The children follow the order in which the checks run, and stop at the first check that breaks a rule, since no check runs after it. Child 1 is `dkim2.envelope`. Child 1 + k is the `dkim2.domain_match` of the signature with the k-th lowest `i=`, and child 1 + n + k the `dkim2.link` of the signature with the (k + 1)-th lowest `i=`, where n is the number of signatures.

A `fail` decides the result, since no check of draft-12 §14 runs after it. After `awaiting`, the checks that follow the chain of custody still run, and `awaiting` decides the result only when all of them pass: the signatures, the hashes and the From check ([ADR 0086](../adr/0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md)).

### `dkim2.envelope`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dkim2.custody` in a verification |
| Parameters | `number`: number, `i=` of the highest signature as written; `next`: data, from the sender, its `nd=` as written, when it has one. When the outcome is `fail`: `rule`: keyword, `mail_from`, `rcpt_to` or `unexpected_next`; `index`: count, for `rcpt_to`, the RCPT TO that matches no path, counted from 1 in the order the verifying caller gave them; `sent`: data, from the sender, for `mail_from` and `rcpt_to`, that MAIL FROM or RCPT TO whole, as the verifying caller gave it; when `sent` doesn't parse as a path ([ADR 0102](../adr/0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md)): `path_rule`: keyword, the rule of RFC 5321 that it broke, as [DKIM2 field rules](#dkim2-field-rules) names it, or `limit`: keyword, `address_size`, when it is longer than that limit (SAF-002); `path_offset`: count, the byte of `sent` where the rule failed, from 0, or for `limit` the first byte past it; `draft_text`: data, from the sender, the string of draft-12 §14.4, which shows `sent` as the result does: its first `address_size` octets, with each octet below U+0020 as U+FFFD |
| Outcomes | `matched`; `awaiting`, when `nd=` names a domain that the verifying caller signs as, and the envelope isn't compared; `fail` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §12.2`, `draft-ietf-dkim-dkim2-spec-12 §14.4`, and `draft-ietf-dkim-dkim2-spec-12 §12.3` when the signature has `nd=`, or `RFC 5321 §4.1.2` when the step has `path_rule` |
| English | "The envelope against the DKIM2-Signature field {number}: {outcome}."; " It breaks {rule}."; " The value doesn't parse ({path_rule} at byte {path_offset})."; " The value goes over {limit}." |
| Requirement | ADS-024, DK2-013, [ADR 0085](../adr/0085-the-dkim2-chain-of-custody-follows-the-order-of-section-14-4-and-an-nd-in-the-highest-signature-awaits-a-caller-that-signs-as-it.md), [ADR 0086](../adr/0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md), [ADR 0102](../adr/0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md) |

### `dkim2.domain_match`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 + k of `dkim2.custody`, for the signature with the k-th lowest `i=` |
| Parameters | `number`: number, `i=` as written; `mail_from`: data, from the sender, the path that `mf=` decodes to, when it isn't `<>`; `domain`: data, from the sender, `d=` as written, when the step compared it. Both are from the caller in the new signature of a signing; `draft_text`: data, from the sender, the string of draft-12 §14.4, when the outcome is `fail` |
| Outcomes | `matched`; `skipped`, for `mf=<>` or `nd=`, which leave no domain to compare; `fail` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §7.1`, `draft-ietf-dkim-dkim2-spec-12 §7.2`, `draft-ietf-dkim-dkim2-spec-12 §14.4` |
| English | "The DKIM2-Signature field {number} has no domain in mf= to compare." when the outcome is `skipped`; "The domain of {mail_from} against d={domain} of the DKIM2-Signature field {number}: {outcome}." |
| Requirement | DK2-013 |

### `dkim2.link`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 + n + k of `dkim2.custody`, for the signature with the (k + 1)-th lowest `i=` against the one below it, where n is the number of signatures |
| Parameters | `number`: number, `i=` as written; `below`: number, `i=` of the signature below as written; `compared`: keyword, `mail_from` for the domain of `mf=` against the `rt=` addresses below, `domain` for `d=` against the `rt=` addresses below, when `mf=` is `<>` or the signature has `nd=`, or `next` for `d=` against the `nd=` below; `draft_text`: data, from the sender, the string of draft-12 §14.4, when the outcome is `fail` |
| Outcomes | `matched`, `fail` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §7.1`, `draft-ietf-dkim-dkim2-spec-12 §14.4`, and `draft-ietf-dkim-dkim2-spec-12 §12.3` for `next` |
| English | "The DKIM2-Signature field {number} against field {below} by {compared}: {outcome}." |
| Requirement | DK2-013, [ADR 0085](../adr/0085-the-dkim2-chain-of-custody-follows-the-order-of-section-14-4-and-an-nd-in-the-highest-signature-awaits-a-caller-that-signs-as-it.md) |

### `dkim2.signatures` and `dkim2.signature`

| Field | `dkim2.signatures` | `dkim2.signature` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 4 of `dkim2.verify`, when the chain of custody holds or awaits the caller's signature ([ADR 0086](../adr/0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md)) | Child k of `dkim2.signatures`, for the DKIM2-Signature field with `i=k`, which §14.2 makes the field with the k-th lowest `i=` |
| Parameters | `signature`: count, when the outcome isn't `passed`, the child number of the `dkim2.signature` that decided: the lowest `i=` whose result is the combined one ([ADR 0095](../adr/0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md)) | `number`: number, `i=` as written. When the outcome isn't `passed`: `set`: count, the child number of the `dkim2.sig_set` that the result names, which a FAIL with several groups doesn't have; `draft_text`: data, from the sender, the string of draft-12 §14.6 or §14.5 that [ADR 0090](../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) picks, which a limit doesn't have |
| Outcomes | `passed`, `fail`, `temperror`, `permerror` | `passed`, `fail`, `temperror`, `permerror` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §13`, `draft-ietf-dkim-dkim2-spec-12 §14.6` | `draft-ietf-dkim-dkim2-spec-12 §14.6` |
| English | "The DKIM2 signatures: {outcome}."; " Child {signature} decided." | "The DKIM2-Signature field {number}: {outcome}."; " Child {set} decided." |
| Requirement | DK2-010, DK2-013, [ADR 0095](../adr/0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md) | DK2-009, DK2-010, DK2-013, [ADR 0090](../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) |

Every DKIM2-Signature field gets its `dkim2.signature`, whichever one decides. The signatures combine as `sig-all`: FAIL when one fails, TEMPERROR when every one that doesn't pass is TEMPERROR, and PERMERROR otherwise.

### `dkim2.sig_set`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child s of `dkim2.signature`, for the s-th sig-set of `s=`, in the order of the field |
| Parameters | `group`: count, the `sig-any` group that holds the set, counted from 1 in the order of `s=`; `selector`: data, from the sender; `algorithm`: data, from the sender, the sig-name as written. When the set's own check gives `permerror`: `problem`: keyword, `unknown_algorithm` for a sig-name that names no algorithm of draft-12 §3, `too_short` for an RSA modulus of fewer than 1,024 bits, or `key_type` or `malformed`, as [DKIM2 key problems](#dkim2-key-problems) names them, for a key that was found but can't check the signature; or `limit`: keyword, `rsa_key_bits`, for an RSA modulus over that limit (SAF-002); `bits`: count, the bits of the RSA modulus, with `too_short` and with `limit`. Then `draft_text`: data, from the sender, the string of draft-12 §14.6 or §14.5 for the set's own result, when the outcome is `fail` or the step has `problem` |
| Outcomes | `passed`, `fail`, `temperror`, `permerror`: the intermediate result of draft-12 §14.6 |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14.6`, and `draft-ietf-dkim-dkim2-spec-12 §3.2` for `too_short` |
| English | "The sig-set {selector} with {algorithm}, in group {group}: {outcome}."; " The problem is {problem}."; " The RSA key of {bits} bits goes over {limit}." |
| Requirement | DK2-009, DK2-010, SAF-002, [ADR 0090](../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) |

A key that couldn't be had gives `temperror` or `permerror` with no `problem`: the `dkim2.key` child says why and carries the string of draft-12 §14.5. The set that the signature's result names decides, as [ADR 0090](../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) picks it. When every group fails, the set that names each group's own result decides: the first set that fails in a group that fails, and the first set with PERMERROR in a group whose result is PERMERROR.

### `dkim2.key`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dkim2.sig_set`, when the set's sig-name names an algorithm of draft-12 §3 |
| Parameters | When the outcome isn't `found`: `problem`: keyword, as [DKIM2 key problems](#dkim2-key-problems) names it, when the key name or the records give no key; `limit`: keyword, `dns_question_count`, when the check refused the key question, which then has no `dns.txt` step (SAF-002); `draft_text`: data, from the sender, the string of draft-12 §14.5, which a refused question doesn't have |
| Outcomes | `found`; `temperror`, when the key question failed or its answer went over `answer_size`, as its `dns.txt` shows; `permerror` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14.5`, `draft-ietf-dkim-dkim2-dns-04 §3` |
| English | "The key of the selector: {outcome}."; " The problem is {problem}."; " The key question reached the limit {limit}." |
| Requirement | DK2-011, REC-053, SAF-002, [ADR 0089](../adr/0089-a-dkim2-key-name-with-no-lookup-form-asks-no-question-and-its-key-does-not-exist.md) |

A key name with no lookup form asks no question, so the step has no `dns.txt` and no `dkim2.key_record` ([ADR 0089](../adr/0089-a-dkim2-key-name-with-no-lookup-form-asks-no-question-and-its-key-does-not-exist.md)). Two sets with the same key name share one question, and each shows its answer.

#### DKIM2 key problems

Each keyword names the row of [DKIM2 key records](design/dkim2.md#dkim2-key-records) that gave no key, with the end of its string of draft-12 §14.5.

| Keyword | Fault | String |
|---|---|---|
| `no_lookup_form` | The key name has no lookup form within ADS-004 | `does not exist` |
| `missing` | The name doesn't exist or has no TXT records, or every record was dropped | `does not exist` |
| `multiple` | More than one record is left | `has multiple records` |
| `syntax` | The record left breaks a rule of its tags | `has a syntax error` |
| `revoked` | The record left has an empty `p=` | `has been revoked` |
| `key_type` | Its `k=` doesn't fit the signature's algorithm | `algorithm mismatch` |
| `exponent` | Its RSA key has a public exponent other than 65537 ([ADR 0043](../adr/0043-rsa-public-exponents-have-a-size-limit-in-dkim-and-must-be-65537-in-dkim2.md)) | `algorithm mismatch` |
| `malformed` | Its key data has the wrong form or size, or values that no key of its type has | `is malformed` |

### `dkim2.key_record`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 + j of `dkim2.key`, for the j-th TXT record in ascending order of its octets |
| Parameters | `record`: data, from DNS, the record with its strings joined (DNS-006); `problem`: keyword, when the outcome is `permerror`, as [DKIM2 key problems](#dkim2-key-problems) names it: `syntax`, `revoked`, `key_type`, `exponent` or `malformed`; `rule`: keyword, for `syntax`, the rule that the record broke: a keyword of [DKIM2 field rules](#dkim2-field-rules) for the tag list or a tag named twice, or `key-v-tag`, `key-k-tag` or `key-p-tag` of dns-04 §4; `offset`: count, with the rule, the byte offset in the record (PAR-001) |
| Outcomes | `dropped`, when its first tag is `v=` with another value than `DKIM1`; `multiple`, one of more than one record left, none of which is read; `passed`, the one record left, whose key fits the signature's algorithm; `permerror`, the one record left, with a problem |
| Cites | `draft-ietf-dkim-dkim2-dns-04 §3`, `draft-ietf-dkim-dkim2-dns-04 §4`, `draft-ietf-dkim-dkim2-spec-12 §14.5`, and `draft-ietf-dkim-dkim2-spec-12 §3.2` for `exponent` |
| English | "The key record {record}: {outcome}."; " The problem is {problem}."; " It breaks {rule} at byte {offset}." |
| Requirement | REC-053, DNS-006, [ADR 0043](../adr/0043-rsa-public-exponents-have-a-size-limit-in-dkim-and-must-be-65537-in-dkim2.md) |

When no key comes out, the steps that explain why decide: the `dkim2.key_record` that was left with a problem, each one when more than one was left, and each drop when every record was dropped.

### `dkim2.hashes` and `dkim2.instance`

| Field | `dkim2.hashes` | `dkim2.instance` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 5 of `dkim2.verify`, when the check compared the hashes, which run while the body arrives | Child k of `dkim2.hashes`, for the Message-Instance field with `m=k`, which §14.2 makes the field with the k-th lowest `m=`, or child 4 of `dkim2.sign`, for the field with the highest `m=`, once the message to sign has ended |
| Parameters | `instance`: count, when the outcome isn't `passed`, the child number of the `dkim2.instance` that decided: the highest `m=` whose result is the combined one ([ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md)) | `number`: number, `m=` as written. When the outcome is `fail` or `permerror`: `set`: count, the child number of the `dkim2.hash_set` that the result names, which a FAIL with several groups and a recipe's PERMERROR don't have; `draft_text`: data, from the sender, the string of draft-12 §14.7, or of §14.2 for a recipe step past the end |
| Outcomes | `passed`, `fail`, `permerror` | `passed`, `fail`, `permerror`; `skipped`, when a recipe of a higher instance, in a signing the new one, went past the end, so the version that this one describes wasn't built |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §13`, `draft-ietf-dkim-dkim2-spec-12 §14.7` | `draft-ietf-dkim-dkim2-spec-12 §14.7`, and `draft-ietf-dkim-dkim2-spec-12 §14.2` for a recipe step past the end |
| English | "The DKIM2 hashes: {outcome}."; " Child {instance} decided." | "A recipe of a higher Message-Instance went past the end, so this version wasn't built." when the outcome is `skipped`; "The Message-Instance field {number}: {outcome}."; " Child {set} decided." |
| Requirement | DK2-006, DK2-010, [ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) | DK2-007, DK2-010, [ADR 0088](../adr/0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md), [ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

Every Message-Instance field gets its `dkim2.instance`, whichever one decides. The instances combine as `hash-all`: FAIL when one fails, and PERMERROR otherwise. An instance with the outcome `skipped` has no child and takes no part. A result of the hashes that isn't PASS is on the decided path once every check before the hashes passed, even when the hashes finished before the signatures (draft-12 §14.1). Below it, the instance that decided is on the path, with the sets that its result names. Its `dkim2.header_hash` joins them when one of those sets has a header hash that differs, and its `dkim2.body_hash` when one has a matching header hash and a body hash that differs. The children of the two hash steps stay off the path.

A signing compares only the instance with the highest `m=`. It takes the message to sign as the version that this instance describes, or the version that the revision rebuilds from the message (DK2-014). Signing compares no version below that one, so the instance has no `dkim2.recipe`. A `fail` stops signing. The instance is then on the decided path, with the same children as in a check that it decides. A `permerror` doesn't stop it: the hash-set that decided has a hash-name other than `sha256` and `sha512`, and no hash that assaytrum can compare differs.

### `dkim2.header_hash`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dkim2.instance`, when the instance's version was built, or of `dkim2.sign.instance`, for the message to sign |
| Parameters | `sha256`: hash, the SHA-256 hash of the header hash input of the instance's version; `sha512`: hash, the SHA-512 hash of that input |
| Outcomes | none |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §6.2` |
| English | "The header hash of this version is {sha256} with sha256 and {sha512} with sha512." |
| Requirement | HCN-005, HCN-009 |

Each `dkim2.header_hash` records its own whole input (HCN-009): the fields it took, then the lines it left out, in the order of the header section, so each line of the header section has a step under it. The lines that a rule of §4.1, §6.2 or HCN-006 leaves out are the same for every version, so they repeat under each instance whose version was built, with their cautions.

### `dkim2.taken_field` and `dkim2.left_out_line`

| Field | `dkim2.taken_field` | `dkim2.left_out_line` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child t of `dkim2.header_hash`, for the t-th field that the hash took | Child T + j of `dkim2.header_hash`, for the j-th line of the header section that the hash left out, counted from the top, where T is the count of fields taken |
| Parameters | `source`: keyword, `header` for a field of the header section, or `recipe` for a field that a `d` or `u` step of a header recipe gave; `line`: count, with `header`, the first line of the field in the header section, from 1, counting each line of a folded field; `field`: data, from the sender, or from the caller for a field that the revision of a signing gave, the field in the `relaxed` form that the hash took | `line`: count, the line in the header section, or the first line of a folded field, counted in the same way; `rule`: keyword, `unsigned` for a field that draft-12 §4.1 lists, `dkim2_field` for a Message-Instance or DKIM2-Signature field, `not_a_field` for a line that isn't a header field (HCN-006), or `recipe` for a field that header recipes replaced or removed, so an earlier version has no such field (draft-12 §5.1); `name`: data, from the sender, the field name as written, for every rule but `not_a_field` |
| Outcomes | none | none |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §6.2`, and `draft-ietf-dkim-dkim2-spec-12 §5.1` for `recipe` | `draft-ietf-dkim-dkim2-spec-12 §4.1` for `unsigned`, `draft-ietf-dkim-dkim2-spec-12 §5.1` for `recipe`, and `draft-ietf-dkim-dkim2-spec-12 §6.2` for the other rules |
| English | "The header hash took {field}" | "Line {line} stays out of the header hash by the rule {rule}." |
| Requirement | HCN-005, HCN-009 | HCN-005, HCN-006, HCN-009, [ADR 0029](../adr/0029-the-dkim2-header-hash-leaves-out-lines-that-are-not-header-fields.md) |

The number j counts a folded field once, as one line of the split header section (HDR-001), while `line` counts each of its lines.

### `dkim2.body_hash`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of `dkim2.instance`, when the instance's version was built and its body is known, or of `dkim2.sign.instance`, for the message to sign |
| Parameters | `sha256`: hash, the SHA-256 hash of the canonical body of the instance's version; `sha512`: hash, the SHA-512 hash of that body; `octets`: count, the canonical octets hashed |
| Outcomes | none |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §6.1` |
| English | "The body hash of this version, over {octets} octets, is {sha256} with sha256 and {sha512} with sha512." |
| Requirement | DK2-006, TRC-010 |

The instance with the highest `m=` describes the body as received, and only its `dkim2.body_hash` has the steps of [Body](#body) as children. The bodies of lower versions come from body recipes, whose steps explain them. DKIM2 hashes the body like `simple` and has no `l=` (draft-12 §6.1), so only `body.empty_lines`, `body.crlf_added` and `body.bare_cr_lf` occur there.

In a signing, the step that describes the message to sign has the same children: the one under `dkim2.sign.instance`, or, when signing adds no Message-Instance, the one under `dkim2.instance`. Nobody can rebuild the body of a version below a null body recipe (draft-12 §5.2, §13), so the instance of such a version has no `dkim2.body_hash`, and its hash-sets compare the header hash alone. The `dkim2.instance` of a signing is such an instance when the revision asks for a null body recipe.

### `dkim2.hash_set`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 + s of `dkim2.instance`, for the s-th hash-set of `h=`, in the order of the field, when the instance's version was built |
| Parameters | `group`: count, the `hash-any` group that holds the set, counted from 1 in the order of `h=`; `algorithm`: data, from the sender, the hash-name as written. When the hash-name is `sha256` or `sha512`: `header` and `body`: keywords, `match` or `mismatch`, the set's header hash and body hash against the ones computed for the instance's version, without `body` when the body isn't known. Then `draft_text`: data, from the sender, the string of draft-12 §14.7 for the set's own result, when the outcome isn't `passed` |
| Outcomes | `passed`, `fail`, `permerror`: the intermediate result of draft-12 §14.7, which is PERMERROR for a hash-name other than `sha256` and `sha512` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14.7` |
| English | "The hash-set {algorithm}, in group {group}: {outcome}." |
| Requirement | DK2-010, [ADR 0088](../adr/0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md) |

The set that the instance's result names decides, as [ADR 0088](../adr/0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md) picks it. When every group fails, the set that names each group's own result decides: the first set that fails in a group that fails, and the first set with an unknown hash-name in a group whose result is PERMERROR. When the instance's own hashes pass and a recipe step past the end gives its PERMERROR, no set decides ([ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md)).

### `dkim2.recipe` and `dkim2.recipe_step`

| Field | `dkim2.recipe` | `dkim2.recipe_step` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 2 + S + r of `dkim2.instance`, for the r-th recipe of `r=`: the header recipes in the order of `h`, then the body recipe, where S is the count of hash-sets of `h=`. Only when the instance's version was built and `m=` is 2 or more. Also child 2 + r of `dkim2.sign.instance`, for the r-th recipe that the revision describes, in the same order | Child j of `dkim2.recipe`, for the j-th step, in the order of the recipe |
| Parameters | `kind`: keyword, `header` or `body`; `name`: data, from the sender, or from the caller in a signing, for a header recipe, the field name as the key of `h` writes it, in lowercase (draft-12 §5) | `key`: keyword, `c`, `d` or `u`; `start` and `end`: numbers, the two numbers of a `c` step as written; `count`: count, when the outcome is `applied`, the header fields or body lines that the step emitted |
| Outcomes | `applied`; `past_end`, when one of its `c` steps names a header field past the count of its name or a body line past the end of the version it reads; `skipped`, when a recipe before it went past the end, or for a body recipe when the body of the version it reads isn't known; `null`, for a null body recipe | `applied`; `past_end`, for that `c` step; `skipped`, for the steps after it and for every step of a recipe that was skipped |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §5.1` for a header recipe or `draft-ietf-dkim-dkim2-spec-12 §5.2` for the body recipe, and `draft-ietf-dkim-dkim2-spec-12 §14.2` for `past_end` | `draft-ietf-dkim-dkim2-spec-12 §5.1` in a header recipe or `draft-ietf-dkim-dkim2-spec-12 §5.2` in the body recipe, and `draft-ietf-dkim-dkim2-spec-12 §14.2` for `past_end` |
| English | "The body recipe is null, so nobody can rebuild the earlier body." when the outcome is `null`; "The header recipe for {name}: {outcome}."; "The body recipe: {outcome}." | "The {key} step: {outcome}."; " It names {start} to {end}."; " Header fields or body lines that it gave: {count}." |
| Requirement | DK2-004, DK2-007, [ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) | DK2-004, DK2-007, [ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

The recipes of `m=k` rebuild version k-1 from version k, the version that `m=k` describes, so only an instance whose version was built has recipe steps. No instance describes the version before `m=1`, so the recipes of `m=1` have none (draft-12 §12.1). A null body recipe there still counts for the [result](#dkim2result-and-dkim2null_recipe). The header recipes run in the order of `h`, then the body recipe, as the header section arrives before the body. An empty header recipe has no step, and removes every field of its name (§5.1).

A null body recipe has no step either. It says that nobody can rebuild the body of version k-1 (draft-12 §5.2), so the body of each lower version isn't known (§13). The body recipes of the instances below then have nothing to read and are `skipped`, while their header recipes run.

Once a `c` step goes past the end, version k-1 can't be built ([ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md)). The steps after it and the recipes after its recipe are `skipped`. When the instance decides the hashes with the PERMERROR of that step, the step and its recipe join the instance on the decided path, and no other recipe or step does.

A signing rebuilds the version of its `dkim2.instance` with the recipes as the revision describes them, and these are the ones it records. The field that it writes can have other steps, as [`dkim2.sign.instance`](#dkim2signinstance) tells. A `c` step past the end stops signing, and is on the decided path with its recipe.

### `dkim2.raw_line` and `dkim2.added_line_ending`

| Field | `dkim2.raw_line` | `dkim2.added_line_ending` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child n of the `dkim2.recipe_step` of a `c` step of the body recipe that copied an empty line at the end of the raw body, one of the lines that draft-12 §6.1 drops | Child n of the `dkim2.recipe_step` of a `c` step of the body recipe that copied the last line of a body with no CRLF after it |
| Parameters | `line`: count, the first of those empty lines that the step copied, counted from 1 in the raw body | `line`: count, that last line, counted from 1 |
| Outcomes | none | none |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §5.2`, `draft-ietf-dkim-dkim2-spec-12 §6.1` | `draft-ietf-dkim-dkim2-spec-12 §5.2` |
| English | "Recipe line numbers count the raw body, so line {line} exists." | "A copy step emits each line with CRLF, so line {line} gets one." |
| Requirement | DK2-008, [ADR 0008](../adr/0008-dkim2-recipe-line-numbers-count-the-raw-body.md) | DK2-008, [ADR 0087](../adr/0087-a-dkim2-copy-step-emits-each-line-with-crlf-also-a-last-line-that-has-none.md) |

Each records a reading that assaytrum takes where draft-12 leaves the question open, every time a `c` step relies on it. The chain gives both notes when the body ends, and they sit under the step that copied the line (TRC-012). Neither changes the result, so neither is a caution, and the summary drops them with the other steps off the decided path. Only a step that ran to its end has either, as a step past the end or skipped copied no line.

### `dkim2.from` and `dkim2.from_version`

| Field | `dkim2.from` | `dkim2.from_version` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 6 of `dkim2.verify`, when the check ran the From check, or child 3 of `dkim2.sign`, when the new signature comes with a new Message-Instance or a header recipe can't be undone | Child k of `dkim2.from`, for version k, the message that the Message-Instance field with `m=k` describes. A signing has only the version of the new Message-Instance |
| Parameters | `version`: count, when a version failed, the child number of the `dkim2.from_version` that decided: the lowest version whose result is the combined one ([ADR 0124](../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md)); `draft_text`: data, from the sender, in a signing that a header recipe past the end stops, the string of draft-12 §14.2 for the recipe | `body`: keyword, when the version has the From fields of version k-1: `changed`, when the body changed under them, so the check read the version (draft-12 §11.2), `null_recipe`, when the body recipe is null, or `unchanged`. When the check read the version: `number`: number, `i=` as written of the signature that the version is checked against; `signing_domain`: data, from the sender, or from the caller in a signing, `d=` of that signature as written; `domain`: data, from the sender, the From domain in lookup form, whose ASCII letters keep the case that the From field writes, when the From field gives one: when the domains match, or with `no_match` or `signing_no_lookup_form`; `match`: keyword, when the domains match, `from_domain` when the From domain matches `d=` once its `removed` leftmost labels are gone, or `subdomain` when `d=` matches the From domain once its `removed` leftmost labels are gone; `removed`: count, with `match`; `problem`: keyword, when the From fields fail, as [DKIM2 From problems](#dkim2-from-problems) names it; `count`: count, with `several_fields` the From fields, or with `several_addresses` the addresses; with `unparsable`, `rule`: keyword, as [DKIM2 From field rules](#dkim2-from-field-rules) names it, or `limit`: keyword, the limit of SAF-002 that the From field went over: `comment_depth`, `mailbox_count` or `address_size`; `offset`: count, with `rule` or `limit`, the byte of the From field value, after the colon, where the rule failed, or the `(` that nests deeper than `comment_depth`, the first mailbox past `mailbox_count`, or the start of the addr-spec longer than `address_size`; `draft_text`: data, from the sender, the string of draft-12 §14.8, when the version isn't Authentic and the draft has one |
| Outcomes | `passed`, `fail`, `temperror`, `permerror`; `undecided`, when the version is | `authentic`, `fail`, `temperror`, `permerror`; `undecided`, in a signing with `subdomain`; `unchanged`, for a version whose From fields are those of version k-1 and whose body is too or has a null recipe, which the check doesn't read; `unsigned`, for a version below the one that the `m=` of `i=1` names, which no signature covers |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §11`, and `draft-ietf-dkim-dkim2-spec-12 §11.2` and `draft-ietf-dkim-dkim2-spec-12 §14.8`, or `draft-ietf-dkim-dkim2-spec-12 §14.2` with `draft_text` | `draft-ietf-dkim-dkim2-spec-12 §7.1`, `draft-ietf-dkim-dkim2-spec-12 §11`, `draft-ietf-dkim-dkim2-spec-12 §14.8`, and `draft-ietf-dkim-dkim2-spec-12 §11.1` with `subdomain`, or `RFC 5322 §3.6.2` with `unparsable`; `draft-ietf-dkim-dkim2-spec-12 §11.2` with `body` |
| English | "The From check: {outcome}."; " Child {version} decided."; " The draft gives {draft_text}." | "The version has the From fields of the version before, so the check doesn't read it." when the outcome is `unchanged`; " Its body recipe is null, which needs no new From field." when `body` is `null_recipe`; "No DKIM2-Signature field covers the version, so the check doesn't read it." when the outcome is `unsigned`; "The From fields against d={signing_domain} of the DKIM2-Signature field {number}: {outcome}."; " The body changed, and the From fields are those of the version before." when `body` is `changed`; " The Domain Policy Record of {domain} decides, and signing doesn't ask for it." when the outcome is `undecided`; " The problem is {problem}."; " The From field breaks {rule} at byte {offset}."; " The From field goes over {limit} at byte {offset}." |
| Requirement | DK2-012, [ADR 0124](../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) | DK2-012, PAR-001, SAF-002, [ADR 0124](../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |

Every version gets its `dkim2.from_version`, whichever one decides. The check reads the version that the `m=` of `i=1` names, each later version whose From fields differ from those of the version before, in the form that the header hash of §6.2 takes, and each later version whose body changed under the same From fields (§11.2), as [The From check](design/dkim2.md#the-from-check) gives. With `subdomain`, `d=` is a subdomain of the From domain, and the Domain Policy Record of the From domain gives the outcome (§3.9, §11.1). The versions combine as `sig-all`: FAIL when one fails, TEMPERROR when each that isn't `authentic` is TEMPERROR, and PERMERROR otherwise. A result of the From check that isn't PASS is on the decided path once every check before it passed, with the version that decided.

A signing checks only the version that the new signature covers (draft-12 §12.4). The checks of the earlier versions belong to the `Check` that the signing caller runs first. When the revision describes the earlier body, `body` is `changed` without a comparison of the two bodies, and From fields that fail give `permerror`, unless the new signature is `i=1` ([ADR 0125](../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)). A signing asks no DNS question, so with `subdomain` the version is `undecided`, signing goes ahead, and the signing caller has to look at the Domain Policy Record ([ADR 0125](../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)). A header recipe that copies a field past the end gives `permerror` and no version, because no verifier can rebuild the versions below it ([ADR 0096](../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md)).

#### DKIM2 From problems

Each keyword names the row of [The From check](design/dkim2.md#the-from-check) that decided, in the order of that table, with the end of its string of draft-12 §14.8. When `body` is `changed`, the outcome is `permerror`, and the string is `PERMERROR: Message-Instance m=<x> From header field is unchanged` for each of them.

| Keyword | The From fields | String |
|---|---|---|
| `several_fields` | More than one From field, with `count` | `From has more than one address` |
| `no_field` | No From field | `matching From is not authentic` |
| `unparsable` | A From field that doesn't parse as an address list, with `rule` and `offset`, or goes over a limit, with `limit` and `offset` (SAF-002) | `matching From is not authentic` |
| `no_address` | A From field with only empty groups (RFC 6854 §2.1) | `matching From is not authentic` |
| `several_addresses` | A From field with more than one address, with `count` | `From has more than one address` |
| `domain_literal` | An address with a domain literal (draft-12 §7.2 step 2) | `From uses a domain literal` |
| `no_lookup_form` | A From domain with no lookup form (ADS-003) | `matching From is not authentic` |
| `signing_no_lookup_form` | A `d=` with no lookup form (ADS-003), with `domain` | `matching From is not authentic` |
| `no_match` | A From domain and `d=` that match in neither direction (draft-12 §7.1 item 3), with `domain` | `matching From is not authentic` |

#### DKIM2 From field rules

The address list of the From field reads from the start of its value, and the first rule that fails gives the keyword: the name of the ABNF rule in RFC 5322, or in RFC 6532 for UTF-8. A From field of an earlier version is the value that the `d` or `u` step of a recipe gives.

| Keyword | Where it fails |
|---|---|
| `UTF8-non-ascii` | The first octet that doesn't start valid UTF-8 (RFC 6532 §3.1) |
| `comment` | An octet that a comment can't hold, or a comment without its `)` (RFC 5322 §3.2.2) |
| `quoted-string` | An octet that a quoted string can't hold, or one without its closing quote (RFC 5322 §3.2.4) |
| `local-part` | A word missing before, between or after the dots of a local part (RFC 5322 §3.4.1) |
| `addr-spec` | The `@` of an address, or the end of the address (RFC 5322 §3.4.1) |
| `domain` | An atom missing before, between or after the dots of a domain (RFC 5322 §3.4.1) |
| `domain-literal` | An octet that a domain literal can't hold, or one without its `]` (RFC 5322 §3.4.1) |
| `address-list` | No address, or a comma or `;` missing or out of place (RFC 5322 §3.4, RFC 6854 §2.1) |
| `group` | A group without its `;`, or a group inside another (RFC 5322 §3.4) |
| `mailbox` | A member that is neither a mailbox nor the start of a group (RFC 5322 §3.4) |
| `angle-addr` | An angle-addr without its `>`, or an `obs-route` out of order (RFC 5322 §3.4, §4.4) |

### `dkim2.policy` and `dkim2.policy_record`

| Field | `dkim2.policy` | `dkim2.policy_record` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 1 of `dkim2.from_version`, when `match` is `subdomain` | Child 1 + j of `dkim2.policy`, for the j-th TXT record in ascending order of its octets |
| Parameters | `policy`: keyword, as [DKIM2 policy cases](#dkim2-policy-cases) names it, except when the question failed or the check refused it; `limit`: keyword, `dns_question_count`, when the check refused the policy question, which then has no `dns.txt` step (SAF-002) | `record`: data, from DNS, the record with its strings joined (DNS-006); `rule`: keyword, when the outcome is `permerror`, the rule that the record broke: a keyword of [DKIM2 field rules](#dkim2-field-rules) for the tag list or a tag named twice, or `dpr-f-tag` of dns-04 §5.2; `offset`: count, with the rule, the byte offset in the record (PAR-001) |
| Outcomes | `authorized`; `fail`, for `strict`; `temperror`, when the policy question failed or its answer went over `answer_size`, as its `dns.txt` shows; `permerror` | `dropped`, when its first tag isn't `v=` with the value `DKIM1` ([ADR 0083](../adr/0083-a-dkim2-domain-policy-record-applies-only-when-its-first-tag-is-v-dkim1.md)); `multiple`, one of more than one record that applies, none of which is read; `passed`, the one record that applies, read; `permerror`, the one record that applies, with a rule that it broke |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §11.1`, `draft-ietf-dkim-dkim2-dns-04 §5` | `draft-ietf-dkim-dkim2-dns-04 §5`, `draft-ietf-dkim-dkim2-dns-04 §5.1`, `draft-ietf-dkim-dkim2-dns-04 §5.2` |
| English | "The Domain Policy Record of the From domain: {outcome}."; " The case is {policy}."; " The policy question reached the limit {limit}." | "The policy record {record}: {outcome}."; " It breaks {rule} at byte {offset}." |
| Requirement | DK2-012, REC-054, SAF-002, [ADR 0094](../adr/0094-a-dkim2-policy-name-with-no-lookup-form-asks-no-question-and-its-domain-has-no-domain-policy-record.md) | REC-054, DNS-006, PAR-001, [ADR 0027](../adr/0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md), [ADR 0083](../adr/0083-a-dkim2-domain-policy-record-applies-only-when-its-first-tag-is-v-dkim1.md) |

The step of the version gives the string of draft-12 §14.8, and `dkim2.policy` gives the case. A policy name with no lookup form asks no question, so the step has no `dns.txt` and no `dkim2.policy_record` ([ADR 0094](../adr/0094-a-dkim2-policy-name-with-no-lookup-form-asks-no-question-and-its-domain-has-no-domain-policy-record.md)). Two versions with the same From domain share one question, and each shows its answer. When the policy decides the From check, the steps that explain it decide too: the `dns.txt` of a question that failed, the record that applies with `strict` or with a rule that it broke, and each record that applies when there are several.

#### DKIM2 policy cases

Each keyword names the row of [Domain Policy Records](design/dkim2.md#domain-policy-records) that decided.

| Keyword | Outcome | Case |
|---|---|---|
| `no_lookup_form` | `authorized` | The policy name has no lookup form within ADS-004, so no question goes out and the domain has no policy ([ADR 0094](../adr/0094-a-dkim2-policy-name-with-no-lookup-form-asks-no-question-and-its-domain-has-no-domain-policy-record.md)) |
| `absent` | `authorized` | The name doesn't exist, has no TXT records, or holds none whose first tag is `v=DKIM1`, so the domain has no policy (dns-04 §5) |
| `not_strict` | `authorized` | The one record that applies lacks `strict` among its flags (dns-04 §5.2) |
| `strict` | `fail` | The one record that applies holds `strict` (dns-04 §5.2) |
| `multiple` | `permerror` | More than one record applies (dns-04 §5) |
| `syntax` | `permerror` | The one record that applies breaks a rule, which its `dkim2.policy_record` names ([ADR 0027](../adr/0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md)) |

### `dkim2.result` and `dkim2.null_recipe`

| Field | `dkim2.result` | `dkim2.null_recipe` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 7 of `dkim2.verify` | Child k of `dkim2.result`, for the null body recipe with the k-th lowest `m=`, when the outcome is `localpass`, or when it is `fail` because the message awaits the verifying caller's signature |
| Parameters | For `fail`, `permerror` and `temperror`: `draft_text`: data, from the sender, the string of draft-12 §14 with its placeholders filled in, absent where the draft has none (DK2-013); `limit`: keyword, the limit that decided, such as `dns_question_count` ([Limits](design/limits.md)) | `number`: number, the `m=` of the Message-Instance; `signature`: number, the `i=` of the signature for the change; `domain`: data, from the sender, the `d=` of that signature as written |
| Outcomes | `none`, `pass`, `localpass`, `fail`, `permerror`, `temperror` | none |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §14.1`, and `draft-ietf-dkim-dkim2-spec-12 §14.2` for `none`, or `draft-ietf-dkim-dkim2-spec-12 §13` for `localpass` | `draft-ietf-dkim-dkim2-spec-12 §11.2`, `draft-ietf-dkim-dkim2-spec-12 §13` |
| English | "The DKIM2 result is localpass, which isn't a pass: a null body recipe hides an earlier body." when the outcome is `localpass`; "The DKIM2 result is {outcome}."; " The draft gives {draft_text}."; " The limit {limit} decided." | "The Message-Instance field {number} has a null body recipe. The signing domain for the change is {domain}, from the DKIM2-Signature field {signature}." |
| Requirement | DK2-007, DK2-013, GEN-004, SAF-002, [ADR 0117](../adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md), [ADR 0120](../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md) | DK2-007, [ADR 0120](../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md) |

`dkim2.result` is on the decided path. The step of the check that decided keeps its own outcome and `draft_text`, and `dkim2.result` gives the string again. The step doesn't record the text of the result, since the steps below it already say which check failed ([ADR 0117](../adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md)). For `none` the step has no parameters: the string `NONE: No DKIM2 header fields found` of draft-12 §14.2 is fixed, and no party controls it (TRC-013), so the outcome and its cite stand for it.

With `localpass`, every check passed, and each `dkim2.null_recipe` is on the decided path, also the one of `m=1`. The signing domain for the change is the `d=` of the lowest `i=` whose `m=` is at least `number` (draft-12 §11.2). The verifying caller refuses the message unless it trusts each of these domains ([Null body recipes](design/dkim2.md#null-body-recipes)). Below `fail`, the steps are off the decided path.

### DKIM2 cautions

A caution never changes the result (TRC-003). Every caution goes into the summary, so a line that isn't a header field gives one caution for each instance whose version was built.

| Code | Position | Parameters | Cites | English | Requirement |
|---|---|---|---|---|---|
| `dkim2.caution.field_order` | Child K + n of `dkim2.fields`, after its K `dkim2.field` steps, for the n-th kind whose fields don't stand in descending order of `m=` or `i=` from the top of the header section, when the outcome of `dkim2.fields` is `valid` | `kind`: keyword, `message_instance` or `signature` | `draft-ietf-dkim-dkim2-spec-12 §9` for `message_instance` or `draft-ietf-dkim-dkim2-spec-12 §10` for `signature`, which make the field a trace field, and `RFC 5322 §3.6` | "The {kind} fields don't stand in descending order from the top of the header section, although no system may reorder trace fields." | DK2-003 |
| `dkim2.caution.not_a_field` | Child 1 of `dkim2.left_out_line`, when the line isn't a header field | `raw`: data, from the sender, the line as it arrived | `draft-ietf-dkim-dkim2-spec-12 §2.7`, `draft-ietf-dkim-dkim2-spec-12 §6.2` | "The line isn't a header field, so the DKIM2 header hash leaves it out: {raw}" | HCN-006, [ADR 0029](../adr/0029-the-dkim2-header-hash-leaves-out-lines-that-are-not-header-fields.md) |

## DMARC

The steps of a DMARC check, in RFC 9989 mode or RFC 7489 mode, as [DMARC](design/dmarc.md) describes them. Scenarios STEP-020, STEP-044, STEP-074 to STEP-077, STEP-130 to STEP-150, STEP-162 and STEP-163, and the DMARC record, test mode and address scenarios that name a trace step, check them. A cite that differs between the modes gives the RFC 9989 section first and the RFC 7489 section after it.

### The DMARC tree

`dmarc` holds the step that reads the From fields, then one `dmarc.result`. When the From fields give no author domain to evaluate, the result says why DMARC wasn't applied, or that they are a threat. The result's position is the `position` of its `DmarcResult` (DMC-005).

```mermaid
flowchart TD
    slot["dmarc"] --> author["1: dmarc.author"]
    author --> mailbox["k: dmarc.mailbox for the k-th mailbox"]
    slot --> result["2: dmarc.result"]
    result --> disc["1: dmarc.discovery"]
    disc --> suffix["1: dmarc.suffix, in RFC 7489 mode"]
    disc --> query["1 + j: dmarc.query for the j-th name asked"]
    query --> txt["1: dns.txt"]
    query --> rec["1 + i: dmarc.txt_record for the i-th TXT record"]
    result --> record["2: dmarc.record"]
    record --> tag["i: dmarc.tag for the i-th tag"]
    result --> align["3: dmarc.alignment"]
    align --> aorg["1: dmarc.org_domain of the author domain"]
    align --> ident["1 + i: dmarc.identifier for the i-th identifier"]
    ident --> iorg["1: dmarc.org_domain of its domain"]
    align --> hint["2 + n: dmarc.hint.forwarded"]
    align --> open["2 + n + i: dmarc.unfinished for the i-th unfinished result"]
    result --> policy["4: dmarc.policy"]
    policy --> exists["1: dns.a"]
    policy --> pct["2: dmarc.pct_ignored"]
```

| Parent | Child number | Step |
|---|---|---|
| `dmarc` | 1 | `dmarc.author` |
| `dmarc.author` | k | `dmarc.mailbox` for the k-th mailbox, in the order of the From fields and of the mailboxes in each |
| `dmarc` | 2 | `dmarc.result` |
| `dmarc.result` | 1 | `dmarc.discovery` |
| `dmarc.result` | 2 | `dmarc.record`, when discovery found a record |
| `dmarc.result` | 3 | `dmarc.alignment`, when alignment ran |
| `dmarc.result` | 4 | `dmarc.policy`, when discovery found a record |
| `dmarc.discovery`, `dmarc.org_domain` | 1 | `dmarc.suffix`, in RFC 7489 mode, when the step needed the organizational domain |
| `dmarc.discovery`, `dmarc.org_domain` | 1 + j | `dmarc.query` for the j-th name asked |
| `dmarc.query` | 1 | `dns.txt` |
| `dmarc.query` | 1 + i | `dmarc.txt_record` for the i-th TXT record, in the order of the answer |
| `dmarc.record` | i | `dmarc.tag` for the i-th tag, in the order of the record |
| `dmarc.alignment` | 1 | `dmarc.org_domain` of the author domain, when relaxed alignment compares it with a different domain that ends in the same label |
| `dmarc.alignment` | 1 + i | `dmarc.identifier` for the i-th authenticated identifier: the SPF identifier first, then the DKIM identifiers in the order of their result positions |
| `dmarc.identifier` | 1 | `dmarc.org_domain` of the identifier's domain, when relaxed alignment compares it with a different author domain and the identifier's domain is the author domain's organizational domain or below it (DMC-012) |
| `dmarc.alignment` | 2 + n | `dmarc.hint.forwarded`, where the step checked n identifiers |
| `dmarc.alignment` | 2 + n + i | `dmarc.unfinished` for the i-th SPF or DKIM result with a temporary error, when no identifier aligned: the SPF result first, then the DKIM signatures in the order of their positions ([ADR 0134](../adr/0134-dmarc-gives-temperror-when-spf-or-dkim-had-a-temporary-error-at-a-domain-that-could-align.md)) |
| `dmarc.policy` | 1 | `dns.a`, the question whether the author domain exists ([ADR 0076](../adr/0076-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-when-the-result-rests-on-it.md)) |
| `dmarc.policy` | 2 | `dmarc.pct_ignored` |

An answer that several steps read sits under each of them (TRC-008). In RFC 9989 mode, a tree walk for an organizational domain repeats the `dmarc.query` steps of the names that discovery already asked, and in RFC 7489 mode, every step that reads a public suffix answer has its own `dmarc.suffix`.

### `dmarc`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | `[5]` |
| Parameters | `mode`: keyword, `rfc9989` or `rfc7489` |
| Outcomes | none |
| Cites | `RFC 9989 §5.3`, `RFC 7489 §6.6` |
| English | "DMARC under {mode}." |
| Requirement | DMC-001, DMC-002 |

### `dmarc.author`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dmarc` |
| Parameters | `from_fields`: count, the From fields of the message, or after a header limit those that the splitter read before it stopped; `unparsable`: list of counts, the From fields that don't parse, from 1 in the order of the header section, when there are any; `domains`: list of data, from the sender, the distinct domains that have a lookup form, in that form and in the order of the From fields. Domains that differ only in ASCII case count as one, written as the first mailbox writes it. A domain with no lookup form is left out, and its `dmarc.mailbox` step records it as written with the outcome `invalid`; `case`: keyword, when the outcome is `none`: `no_from`, `no_mailbox` or `domain_literal`; `threats`: list of keywords, when the outcome is `threat`, each case the From fields show: `several_domains`, `several_from_fields`, `domain_literal`, `no_lookup_form`, `from_unparsable` and `header_limit`; `limit`: keyword, when `threats` holds `header_limit`, the `HeaderLimit` that stopped the splitter: `header_field_count`, `header_field_size` or `header_section_size` |
| Outcomes | `one`; `threat`, for From fields that give no single readable domain or a header section that reached a header limit; `none` |
| Cites | `RFC 9989 §5.3.1`, `RFC 7489 §6.6.1`, and `RFC 9989 §11.5` for `threat` |
| English | "From fields: {from_fields}. Their domains: {domains}. The author domain: {outcome}." |
| Requirement | DMC-002, ADS-012, SAF-002, [ADR 0075](../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |

### `dmarc.mailbox`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child k of `dmarc.author`, for the k-th mailbox |
| Parameters | `field`: count, the From field that holds the mailbox, from 1 in the order of the header section; `display_name`: data, from the sender, as written, when the mailbox has one; `local_part`: data, from the sender, as written; `domain`: data, from the sender, the domain or the domain literal as written; `lookup`: data, from the sender, the lookup form, when the outcome is `lookup_form`; `unicode`: keyword, `12.0.0`, the Unicode version of the conversion tables, when the domain holds a non-ASCII label ([ADR 0055](../adr/0055-the-idna-tables-use-unicode-12-0-0.md)); `rule`: keyword, when the outcome is `invalid`, a keyword of [Domain name rules](#domain-name-rules); `label` and `code_point`: counts, when the outcome is `invalid`, as [Domain name rules](#domain-name-rules) gives them |
| Outcomes | `lookup_form`, `domain_literal`, `invalid` |
| Cites | `RFC 5322 §3.4`, `RFC 5891 §5` when the domain holds a non-ASCII label, and the cites of the rule when the outcome is `invalid` |
| English | "From field {field} holds {local_part} at the domain {domain}: {outcome}."; " The domain breaks {rule}." |
| Requirement | ADS-002, ADS-005, ADS-030 |

### `dmarc.result`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of `dmarc` |
| Parameters | `domain`: data, from the sender, the author domain in lookup form, absent when there is none; `reason`: keyword, the case of `DmarcReason`: `aligned_pass`, `no_aligned_pass`, `no_record`, `temporary_failure`, `suffix_unavailable`, `unfinished_result`, `limit` or `from_threat`, and for `not_applied` the case of `NotApplied`: `no_from`, `no_mailbox`, `domain_literal`, `several_records` or `no_valid_policy`; `identifier`: position, for `aligned_pass`, the SPF or DKIM result of the first identifier that aligned; `result`: position, for `unfinished_result`, the first SPF or DKIM result with a temporary error that could align (DMC-013); `limit`: keyword, for `limit`, the limit reached, such as `dns_question_count` ([Limits](design/limits.md)); `testing_keys`: boolean, for `pass`, true when the pass rests only on DKIM keys with `t=y` (DMC-008) |
| Outcomes | `pass`, `fail`, `none`, `temperror`, `permerror`, `threat`, `not_applied` |
| Cites | `RFC 9989 §5.3.5`, `RFC 7489 §6.6.2`, `RFC 9989 §5.3.6` for `temperror`, and `RFC 9989 §11.5` for `threat` |
| English | "DMARC for {domain}: {outcome}, {reason}."; "DMARC: {outcome}, {reason}." |
| Requirement | DMC-002, DMC-006, DMC-008, DMC-013, GEN-004 |

### `dmarc.discovery`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dmarc.result` |
| Parameters | `found_at`: data, from the sender, the domain whose `_dmarc` name held the record that applies, when the outcome is `found`; `limit`: keyword, when the outcome is `limit`: `dns_question_count` ([Limits](design/limits.md)) |
| Outcomes | `found`, `no_record`, `tempfail`, `limit` when the check refused a question, past `dns_question_count`, `several_records` for more than one record at a name in RFC 7489 mode, `suffix_unavailable` |
| Cites | `RFC 9989 §4.10.1`, `RFC 7489 §6.6.3` |
| English | "Policy discovery: the record of {found_at} applies." when the outcome is `found`; "Policy discovery: {outcome}." |
| Requirement | DMC-003, REC-030, DMC-011 |

### `dmarc.suffix`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dmarc.discovery` or `dmarc.org_domain`, in RFC 7489 mode |
| Parameters | `domain`: data, from the sender, the domain asked about; `labels`: count, the labels of the public suffix, the x of RFC 7489 §3.2 step 3, when the outcome is `suffix`; `list`: data, from the caller, the name of the list, when the verifying caller gave one; `organizational`: data, from the sender, when the outcome is `suffix`, the organizational domain: the last x + 1 labels, or the domain itself when x is its number of labels; `description`: data, from the caller, when the outcome is `unavailable` and the verifying caller described why; `limit`: keyword, `answer_size`, when the description went over that limit and the step leaves it out |
| Outcomes | `suffix`, `unavailable` |
| Cites | `RFC 7489 §3.2` |
| English | "No public suffix is available for {domain}." when the outcome is `unavailable`; "The organizational domain of {domain} is {organizational}. Labels in its public suffix: {labels}."; " The name of the list: {list}."; " The caller describes why: {description}" |
| Requirement | DMC-010, DMC-011, TRC-008, SAF-004 |

A snapshot takes its suffix answers from these steps ([Trace format](trace-format.md#snapshots)).

### `dmarc.query`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 + j of `dmarc.discovery` or `dmarc.org_domain`, for the j-th name asked. A name whose question the check refused, past `dns_question_count`, has no step, and [`dmarc.result`](#dmarcresult) gives the reason `limit` |
| Parameters | `name`: data, from the sender, `_dmarc.` and the domain; `psd`: keyword, `y` or `n`, when the record found has a valid `psd` tag with that value, which stops the tree walk (RFC 9989 mode) |
| Outcomes | `found`, for one DMARC record; `none`, for no DMARC record; `discarded`, for several DMARC records in RFC 9989 mode, which the tree walk discards; `several`, for several DMARC records in RFC 7489 mode; `tempfail` |
| Cites | `RFC 9989 §4.10`, `RFC 7489 §6.6.3` |
| English | "DMARC records at {name}: {outcome}." |
| Requirement | REC-030, TRC-008 |

### `dmarc.txt_record`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 + i of `dmarc.query`, for the i-th TXT record, in the order of the answer |
| Parameters | `record`: data, from DNS, the record with its strings joined (DNS-006); `reason`: keyword, when the outcome is `not_dmarc`: `v_not_first`, when the first tag isn't `v`, or `version`, when the value of `v` isn't exactly `DMARC1` |
| Outcomes | `dmarc`, `not_dmarc` |
| Cites | `RFC 9989 §4.7`, `RFC 7489 §6.3` |
| English | "The TXT record {record}: {outcome}."; " The reason is {reason}." |
| Requirement | REC-030 |

### `dmarc.record`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of `dmarc.result`, when discovery found a record |
| Parameters | `record`: data, from DNS, the record that applies, with its strings joined (DNS-006) |
| Outcomes | none |
| Cites | `RFC 9989 §4.7`, `RFC 9989 §4.8`, `RFC 7489 §6.3`, `RFC 7489 §6.4` |
| English | "The record {record} applies." |
| Requirement | REC-031, DMC-004 |

### `dmarc.tag`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child i of `dmarc.record`, for the i-th piece that holds text: the leading `v` is child 1 |
| Parameters | `name`: data, from DNS, absent when the outcome is `malformed`; `value`: data, from DNS, as published, without the white space at either end; `start` and `end`: counts, the byte range of the value in the record, `end` not included (PAR-002); `default`: keyword, the default value the tag took, when the outcome is `invalid` or `repeated` and the tag has one (REC-032); `invalid_uris`: list of counts, for `rua` and `ruf`, the entries that aren't valid URIs, from 1 (REC-033) |
| Outcomes | `valid`; `invalid`; `unknown`, for a tag that the mode doesn't read; `repeated`, for each copy of a tag that appears more than once; `ignored`, for a `v` tag after the first; `malformed`, for a piece between semicolons that is no tag, which has no `name` ([ADR 0073](../adr/0073-a-dmarc-record-may-start-with-white-space-and-a-piece-that-is-no-tag-is-skipped.md)) |
| Cites | `RFC 9989 §4.8`, `RFC 7489 §6.4` |
| English | "{name}={value}: {outcome}."; "{value}: {outcome}."; " The tag takes its default, {default}." |
| Requirement | REC-031, REC-032, REC-033, PAR-002, [ADR 0024](../adr/0024-dmarc-tag-names-keep-their-case-white-space-around-a-value-is-not-part-of-it-and-a-repeated-tag-is-invalid.md), [ADR 0073](../adr/0073-a-dmarc-record-may-start-with-white-space-and-a-piece-that-is-no-tag-is-skipped.md) |

### `dmarc.alignment`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 3 of `dmarc.result`, when alignment ran |
| Parameters | `aspf`: keyword, `relaxed` or `strict`; `adkim`: keyword, `relaxed` or `strict`; `identifiers`: count, the authenticated identifiers checked; `unfinished`: count, the SPF and DKIM results with a temporary error checked, when there are any and no identifier aligned |
| Outcomes | `aligned_pass`; `unfinished`, when no identifier aligned and a result with a temporary error could align; `unknown`, when an organizational domain that the result depends on is unknown and neither holds; `no_aligned_pass` |
| Cites | `RFC 9989 §4.4`, `RFC 9989 §5.3.4`, `RFC 7489 §3.1` |
| English | "Alignment with aspf={aspf} and adkim={adkim}: {outcome}. Authenticated identifiers: {identifiers}."; " Results with a temporary error: {unfinished}." |
| Requirement | DMC-005, DMC-013 |

### `dmarc.org_domain`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dmarc.alignment` for the author domain, or child 1 of `dmarc.identifier` for the identifier's domain |
| Parameters | `domain`: data, from the sender; `organizational`: data, from the sender, when the outcome is `found`; `limit`: keyword, `dns_question_count`, when the outcome is `unknown` because the check refused a question of the walk ([Limits](design/limits.md)) |
| Outcomes | `found`, `unknown` |
| Cites | `RFC 9989 §4.10.2`, `RFC 7489 §3.2` |
| English | "The organizational domain of {domain} is {organizational}." when the outcome is `found`; "The organizational domain of {domain} is unknown." |
| Requirement | DMC-003, DMC-011 |

### `dmarc.identifier`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 + i of `dmarc.alignment`, for the i-th authenticated identifier |
| Parameters | `result`: position, the SPF result or the DKIM signature, in this call's trace or in the trace of the call that gave it (DMC-005); `domain`: data, from the sender, the MAIL FROM domain, the HELO name when MAIL FROM is null, or the `d=` domain; `mode`: keyword, `relaxed` or `strict`; `testing`: boolean, for a DKIM identifier, true when its key has `t=y` (DMC-008); `rule`: keyword, when relaxed alignment decided without the identifier's organizational domain (DMC-012): `different_last_label`, when the identifier's domain ends in a different label from the author domain, `outside`, when it isn't the author domain's organizational domain or below it, or `author_unknown`, when the author domain's organizational domain is unknown |
| Outcomes | `aligned`, `not_aligned`, `unknown` |
| Cites | `RFC 9989 §4.4.1` for DKIM and `RFC 9989 §4.4.2` for SPF, `RFC 7489 §3.1.1` for DKIM and `RFC 7489 §3.1.2` for SPF, and with `rule`, `RFC 9989 §4.10.2` or `RFC 7489 §3.2` |
| English | "The identifier {domain} from {result}, in {mode} alignment: {outcome}."; " It and the author domain end in different labels, so they have different organizational domains." when `rule` is `different_last_label`; " It isn't the author domain's organizational domain or below it, so its own organizational domain is a different one." when `rule` is `outside`; " The author domain's organizational domain is unknown." when `rule` is `author_unknown` |
| Requirement | DMC-005, DMC-008, DMC-012, [ADR 0077](../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) |

### `dmarc.unfinished`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 + n + i of `dmarc.alignment`, where the step checked n identifiers, for the i-th SPF or DKIM result with a temporary error, when no identifier aligned |
| Parameters | `result`: position, the SPF result with the outcome `temperror` or the DKIM signature with the outcome `tempfail`, in this call's trace or in the trace of the call that gave it (DMC-013); `domain`: data, from the sender, the MAIL FROM domain, the HELO name when MAIL FROM is null, or the `d=` domain; `mode`: keyword, `relaxed` or `strict`; `rule`: keyword, as for [`dmarc.identifier`](#dmarcidentifier) |
| Outcomes | `could_align`, `not_aligned`; `unknown`, when the author domain's organizational domain is unknown |
| Cites | `RFC 9989 §5.3.6`, `RFC 7489 §6.6.2`, and with `rule`, `RFC 9989 §4.10.2` or `RFC 7489 §3.2` |
| English | "The result {result} for {domain} ended in a temporary error. In {mode} alignment: {outcome}."; " It and the author domain end in different labels, so they have different organizational domains." when `rule` is `different_last_label`; " It isn't the author domain's organizational domain or below it, so its own organizational domain is a different one." when `rule` is `outside`; " The author domain's organizational domain is unknown." when `rule` is `author_unknown` |
| Requirement | DMC-012, DMC-013, [ADR 0134](../adr/0134-dmarc-gives-temperror-when-spf-or-dkim-had-a-temporary-error-at-a-domain-that-could-align.md) |

### `dmarc.policy`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 4 of `dmarc.result`, when discovery found a record |
| Parameters | `tag`: keyword, `p`, `sp` or `np`, the tag that applied, absent under the rule of RFC 9989 §4.10.1 and for `undetermined`, `temperror` and `limit`; `value`: data, from DNS, the tag's value as published, when `tag` is present; `policy`: keyword, `none`, `quarantine` or `reject`, when the outcome is `applied`: the tag's value in lowercase, or `none` under the rule of RFC 9989 §4.10.1; `rule`: keyword, `author_domain` for the author domain's own record, `subdomain` for a subdomain that exists or whose record has no `np` that applies, `nonexistent` for a subdomain that doesn't exist and whose record has a valid `np`, or `invalid_tag` for the rule of RFC 9989 §4.10.1, absent for `undetermined` and `temperror`; `test_mode`: keyword, `t` or `pct`, when the record asks for test mode; `limit`: keyword, `dns_question_count`, when the check refused the question whether the author domain exists, for the outcomes `limit` and `undetermined` ([Limits](design/limits.md)) |
| Outcomes | `applied`; `undetermined`, when the question whether the author domain exists failed and the result doesn't rest on its answer: an identifier aligned and passed, a result with a temporary error could align, or an organizational domain that relaxed alignment needed is unknown; `temperror`, when that question failed and alignment has the outcome `no_aligned_pass`; `limit`, in that case when the check refused that question, past `dns_question_count` ([ADR 0076](../adr/0076-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-when-the-result-rests-on-it.md)); `not_applied`, under the rule of RFC 9989 §4.10.1 with no valid `rua` |
| Cites | `RFC 9989 §4.10.1`, `RFC 7489 §6.6.3`, `RFC 9989 §3.2.13` for `nonexistent`, `RFC 9989 §5.3.6` for `undetermined` and `temperror`, and `RFC 9989 §4.7` for `test_mode` |
| English | "The question whether the author domain exists got no answer, and the result doesn't rest on it: an identifier aligned and passed, or alignment can't tell whether one did." when the outcome is `undetermined`; "The question whether the author domain exists failed, and the result needs its answer, because no identifier aligned and passed." when the outcome is `temperror`; "The question whether the author domain exists reached the limit {limit}, and the result needs its answer, because no identifier aligned and passed." when the outcome is `limit`; "A policy tag of the record is missing or invalid, so the rule for an invalid policy tag applies: {outcome}." when `rule` is `invalid_tag`; "The policy {policy}, from {tag}={value} by the rule {rule}: {outcome}."; " The record asks for test mode with {test_mode}." |
| Requirement | DMC-006, DMC-007, REC-032, [ADR 0023](../adr/0023-dmarc-follows-rfc-9989-section-4-10-1-for-invalid-policy-tags-and-section-4-7-for-nonexistent-subdomains.md), [ADR 0076](../adr/0076-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-when-the-result-rests-on-it.md) |

### `dmarc.pct_ignored`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of `dmarc.policy`, in RFC 7489 mode, when `pct` holds a valid value other than 0 and 100 |
| Parameters | `pct`: data, from DNS, the value as published |
| Outcomes | none |
| Cites | `RFC 9989 Appendix A.6` |
| English | "pct={pct} reads as if pct were absent, which means 100: assaytrum supports only pct=0 and pct=100." |
| Requirement | DMC-007, [ADR 0020](../adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md) |

## DKIM signing

The steps of DKIM signing (RFC 6376 §5), as [DKIM](design/dkim.md#signing) describes them. Scenarios STEP-066, STEP-123 to STEP-127, STEP-129, STEP-257 and the signing scenarios check them. No step holds a byte of a private key (SEC-002, SIGN-019).

### The signing tree

`dkim.sign` holds one `dkim.sign.signature` for each `DkimSigning` of the options, in their order.

| Parent | Child number | Step |
|---|---|---|
| `dkim.sign` | k | `dkim.sign.signature` for the k-th `DkimSigning` |
| `dkim.sign.signature` | 1 | `dkim.sign.h`, the `h=` list |
| `dkim.sign.signature` | 2 | `dkim.sign.body_hash`, with the `body.*` steps as its children 1 to 6 |
| `dkim.sign.signature` | 3 | `dkim.header_hash`, with a `dkim.h_name` for each name in `h=` and the `dkim.signature_field` |
| `dkim.sign.signature` | 4 | `dkim.sign.request` |
| `dkim.sign.signature` | 5 | `dkim.sign.check` |
| `dkim.sign.signature` | 6 | `dkim.sign.field` |

### `dkim.sign`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | `[6]` |
| Parameters | `signatures`: count, the `DkimSigning` entries; `error`: keyword, when the outcome is `stopped`, the code of the `SignatureError` that stopped signing, such as `signature.signer_failed`; `limit`: keyword, when `error` is `signature.header_limit`, the `HeaderLimit` that stopped the splitter: `header_field_count`, `header_field_size` or `header_section_size` |
| Outcomes | `written`, `stopped` |
| Cites | `RFC 6376 §5` |
| English | "DKIM signing: {outcome}. Signatures: {signatures}."; " The error is {error}." |
| Requirement | DKS-001, DKS-002, DKS-005, SGN-004 |

### `dkim.sign.signature`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child k of `dkim.sign`, for the k-th `DkimSigning` |
| Parameters | `domain`: data, from the caller, `DkimSigning.domain` as given; `selector`: data, from the caller, `DkimSigning.selector` as given; `algorithm`: keyword, `rsa-sha256` or `ed25519-sha256`; `error`: keyword, when the outcome is `stopped`, the code of the `SignatureError` that stopped this signature, such as `signature.wrong_size` |
| Outcomes | `written`, `stopped` |
| Cites | `RFC 6376 §5` |
| English | "The signature by {domain} with the selector {selector}: {outcome}."; " The error is {error}." |
| Requirement | DKS-001, DKS-002 |

Each stopped signature keeps the code of its own error, so the trace holds the reason of every entry, while `SigningResults.dkim` and `dkim.sign` hold the error of the lowest entry that stopped. A header section stops every signature with the same error when it goes over a header limit, when its first line starts with a space or a tab (SGN-007), or when it doesn't have exactly one From field. No signature then has children. When `dkim.sign` is `written`, every signature is on the decided path. When it is `stopped`, only the lowest entry that stopped is on it, as that entry gives the error.

Below a signature, the step that gave its outcome is on the decided path: `dkim.sign.field` when the signature is written, `dkim.sign.request` when the signer failed, and `dkim.sign.check` when the signature has the wrong size or doesn't verify.

### `dkim.sign.h`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of `dkim.sign.signature` |
| Parameters | `names`: list of data, from the caller, the names in `h=`, in order; `oversigned`: count, the names that `h=` holds once more than the message has fields of that name |
| Outcomes | none |
| Cites | `RFC 6376 §5.4` |
| English | "h= names {names}." |
| Requirement | DKS-003, DKS-006 |

### `dkim.sign.body_hash`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of `dkim.sign.signature` |
| Parameters | `canonicalization`: keyword, `simple` or `relaxed`; `hash`: hash, the body hash that `bh=` gets; `octets`: count, the canonical octets hashed |
| Outcomes | none |
| Cites | `RFC 6376 §3.4.3`, `RFC 6376 §3.4.4`, `RFC 6376 §3.7` |
| English | "The body hash, with {canonicalization} canonicalization over {octets} octets: {hash}." |
| Requirement | DKS-004, TRC-010 |

### `dkim.sign.request`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 4 of `dkim.sign.signature` |
| Parameters | `algorithm`: keyword, `rsa-sha256` or `ed25519-sha256`; `hash`: hash, the SHA-256 hash that the signer gets (SGN-002) |
| Outcomes | `answered`, `failed` |
| Cites | `RFC 6376 §3.3`, `RFC 8463 §3` for `ed25519-sha256` |
| English | "The signer got the hash {hash}: {outcome}." |
| Requirement | SGN-001, SGN-002, SGN-004 |

The trace leaves out the signer's description of a failure, which only the `SignatureError` holds (SEC-002).

### `dkim.sign.check`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 5 of `dkim.sign.signature`, when the signer answered with a signature |
| Parameters | `size`: count, the octets of the signature; `expected`: count, the octets its algorithm and key give; `verified`: boolean, present when `verify` is on in the signing options and the signature has the expected size, as verification runs only then |
| Outcomes | `passed`, `wrong_size`, `not_verified` |
| Cites | none |
| English | "The signature has {size} octets, and {expected} are expected: {outcome}." |
| Requirement | SGN-004, SGN-006 |

### `dkim.sign.field`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 6 of `dkim.sign.signature` |
| Parameters | `field`: data, from the caller, the DKIM-Signature field that assaytrum writes, in the form the signing caller asked for (STR-009) |
| Outcomes | none |
| Cites | `RFC 6376 §3.5` |
| English | "The field to add: {field}" |
| Requirement | DKS-005, STR-009 |

## DKIM2 signing

The steps of DKIM2 signing (draft-12 §12), as [DKIM2](design/dkim2.md#signing) describes them. STEP-269 to STEP-282 and the signing scenarios check them. No step holds a byte of a private key (SEC-002).

### The DKIM2 signing tree

The checks that signing shares with verification have the codes and the children of [DKIM2 verification](#dkim2-verification) ([ADR 0118](../adr/0118-dkim2-signing-records-the-checks-it-shares-with-verification-under-the-trace-codes-of-verification.md)). Their position below `[7]` tells that they come from signing.

| Parent | Child number | Step |
|---|---|---|
| `dkim2.sign` | 1 | `dkim2.fields`, the DKIM2 fields of the message as the signing caller gave it, when it has any. A null body recipe breaks no rule here (DK2-015) |
| `dkim2.sign` | 2 | `dkim2.custody`, the chain of custody over the earlier signatures and the new one, which has the highest `i=`. The new signature records the outgoing envelope, so there is no envelope to compare it with, and no step has the child number 1 |
| `dkim2.sign` | 3 | `dkim2.from`, the From check of the version that the new signature covers, when signing adds a Message-Instance. It also appears when a header recipe of the message can't be undone |
| `dkim2.sign` | 4 | `dkim2.instance`, the hashes of the Message-Instance with the highest `m=` in the message, compared with those of the message to sign, or of the version that the revision rebuilds from it (DK2-014). It appears once the message has ended, unless signing stopped before |
| `dkim2.sign` | 5 | `dkim2.sign.instance`, the new Message-Instance, when signing adds one. It appears once the message has ended, unless signing stopped before |
| `dkim2.sign.instance` | 1 | `dkim2.header_hash`, the header hash of the message to sign |
| `dkim2.sign.instance` | 2 | `dkim2.body_hash`, the body hash of the message to sign, with the `body.*` steps as its children |
| `dkim2.sign.instance` | 2 + r | `dkim2.recipe` for the r-th recipe that the revision describes, with its steps |
| `dkim2.sign` | 6 | `dkim2.sign.signature`, the new DKIM2-Signature, once each signer has answered. It doesn't appear when signing stopped before it asked them |
| `dkim2.sign.signature` | s | `dkim2.sign.sig_set` for the signer of the s-th sig-set of `s=`, in the order of the field |

A check that finds a fault stops signing, and is then on the decided path with the child that found the fault.

### `dkim2.sign`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | `[7]` |
| Parameters | `signers`: count, the signers of `Dkim2Signing.groups`; `error`: keyword, when the outcome is `stopped`, the code of the `SignatureError` that stopped signing, such as `signature.custody_broken`; `limit`: keyword, when `error` is `signature.header_limit`, the `HeaderLimit` that stopped the splitter, or when `error` is `signature.limit`, the limit of `Limits` that a new field goes over |
| Outcomes | `written`, `stopped` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §12` |
| English | "DKIM2 signing: {outcome}. Signers: {signers}."; " The error is {error}."; " The limit is {limit}." |
| Requirement | DK2-003, DK2-015, DK2-016, SGN-004 |

The step is on the decided path. When a header limit, a folded first line or the exploded flag on a first signature stops signing, the step is the only one that says so. The signer's description of a failure stays out of the trace (SEC-002).

### `dkim2.sign.instance`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 5 of `dkim2.sign`, when signing adds a Message-Instance and the message has ended |
| Parameters | `number`: number, `m=` of the new field; `field`: data, from the caller, when the outcome is `written`, the Message-Instance field that assaytrum writes, in the form the signing caller asked for (STR-009) |
| Outcomes | `written`; `stopped`, when signing writes no field |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §9`, `draft-ietf-dkim-dkim2-spec-12 §12.1` |
| English | "The new Message-Instance field {number}: {outcome}."; " The field to add: {field}" |
| Requirement | DK2-003, DK2-014, STR-009 |

The step is on the decided path when the field is written. When signing stops, it is on the path only if the new field is the reason: a body recipe copies a line past the end of the message, or the field goes over a limit, which `dkim2.sign` names.

The steps of the body recipe can differ from those in the field. Where a `c` step copies an empty line at the end of the body, or a last line with no CRLF that other lines follow, verifiers could read draft-12 §5.2 in two ways, so the field gives that line in a `d` or `u` step ([ADR 0008](../adr/0008-dkim2-recipe-line-numbers-count-the-raw-body.md), [ADR 0087](../adr/0087-a-dkim2-copy-step-emits-each-line-with-crlf-also-a-last-line-that-has-none.md)). The `dkim2.raw_line` or `dkim2.added_line_ending` under the step names the line.

### `dkim2.sign.signature` and `dkim2.sign.sig_set`

| Field | `dkim2.sign.signature` | `dkim2.sign.sig_set` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 6 of `dkim2.sign`, when signing asked the signers | Child s of `dkim2.sign.signature`, for the signer of the s-th sig-set of `s=` |
| Parameters | `number`: number, `i=` of the new field; `instance`: number, its `m=`; `domain`: data, from the caller, its `d=`; `hash`: hash, the SHA-256 hash of the signing input (draft-12 §12.8); `set`: count, when the outcome is `stopped`, the child number of the first `dkim2.sign.sig_set` whose outcome isn't `signed`; `field`: data, from the caller, when the outcome is `written`, the DKIM2-Signature field that assaytrum writes, in the form the signing caller asked for (STR-009) | `group`: count, the `sig-any` group that holds the set, counted from 1 in the order of `s=`; `selector`: data, from the caller, the selector as the field holds it; `algorithm`: keyword, `rsa-sha256`, `ed25519-sha256`, `nistp384-sha384` or `mldsa44`. When the signer answered with a signature: `size`: count, the octets of the signature; `expected`: count, the octets its algorithm and key give; `verified`: boolean, present when `verify` is on in the signing options and the signature has the expected size, as verification runs only then |
| Outcomes | `written`, `stopped` | `signed`; `failed`, when the signer answered with a failure; `wrong_size`; `not_verified` |
| Cites | `draft-ietf-dkim-dkim2-spec-12 §10`, `draft-ietf-dkim-dkim2-spec-12 §12.8` | `draft-ietf-dkim-dkim2-spec-12 §3.2` for `rsa-sha256`, `draft-ietf-dkim-dkim2-spec-12 §3.3` for `ed25519-sha256`, `draft-ietf-dkim-dkim2-spec-12 §3.4` for `nistp384-sha384` or `draft-ietf-dkim-dkim2-spec-12 §3.5` for `mldsa44` |
| English | "The new DKIM2-Signature field {number} for Message-Instance {instance} and d={domain}: {outcome}."; " The SHA-256 hash of its signing input is {hash}."; " Child {set} decided."; " The field to add: {field}" | "The signer {selector} with {algorithm}, in group {group}: {outcome}."; " The signature has {size} octets, and {expected} are expected." |
| Requirement | DK2-003, STR-009 | SGN-002, SGN-004, SGN-006, DK2-009 |

An `rsa-sha256` or `ed25519-sha256` signer signs `hash`. A `nistp384-sha384` signer signs the SHA-384 hash of the same input, and an `mldsa44` signer signs the input itself (draft-12 §3.2 to §3.5). If a verifier computes another hash, it read other Message-Instance or DKIM2-Signature fields than the signer did.

`dkim2.sign.signature` is on the decided path. When a signer stops signing, its `dkim2.sign.sig_set` is on the path too, the first one if there are more. The field needs each signature, so one signer without a signature stops signing, also when its group holds others (SGN-004).

## Header section

The steps of the header section that the checks or the signings of a call read, as [Header section](design/header-section.md) describes them. The slot `[8]` appears when DKIM, DKIM2, DMARC or signing runs, and a check that names a header step names it by its position. Scenarios STEP-120 to STEP-122 and the header field and canonicalization scenarios that name a trace step check them.

| Parent | Child number | Step |
|---|---|---|
| `header.section` | 1 | `header.bare_cr_lf` |
| `header.section` | 2 | `header.no_line_ending` |
| `header.section` | 3 | `header.rebuilt`, for fields that came one at a time |
| `header.section` | 3 + j | `header.malformed` for the j-th malformed line, in the order of the header section |

### `header.section`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | `[8]` |
| Parameters | `input`: keyword, `whole_message`, `header_section` or `header_field`, the call that gave it; `fields`: count, the header fields; `malformed`: count, the malformed lines; `limit`: keyword, when the outcome is `permerror`, the `HeaderLimit` that stopped the splitter: `header_field_count`, `header_field_size` or `header_section_size` |
| Outcomes | `split`, `permerror` |
| Cites | `RFC 5322 §2.2` |
| English | "The header section was split. Header fields: {fields}, malformed lines: {malformed}." when the outcome is `split`; "The header section reached the limit {limit}." |
| Requirement | HDR-001, HDR-004, SAF-002 |

### `header.bare_cr_lf`

| Field | Value |
|---|---|
| Kind | `caution` |
| Position | Child 1 of `header.section`, when the header section holds a bare CR or LF |
| Parameters | `cr`: count; `lf`: count; `places`: list of places in the raw header section, the first ones up to `trace_place_count`; `cut_short`: boolean |
| Outcomes | none |
| Cites | `RFC 5322 §2.2`, `RFC 5321 §2.3.8`, and also `RFC 6376 §5.3` when DKIM signing runs in the call, and `draft-ietf-dkim-dkim2-spec-12 §17` when DKIM2 signing runs |
| English | "The header section holds bare CR and LF octets, which stay part of their lines. CR: {cr}, LF: {lf}." |
| Requirement | HDR-012, [ADR 0051](../adr/0051-a-bare-cr-or-lf-in-the-header-section-is-an-octet-of-the-line-that-holds-it.md) |

### `header.no_line_ending`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of `header.section`, when the input ended inside the last line of the header section |
| Parameters | `line`: count, the line, from 1, counting each line of a folded field |
| Outcomes | none |
| Cites | `RFC 5322 §2.2` |
| English | "Line {line}, the last of the header section, has no line ending. Canonicalization ends it with CRLF." |
| Requirement | HCN-008, [ADR 0030](../adr/0030-a-last-header-line-without-a-line-ending-is-a-header-field-that-canonicalization-ends-with-crlf.md) |

### `header.rebuilt`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 3 of `header.section`, when the fields came one at a time |
| Parameters | `folds`: keyword, `lf` or `crlf`, from `field_form`; `leading_space`: keyword, `removed` or `kept`, from `field_form`; `assumed`: count, the fields that got one SP after the colon because the receiving side removed it |
| Outcomes | none |
| Cites | none |
| English | "The fields were rebuilt from their names and values. Fields that got one space after the colon: {assumed}." |
| Requirement | STR-008 |

### `header.malformed`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 3 + j of `header.section`, for the j-th malformed line |
| Parameters | `raw`: data, from the sender, the line as it arrived; `line`: count, the line, from 1, counting each line of a folded field |
| Outcomes | none |
| Cites | `RFC 5322 §2.2` |
| English | "Line {line} isn't a header field: {raw}" |
| Requirement | HDR-004, [ADR 0010](../adr/0010-header-parsers-follow-the-abnf-and-never-repair-input.md) |

## Body

The steps that describe a body under a body hash step (TRC-010, [ADR 0041](../adr/0041-the-trace-records-places-in-the-body-and-a-separate-api-streams-the-canonical-body.md)). They hold places, counts and flags, never body content. A place has the members of [The body](trace-format.md#the-body). Lists of places stop at the limit `trace_place_count`, and `cut_short` says when they did (TRC-005). Under `dkim2.body_hash`, each step also cites `draft-ietf-dkim-dkim2-spec-12 §6.1`.

### `body.cut`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 1 of a body hash step, when the signature has `l=` and the body is longer. Signing writes no `l=` (DKS-004) |
| Parameters | `place`: place, where the `l=` cut falls |
| Outcomes | none |
| Cites | `RFC 6376 §3.5` |
| English | "l= cuts the body at {place}." |
| Requirement | TRC-010, DKV-006 |

### `body.empty_lines`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 2 of a body hash step, when the body ends with empty lines |
| Parameters | `place`: place, where the first empty line at the end starts; `lines`: count, the empty lines |
| Outcomes | none |
| Cites | `RFC 6376 §3.4.3`, `RFC 6376 §3.4.4`, and also `draft-ietf-dkim-dkim2-spec-12 §6.1` under `dkim2.body_hash` |
| English | "The empty lines at the end, from {place}, aren't hashed. Their number: {lines}." |
| Requirement | TRC-010 |

### `body.crlf_added`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | Child 3 of a body hash step, when canonicalization added a CRLF at the end |
| Parameters | none |
| Outcomes | none |
| Cites | `RFC 6376 §3.4.3`, `RFC 6376 §3.4.4`, and also `draft-ietf-dkim-dkim2-spec-12 §6.1` under `dkim2.body_hash` |
| English | "Canonicalization added a CRLF at the end of the body." |
| Requirement | TRC-010 |

### `body.wsp_runs` and `body.wsp_trailing`

| Field | `body.wsp_runs` | `body.wsp_trailing` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | Child 4 of a body hash step, when `relaxed` changed the body that way | Child 5 of a body hash step, when `relaxed` changed the body that way |
| Parameters | `count`: count; `places`: list of places, the first ones; `cut_short`: boolean | `count`: count; `places`: list of places, the first ones; `cut_short`: boolean |
| Outcomes | none | none |
| Cites | `RFC 6376 §3.4.4` | `RFC 6376 §3.4.4` |
| English | "Relaxed canonicalization turned each run of white space into one space. Runs: {count}." | "Relaxed canonicalization removed the white space at the end of lines. Lines: {count}." |
| Requirement | TRC-010 | TRC-010 |

### `body.bare_cr_lf`

| Field | Value |
|---|---|
| Kind | `caution` |
| Position | Child 6 of a body hash step, when the body holds a bare CR or LF |
| Parameters | `cr`: count; `lf`: count; `places`: list of places, the first ones; `cut_short`: boolean |
| Outcomes | none |
| Cites | `RFC 5322 §2.3`, `RFC 5321 §2.3.8`, and also `draft-ietf-dkim-dkim2-spec-12 §6.1` under `dkim2.body_hash` and `RFC 6376 §5.3` under `dkim.sign.body_hash` |
| English | "The body holds bare CR and LF octets, which canonicalization keeps as octets. CR: {cr}, LF: {lf}." |
| Requirement | STR-011, [ADR 0037](../adr/0037-the-core-takes-crlf-line-endings-only-and-a-bare-cr-or-lf-in-the-body-is-an-octet.md) |

## Domain names

A step that reads a domain name converts it to its lookup form (ADS-002) and checks it against the limits of ADS-004. When the name fails, the step names the rule it broke with one of the keywords below. Scenarios DOM-004 to DOM-008, DOM-010 and DOM-018 to DOM-024 check them.

### Domain name rules

The rules from `a_label` to `bidi` apply only to a label that holds a non-ASCII character or begins with `xn--` in any case. Any other label stays as written ([ADR 0014](../adr/0014-assaytrum-looks-up-header-domains-as-written-whatever-ascii-they-hold.md)), and the rules from `empty_label` to `name_length` apply to every label and to the whole name. A label that begins with `xn--` is decoded first, and the rules from `not_nfc` to `bidi` apply to the decoded label. A label that begins with `xn--` and holds more than 63 octets breaks `label_length` without being decoded, and doesn't make the name a Bidi domain name: no label that long has a lookup form, and decoding Punycode takes time quadratic in the length of the label ([ADR 0064](../adr/0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md)). The labels go from left to right, each checked against the rules in the order of the table, and the step names the first rule broken, so the trace doesn't depend on the order in which the code runs its checks (TRC-012).

| Keyword | A label breaks it when | Cites |
|---|---|---|
| `a_label` | It begins with `xn--` but isn't an A-label: its Punycode doesn't decode, it decodes to a string with no non-ASCII character, or the decoded label doesn't encode back to the same label | `RFC 5891 §5.3`, `RFC 5890 §2.3.2.1`, `RFC 3492 §6.2` |
| `not_nfc` | It isn't in Normalization Form C | `RFC 5891 §5.4` |
| `hyphens_3_4` | Its third and fourth characters are both `-` | `RFC 5891 §5.4` |
| `leading_combining_mark` | Its first character is a combining mark | `RFC 5891 §5.4` |
| `disallowed` | It holds a code point whose category is DISALLOWED | `RFC 5891 §5.4`, `RFC 5892 §3` |
| `unassigned` | It holds a code point that Unicode 12.0.0 leaves unassigned ([ADR 0055](../adr/0055-the-idna-tables-use-unicode-12-0-0.md)) | `RFC 5891 §5.4`, `RFC 5892 §2.10` |
| `contextj` | It holds a CONTEXTJ code point, ZERO WIDTH NON-JOINER or ZERO WIDTH JOINER, whose rule fails | `RFC 5891 §5.4`, `RFC 5892 Appendix A.1` or `RFC 5892 Appendix A.2` |
| `contexto` | It holds a CONTEXTO code point whose rule fails ([ADR 0057](../adr/0057-the-conversion-to-a-labels-runs-the-contexto-rules.md)) | `RFC 5891 §5.4`, and the rule's section, `RFC 5892 Appendix A.3` to `RFC 5892 Appendix A.9` |
| `bidi` | It breaks the Bidi Rule | `RFC 5891 §5.4`, `RFC 5893 §2` |
| `empty_label` | It is empty, other than the root after a final dot | `RFC 1035 §2.3.4` |
| `label_length` | Its lookup form has more than 63 octets | `RFC 1035 §2.3.4` |
| `name_length` | The whole name takes more than 255 octets on the wire: the octets of its labels in lookup form, a length octet before each, and the root | `RFC 1035 §2.3.4`, `RFC 1035 §3.1` |

A step that names a rule also gives `label`: count, the label that broke it, counted from 1 at the left, absent for `name_length`; and `code_point`: count, the scalar value of the first code point that broke it, for `leading_combining_mark`, `disallowed`, `unassigned`, `contextj` and `contexto`.

## DNS

A DNS lookup step holds one question and the answer to it, as the resolver gave it, under the step that read the answer (TRC-008). It never holds the question's identifier (DNS-007). The outcomes keep the names of the [snapshot](trace-format.md#snapshots) results. Scenarios RUN-004, RES-004, RES-020, RES-048, API-125 and STEP-080 to STEP-093 check them.

Each lookup code has these parameters first, then its records:

| Parameter | Type | Present | Meaning |
|---|---|---|---|
| `name` | data | always | The name asked, which has no final dot (DNS-008), from the parties of the value it was built from. A reverse name under `in-addr.arpa` or `ip6.arpa`, built from the client address, is from the sender |
| `description` | data, from DNS | when the outcome is `tempfail` and the resolver described the failure | The resolver's description, as it gave it (DNS-009) |
| `limit` | keyword | when the outcome is `tempfail` because the answer reached a limit | The limit, such as `answer_size` ([Limits](design/limits.md)) |

| Outcome | Meaning |
|---|---|
| `records` | Records found |
| `nxdomain` | The name doesn't exist |
| `nodata` | No records of the type asked |
| `tempfail` | A temporary failure (GEN-005) |

### `dns.txt`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | A child of the step that read the answer |
| Parameters | `name`: data; `description`: data, from DNS; `limit`: keyword; `records`: list of lists of data, from DNS, each record's strings in order and not joined (DNS-006) |
| Outcomes | `records`, `nxdomain`, `nodata`, `tempfail` |
| Cites | none |
| English | "TXT {name}: {outcome}."; " The resolver says {description}."; " The answer reached the limit {limit}." |
| Requirement | DNS-002, DNS-006, TRC-008 |

### `dns.a` and `dns.aaaa`

| Field | `dns.a` | `dns.aaaa` |
|---|---|---|
| Kind | `fact` | `fact` |
| Position | A child of the step that read the answer | A child of the step that read the answer |
| Parameters | `name`: data; `description`: data, from DNS; `limit`: keyword; `records`: list of addresses | `name`: data; `description`: data, from DNS; `limit`: keyword; `records`: list of addresses |
| Outcomes | `records`, `nxdomain`, `nodata`, `tempfail` | `records`, `nxdomain`, `nodata`, `tempfail` |
| Cites | none | none |
| English | "A {name}: {outcome}."; " The resolver says {description}."; " The answer reached the limit {limit}." | "AAAA {name}: {outcome}."; " The resolver says {description}."; " The answer reached the limit {limit}." |
| Requirement | DNS-002, DNS-006, TRC-008 | DNS-002, DNS-006, TRC-008 |

### `dns.mx`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | A child of the step that read the answer |
| Parameters | `name`: data; `description`: data, from DNS; `limit`: keyword; `preferences`: list of counts; `exchanges`: list of data, from DNS. The n-th preference and the n-th exchange form the n-th record, in the order of the answer |
| Outcomes | `records`, `nxdomain`, `nodata`, `tempfail` |
| Cites | none |
| English | "MX {name}: {outcome}."; " The resolver says {description}."; " The answer reached the limit {limit}." |
| Requirement | DNS-002, DNS-006, TRC-008 |

### `dns.ptr`

| Field | Value |
|---|---|
| Kind | `fact` |
| Position | A child of the step that read the answer |
| Parameters | `name`: data; `description`: data, from DNS; `limit`: keyword; `records`: list of data, from DNS, the names in the order of the answer |
| Outcomes | `records`, `nxdomain`, `nodata`, `tempfail` |
| Cites | none |
| English | "PTR {name}: {outcome}."; " The resolver says {description}."; " The answer reached the limit {limit}." |
| Requirement | DNS-002, DNS-006, TRC-008 |

## Hints

A hint is a labeled guess about the cause of a result, and it never changes the result (TRC-003). Each hint sits under the step that recorded the fact it rests on, and fires only when that fact holds. Facts, cautions and results cite the specifications they apply. A hint can also cite RFC 6377 and RFC 7960, which describe how mailing lists and other mediators change messages. A new hint comes with test cases that justify it. There are these five.

### `dkim.hint.body_changed`

| Field | Value |
|---|---|
| Kind | `hint` |
| Position | Child 9 of `dkim.body_hash` |
| Parameters | none |
| Outcomes | none |
| Cites | `RFC 6377 §3.3`, `RFC 7960 §3.1.2.1`, `RFC 7960 §3.2.3` |
| English | "A mediator may have changed the body after signing, such as a mailing list that added or removed lines or MIME parts, or an MTA that re-encoded 8-bit content as 7-bit." |
| Requirement | DKV-013 |

### `dkim.hint.list_header_change`

| Field | Value |
|---|---|
| Kind | `hint` |
| Position | Child 2 of `dkim.verification` |
| Parameters | `fields`: list of keywords, from `subject`, `reply-to` and `sender`, in that order |
| Outcomes | none |
| Cites | `RFC 6377 §3.3`, `RFC 7960 §3.2.3` |
| English | "A mailing list may have changed a signed header field: {fields}." |
| Requirement | DKV-012 |

### `dkim.hint.simple_header_change`

| Field | Value |
|---|---|
| Kind | `hint` |
| Position | Child 3 of `dkim.verification` |
| Parameters | none |
| Outcomes | none |
| Cites | `RFC 6376 §3.4`, `RFC 7960 §2.3`, `RFC 7960 §3.1.2.2` |
| English | "A relay may have refolded, re-spaced or rewritten a signed header field, which simple header canonicalization doesn't tolerate." |
| Requirement | DKV-014 |

### `dkim2.hint.quoted_local_part`

| Field | Value |
|---|---|
| Kind | `hint` |
| Position | Child 1 of `dkim2.envelope`, when MAIL FROM or a RCPT TO matched no path, and a path that the highest signature recorded differs from it only in the quoting of the local part: `mf=`, or the first such path of `rt=` |
| Parameters | `recorded`: data, from the sender, the local part that `mf=` or `rt=` recorded; `envelope`: data, from the sender, the local part in MAIL FROM or RCPT TO |
| Outcomes | none |
| Cites | `RFC 5321 §4.1.2`, `draft-ietf-dkim-dkim2-spec-12 §14.4` |
| English | "The local parts {recorded} and {envelope} differ only in quoting, and RFC 5321 §4.1.2 treats them as one mailbox." |
| Requirement | ADS-024 |

### `dmarc.hint.forwarded`

| Field | Value |
|---|---|
| Kind | `hint` |
| Position | Child 2 + n of `dmarc.alignment`, where the step checked n identifiers |
| Parameters | `spf`: position, the SPF result for MAIL FROM; `dkim`: position, the aligned DKIM signature that passed |
| Outcomes | none |
| Cites | `RFC 7960 §2.2`, `RFC 7960 §3.2.1` |
| English | "The message may have been forwarded by a mediator that kept the original MAIL FROM: SPF failed, but an aligned DKIM signature passed." |
| Requirement | DMC-009 |
