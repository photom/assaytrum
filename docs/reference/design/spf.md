# SPF

The rules of an SPF check (RFC 7208): `check_host()` from the identity to the result, the record grammar, the evaluation of each term, the counters and limits, macro expansion, the explanation of a `fail`, and what the trace records.

## Contents

- [Identities](#identities)
- [check_host()](#check_host)
- [Record grammar](#record-grammar)
- [Terms](#terms)
- [Evaluation without recursion](#evaluation-without-recursion)
- [Counters and limits](#counters-and-limits)
- [Macros](#macros)
- [Explanation](#explanation)
- [Results](#results)
- [Trace](#trace)

## Identities

| Kind | `<sender>` | `<domain>` | Runs when | Requirements |
|---|---|---|---|---|
| SPF MAIL FROM | The MAIL FROM mailbox, or `postmaster@` the HELO name when MAIL FROM is `<>` | Its domain | Always, once the envelope arrives | SPF-001, ADS-023, RFC 7208 §2.4 |
| SPF HELO | `postmaster@` the HELO name | The HELO name | Only for a valid multi-label domain name. Otherwise the result is `none` | SPF-002, ADS-023, RFC 7208 §2.3 |

`<ip>` is the client address of the envelope (VAL-102). Both identities share the check's question table, so a name asked by one is answered for both (DNS-007).

A `<domain>` that `check_host()` can't look up gives `none` at once (RFC 7208 §4.3, and §2.3 for the HELO identity): a MAIL FROM whose domain can't be read (ADS-031), a HELO name that doesn't parse (ADS-022), a domain that is an address literal (RFC 5321 §4.1.3), a name with no lookup form, or a single label. The `spf.domain_invalid` step names the case: the envelope parser's rule and offset, `domain_literal`, the domain name rule, or `single_label` ([Trace codes](../trace-codes.md#spfdomain_invalid)). Without a readable domain, the value stands as written for `<domain>` in the steps and in the result, and the identity step gives such a MAIL FROM as written for `<sender>` too.

SPF also checks the domain of a MAIL FROM that isn't a path ([ADR 0139](../../adr/0139-spf-checks-the-domain-of-a-mail-from-whose-local-part-doesnt-parse.md)):

| Part of such a MAIL FROM | Rule | Requirements |
|---|---|---|
| Its domain | What follows the last `@`, up to the `>` that ends the value | ADS-031 |
| Its local part | What stands before that `@`, after the `<` and a source route that parses. An empty one becomes `postmaster`, and any other stays as written in the macros | ADS-031, RFC 7208 §4.3 |
| No readable domain | `none`: the value is longer than `address_size`, doesn't begin with `<` or has no `@`, or the last `@` isn't followed by a domain or an address literal and the `>` that ends the value | ADS-031 |
| In the trace | The `spf.mail_from` step names the rule that MAIL FROM broke and the offset, when its domain could be read | ADS-031 |

## check_host()

```mermaid
flowchart TD
    start["check_host with ip, domain and sender"] --> valid{"domain has a lookup form within ADS-004"}
    valid -->|"no"| none1["none"]
    valid -->|"yes"| ask["TXT question for domain"]
    ask -->|"temporary failure"| temp["temperror"]
    ask -->|"no name, or no TXT records"| none2["none"]
    ask -->|"records"| select{"Records that begin with v=spf1"}
    select -->|"none"| none3["none"]
    select -->|"more than one"| perm1["permerror"]
    select -->|"one"| parse{"The whole record parses"}
    parse -->|"no"| perm2["permerror"]
    parse -->|"yes"| terms["Evaluate the mechanisms left to right"]
    terms -->|"a mechanism matches"| qual["The result its qualifier gives"]
    terms -->|"an error stops evaluation"| err["temperror or permerror"]
    terms -->|"nothing matches"| redir{"redirect= present and no all"}
    redir -->|"yes"| sub["check_host with the redirect target. none becomes permerror"]
    redir -->|"no"| neutral["neutral"]
    qual --> exp{"fail that becomes the identity's result, with exp="}
    exp -->|"yes"| explain["Fetch and expand the explanation"]
    exp -->|"no"| done["Result"]
    explain --> done
```

| Step | Rule | Requirements |
|---|---|---|
| Initial processing | A domain that isn't a valid multi-label domain name gives `none` | RFC 7208 §4.3, ADS-004, ADS-023 |
| Record lookup | A temporary failure gives `temperror`. No name or no TXT records gives `none` | RFC 7208 §4.4, GEN-005 |
| Record selection | A TXT record is an SPF record only if it begins with `v=spf1`, without regard to ASCII case, followed by a space or the end of the record. So `v=spf10` is none. No SPF record gives `none`, and more than one gives `permerror` | SPF-007, RFC 7208 §4.5, [ADR 0021](../../adr/0021-spf-reads-v-spf1-without-regard-to-case-and-allows-c-r-and-t-only-in-explanations.md) |
| Parse | The whole record, before the first term runs ([Record grammar](#record-grammar)) | REC-010 |
| Evaluation | Mechanisms left to right. Modifiers act only after them | RFC 7208 §4.6.2, REC-011 |
| Default | No match and no `redirect=` gives `neutral` | RFC 7208 §4.7 |
| Explanation | Only for a `fail` that becomes the identity's result ([Explanation](#explanation)) | REC-016 |

## Record grammar

The parser reads the whole record before the first term runs. A syntax error anywhere gives `permerror`, even in a term after `all` or after a term that would match (REC-010, RFC 7208 §4.6, §5.1).

| Part | Rule | Requirements |
|---|---|---|
| Space between terms | One or more spaces, and the record may end with spaces. Any other byte between terms, such as a tab, is a syntax error | REC-010, RFC 7208 §4.5, §4.6.1 |
| Byte that the grammar doesn't allow | A syntax error, such as a non-ASCII byte. It is no reason to drop the record | REC-001, RFC 7208 §3.1 |
| Name of a term | Without regard to case | REC-011, RFC 7208 §4.6.1 |
| Modifier | A term whose name is followed directly by `=` | REC-011, RFC 7208 §4.6.1 |
| `redirect` and `exp` | Each takes a `domain-spec` and appears at most once. A second one gives `permerror` | REC-011, RFC 7208 §6 |
| Other modifiers | Their value is a `macro-string`. They are ignored wherever and however often they appear, and the trace lists them. So `ip4=192.0.2.1` matches nothing and is no error | REC-011, RFC 7208 §4.6.1, §6 |
| Mechanism | Any other term. It is one of the eight of §5, with an optional qualifier. A qualifier before a modifier is a syntax error | REC-011, RFC 7208 §4.6.2 |
| `redirect=` beside `all` | No effect if the record has `all` anywhere | REC-011, RFC 7208 §5.1, §6.1 |
| Address of `ip4` | A dotted quad whose numbers have no leading zeros. An address with parts left out, such as `192.0.2`, is a syntax error | REC-012, RFC 7208 §5.6 |
| Address of `ip6` | A text form of RFC 4291 §2.2: `::` at most once, an optional dotted quad at the end, and no zone | REC-012, RFC 7208 §5.6 |
| CIDR length | No leading zeros. A length over 32 for IPv4 or over 128 for IPv6 gives `permerror`. The ABNF gives these ranges only in comments, on purpose, as the notes on erratum 4453 explain. `a` and `mx` take both lengths, as in `a/24//64` | REC-012, PAR-003, RFC 7208 §5.6 |
| `domain-spec` | It ends in a macro, or in a dot and a top label. One more dot after either is accepted, so `%{d}.` is a `domain-spec` | REC-013, RFC 7208 §7.1, §7.3, [ADR 0140](../../adr/0140-a-domain-spec-may-end-in-a-macro-and-a-dot.md) |
| Top label | Letters, digits and hyphens, with no hyphen at the start or the end, and not digits alone. So `a:localhost` and `a:192.0.2.1` are syntax errors | REC-013, RFC 7208 §7.1 |
| `%` | Followed by `{`, `%`, `_` or `-`. Anything else after it is a syntax error | REC-013, RFC 7208 §7.3 |
| Digit transformer | 0 is a syntax error. A number too large to hold counts as more parts than the value has | REC-013, PAR-003, RFC 7208 §7.3 |
| Macro letters `c`, `r`, `t` | A syntax error in any term. They stand only in the text of an [explanation](#explanation) | REC-013, RFC 7208 §7.2, [ADR 0021](../../adr/0021-spf-reads-v-spf1-without-regard-to-case-and-allows-c-r-and-t-only-in-explanations.md) |

## Terms

Every mechanism and modifier of RFC 7208 works (SPF-004).

| Mechanism | Questions | Matches when | Counts toward the 10 | Requirements |
|---|---|---|---|---|
| `all` | None | Always | No | RFC 7208 §5.1 |
| `include` | The questions of the inner `check_host()` | The inner result is `pass` | Yes | RFC 7208 §5.2 |
| `a` | A or AAAA, by the client's family | An address is in the CIDR range | Yes | REC-017 |
| `mx` | MX, then A or AAAA for each exchange, at most 10 | An address of an exchange is in the CIDR range. A name with no MX records gets no implicit MX (RFC 7208 §5.4) | Yes | REC-017 |
| `ptr` | PTR for the client, then A or AAAA for at most 10 names | A validated name is the target or below it. A DNS error on the PTR question matches nothing, and one on an address question skips that name. An answer over a limit such as `answer_size` counts as a DNS error here. RFC 7208 §5.5 tells domains not to publish `ptr`, and checks still have to support it | Yes | REC-017, SPF-004 |
| `ip4`, `ip6` | None | The client is in the range | No | REC-012 |
| `exists` | A, for either family | The answer has records | Yes | REC-017 |

| Inner result of `include` | Effect | Requirements |
|---|---|---|
| `pass` | Match | RFC 7208 §5.2 |
| `fail`, `softfail`, `neutral` | No match | RFC 7208 §5.2 |
| `temperror` | The outer result is `temperror` | RFC 7208 §5.2 |
| `permerror`, `none` | The outer result is `permerror` | RFC 7208 §5.2 |

### Target names

A target name over 253 characters after macro expansion loses labels from the left until it fits (DNS-008, RFC 7208 §7.3). The name then has to keep the limits of ADS-004: no empty label other than the root after a final dot, and no label over 63 octets. A name outside them has these effects (REC-015):

| Term | Effect | RFC 7208 |
|---|---|---|
| `a`, `mx`, `ptr`, `exists` | It matches nothing. It counts toward the 10 terms, and it is no void lookup, because no question goes out ([ADR 0022](../../adr/0022-an-spf-target-name-that-macro-expansion-makes-invalid-matches-nothing.md)) | §4.6.4 |
| `include`, `redirect` | `permerror` | §4.3, §5.2, §6.1 |
| `exp` | As if the record had no `exp=` | §6.2 |

The trace records the name and the rule it broke.

## Evaluation without recursion

`include` and `redirect` start an inner `check_host()`. The check keeps the frames on an explicit stack, so a deep chain uses no call stack (PAR-005), and the limit of 10 terms bounds its depth (RFC 7208 §4.6.4).

```mermaid
stateDiagram-v2
    [*] --> Lookup
    Lookup --> WaitAnswer : TXT question handed out
    WaitAnswer --> Parse : answer
    Parse --> Evaluate : record parses
    Evaluate --> WaitAnswer : a term needs an answer
    Evaluate --> Lookup : include or redirect pushes a frame
    Evaluate --> FrameDone : match, default or error
    Parse --> FrameDone : no record or a syntax error
    FrameDone --> Evaluate : pop the frame, map its result into the frame that pushed it
    FrameDone --> Explain : outermost frame gives fail, and the record that gave it has exp=
    FrameDone --> [*] : outermost frame done
    Explain --> [*]
```

Each frame holds its domain, its parsed record and the index of the next term, and all frames share the counters. A frame that takes its result from a `redirect` passes on the record that gave the result, so the explanation comes from the target's `exp=` (RFC 7208 §6.2). A frame that waits for an answer holds no other state, so answers can arrive in any order (CHK-003).

An `mx` or `ptr` term keeps what each address answer means for it, and not the answer, and so do the lookups of `%{p}` ([ADR 0101](../../adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md)). The term decides once each name before the one that decides has its answer, and `%{p}` picks a name once every name has its answer. When the trace records, the evaluation then lists the address question of each name whose step shows its answer, in the order of the MX or PTR answer, and waits for the check to hand those answers over ([Modules](modules.md#inside-the-check)). It records the steps with them and goes on after that, so each step still goes out after the steps it ran.

## Counters and limits

| Counter | Limit | Effect of reaching it | Requirements |
|---|---|---|---|
| Terms that cause DNS lookups: `include`, `a`, `mx`, `ptr`, `exists`, `redirect`. A term whose target holds `%{p}` still counts once | 10 | `permerror`, and the trace names the term | SPF-006, RFC 7208 §4.6.4 |
| Void lookups: answers with no name or no records. For `mx` and `ptr`, only the MX or PTR answer counts, never the address answers of the names in it. The lookups of `%{p}` never count | `spf_void_lookup_count`, 2 by default | `permerror` | SPF-006 |
| MX records for one `mx` | 10 | `permerror` | REC-017 |
| PTR names validated | The first 10 | The rest are ignored | REC-017 |
| Distinct DNS questions in the check | `dns_question_count` | `permerror`, except during the explanation of a `fail`, where it leaves the `fail` without one, with the reason `limit` (RFC 7208 §6.2) | SAF-002 |

A question asked twice is answered once and counts once for each term that asks it (DNS-007).

## Macros

Macros expand as RFC 7208 §7 says (SPF-005).

| Letter | Expands to | Requirements |
|---|---|---|
| `s`, `l`, `o` | The sender, its local part as written, its domain | ADS-023, [ADR 0015](../../adr/0015-spf-macros-expand-the-local-part-as-written.md) |
| `d` | The current `<domain>` | RFC 7208 §7.3 |
| `i` | The client address, IPv6 as dotted nibbles | RFC 7208 §7.3 |
| `p` | A validated name for the client: `<domain>` if it validated, otherwise the first validated subdomain of `<domain>`, otherwise the first validated name, in the order of the PTR answer. It is `unknown` if no name validated or the PTR question failed. The first 10 names of the PTR answer are validated, as for `ptr`, and an address error skips a name. Every answer is in before the pick. In an explanation, the target and the fetched text each run their own lookups | REC-014, RFC 7208 §5.5, §7.3 |
| `v` | `in-addr` or `ip6` | RFC 7208 §7.3 |
| `h` | The HELO name | RFC 7208 §7.3 |
| `c` | In explanations only: the client address, IPv6 in the form of RFC 5952 §4, one of the forms that §7.3 allows | REC-014 |
| `r` | In explanations only: the name of the receiving host that the verifying caller passes, or `unknown` without one | REC-014, RFC 7208 §7.3 |
| `t` | In explanations only: the verification time (TIM-001), in seconds since 1970 | REC-014, RFC 7208 §7.3 |

The `r` transformer reverses the parts, and a digit transformer then keeps that many parts from the right. An uppercase letter expands like the lowercase one, and each character outside the unreserved set of RFC 3986 §2.3 is then percent-encoded with uppercase hex digits (REC-014, RFC 3986 §2.1).

## Explanation

The explanation of a `fail` comes from the `exp=` of the record whose mechanism gave the `fail` (REC-016, RFC 7208 §6.2). After a `redirect`, that is the target's record, and the original's `exp=` doesn't apply. Under an `include`, a `fail` is no match, so an include target's `exp=` never applies.

`exp=` asks for one TXT record. The macros of its text expand as in a term, and `c`, `r` and `t` are allowed too (REC-014). Any of these leaves the result without an explanation:

- a DNS error, no record, or more than one record
- a non-ASCII byte in the text or in its expansion
- a control character other than a tab in the expansion, because the text of an SMTP reply can't hold one (RFC 5321 §4.2, [ADR 0138](../../adr/0138-an-spf-explanation-holds-only-characters-that-the-text-of-an-smtp-reply-can-hold.md))
- text that doesn't match `explain-string` (§7.1)

The trace marks the explanation as text from a third party (TRC-013).

## Results

Each identity gets one of the seven results of RFC 7208 §2.6 (SPF-003).

| Result | Reason the result carries | Requirements |
|---|---|---|
| `pass`, `fail`, `softfail`, `neutral` | The mechanism that matched and its position, or the default | GEN-004 |
| `none` | No valid domain, or no SPF record | RFC 7208 §4.3, §4.4, §4.5 |
| `temperror` | The question that failed, and the resolver's description or the limit the answer went over | GEN-005, DNS-009, SAF-004 |
| `permerror` | The syntax error and its offset, the limit and the term that reached it, or the include or redirect that gave it | REC-010, SPF-006 |

DMARC takes the MAIL FROM result as its SPF identifier, by its position (DMC-005).

## Trace

| Step | Code | Records | Requirements |
|---|---|---|---|
| The identity | `spf.helo`, `spf.mail_from` | The client, the sender and the domain, and the result | TRC-002 |
| Each `check_host()` | `spf.check_host`, with `dns.txt`, `spf.records`, `spf.record` and `spf.parse` | The domain, the question and answer, each record as published and as read, and the parse | TRC-008 |
| Each term | `spf.term`, with `spf.target` and the `dns.*` lookups | Its text, its expansion, its questions, the running counts, and whether it matched | TRC-002 |
| A limit | `spf.limit.lookups`, `spf.limit.void_lookups`, `spf.limit.mx`, `spf.limit.check` | The limit and the term that reached it, and for the first three the count. `spf.limit.check` names no term when the record's own TXT question reached the limit | SPF-006, SAF-002 |
| The default | `spf.default` | That no mechanism matched | RFC 7208 §4.7 |
| The explanation | `spf.explanation` | The text as fetched and as expanded, marked as from a third party | REC-016, TRC-013 |

[Trace codes](../trace-codes.md#the-spf-tree) gives the position of each step and the parameters of each code.
