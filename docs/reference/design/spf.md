# SPF

The steps of an SPF check (RFC 7208): `check_host()` from the identity to the result, the evaluation of each term, the counters and limits, macro expansion, and what the trace records. [Requirements](../requirements.md#spf-rfc-7208) give the rules, and [DNS records](../requirements.md#dns-records) the record grammar.

## Contents

- [Identities](#identities)
- [check_host()](#check_host)
- [Terms](#terms)
- [Evaluation without recursion](#evaluation-without-recursion)
- [Counters and limits](#counters-and-limits)
- [Macros](#macros)
- [Results](#results)
- [Trace](#trace)

## Identities

| Kind | `<sender>` | `<domain>` | Runs when | Requirements |
|---|---|---|---|---|
| SPF MAIL FROM | The MAIL FROM mailbox, or `postmaster@` the HELO name when MAIL FROM is `<>` | Its domain | Always, once the envelope arrives | SPF-001, ADS-023, RFC 7208 §2.4 |
| SPF HELO | `postmaster@` the HELO name | The HELO name | Only for a valid multi-label domain name. Otherwise the result is `none` | SPF-002, ADS-023, RFC 7208 §2.3 |

`<ip>` is the client address of the envelope (VAL-102). Both identities share the check's question table, so a name asked by one is answered for both (DNS-007).

A `<domain>` that `check_host()` can't look up gives `none` at once (RFC 7208 §4.3, and §2.3 for the HELO identity): MAIL FROM or a HELO name that doesn't parse (ADS-020, ADS-022), a domain that is an address literal (RFC 5321 §4.1.3), a name with no lookup form, or a single label. The `spf.domain_invalid` step names the case: the envelope parser's rule and offset, `domain_literal`, the domain name rule, or `single_label` ([Trace codes](../trace-codes.md#spfdomain_invalid)). A value that doesn't parse stands as written for `<domain>` in the steps and in the result, and when MAIL FROM doesn't parse, the identity step gives it as written for `<sender>` too.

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
| Record selection | `v=spf1` without regard to ASCII case, then a space or the end. More than one record gives `permerror` | SPF-007 |
| Parse | The whole record, before the first term runs. A syntax error anywhere gives `permerror` | REC-010 to REC-013 |
| Evaluation | Mechanisms left to right. Modifiers act only after them | RFC 7208 §4.6.2, REC-011 |
| Default | No match and no `redirect=` gives `neutral` | RFC 7208 §4.7 |
| Explanation | Only for a `fail` that becomes the identity's result, from the `exp=` of the record whose mechanism gave it. After a `redirect`, that is the target's record, and the original's `exp=` doesn't apply. Under an `include`, a `fail` is no match, so an include target's `exp=` never applies. Any problem leaves the result without one | REC-016, RFC 7208 §6.2 |

## Terms

| Mechanism | Questions | Matches when | Counts toward the 10 | Requirements |
|---|---|---|---|---|
| `all` | None | Always | No | RFC 7208 §5.1 |
| `include` | The questions of the inner `check_host()` | The inner result is `pass` | Yes | RFC 7208 §5.2 |
| `a` | A or AAAA, by the client's family | An address is in the CIDR range | Yes | REC-017 |
| `mx` | MX, then A or AAAA for each exchange, at most 10 | An address of an exchange is in the CIDR range | Yes | REC-017 |
| `ptr` | PTR for the client, then A or AAAA for at most 10 names | A validated name is the target or below it. A DNS error on the PTR question matches nothing, and one on an address question skips that name. An answer over a limit such as `answer_size` counts as a DNS error here | Yes | REC-017, SPF-004 |
| `ip4`, `ip6` | None | The client is in the range | No | REC-012 |
| `exists` | A, for either family | The answer has records | Yes | REC-017 |

| Inner result of `include` | Effect | Requirements |
|---|---|---|
| `pass` | Match | RFC 7208 §5.2 |
| `fail`, `softfail`, `neutral` | No match | RFC 7208 §5.2 |
| `temperror` | The outer result is `temperror` | RFC 7208 §5.2 |
| `permerror`, `none` | The outer result is `permerror` | RFC 7208 §5.2 |

A target name that macro expansion makes invalid matches nothing, and still counts toward the 10 terms ([ADR 0022](../../adr/0022-an-spf-target-name-that-macro-expansion-makes-invalid-matches-nothing.md), REC-015).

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

| Letter | Expands to | Requirements |
|---|---|---|
| `s`, `l`, `o` | The sender, its local part as written, its domain | ADS-023, [ADR 0015](../../adr/0015-spf-macros-expand-the-local-part-as-written.md) |
| `d` | The current `<domain>` | RFC 7208 §7.3 |
| `i` | The client address, IPv6 as dotted nibbles | RFC 7208 §7.3 |
| `p` | A validated name for the client, or `unknown`. The first 10 names of the PTR answer are validated, as for `ptr`, and an address error skips a name. Every answer is in before the pick. In an explanation, the target and the fetched text each run their own lookups | REC-014 |
| `v` | `in-addr` or `ip6` | RFC 7208 §7.3 |
| `h` | The HELO name | RFC 7208 §7.3 |
| `c`, `r`, `t` | In explanations only: the client address in text form, the receiving host, the verification time | REC-013, REC-014, [ADR 0021](../../adr/0021-spf-reads-v-spf1-without-regard-to-case-and-allows-c-r-and-t-only-in-explanations.md) |

The `r` transformer reverses the parts, and a digit transformer then keeps that many parts from the right. An uppercase letter percent-encodes the expansion (REC-014). A target name is cut from the left to 253 characters (DNS-008).

## Results

| Result | Reason the result carries | Requirements |
|---|---|---|
| `pass`, `fail`, `softfail`, `neutral` | The mechanism that matched and its position, or the default | GEN-004, SPF-003 |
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
