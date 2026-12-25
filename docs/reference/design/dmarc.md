# DMARC

The steps of a DMARC check in its two modes, RFC 9989 and RFC 7489: the author domain, policy discovery, the authenticated identifiers, alignment, the policy tag, test mode and the result. DMARC reports facts and applies no policy (GEN-006).

## Contents

- [Inputs](#inputs)
- [Flow](#flow)
- [Modes](#modes)
- [Author domain](#author-domain)
- [Policy discovery](#policy-discovery)
- [Public suffixes](#public-suffixes)
- [Record](#record)
- [Authenticated identifiers](#authenticated-identifiers)
- [Alignment](#alignment)
- [Unfinished results](#unfinished-results)
- [Policy tag and test mode](#policy-tag-and-test-mode)
- [Results](#results)
- [Trace](#trace)

## Inputs

```mermaid
flowchart LR
    spf["SPF result for MAIL FROM"] --> align["Identifier alignment"]
    dkim["DKIM results, one per signature"] --> align
    from["Author domain from the From header field"] --> align
    policy["DMARC policy discovery"] --> eval["DMARC evaluation"]
    align --> eval
    eval --> result["DMARC result and the published policy"]
```

DMARC builds on the results of SPF and DKIM, and asks DNS for the policy itself.

## Flow

```mermaid
flowchart TD
    from["From fields"] --> author{"One From field that parses, with one domain"}
    author -->|"several domains or fields, a literal or invalid domain next to them, a field that doesn't parse, or a header limit"| threat["threat"]
    author -->|"no From field, no mailbox, or one field of only literals"| na["Not applied, with the reason"]
    author -->|"yes"| disc["Policy discovery"]
    disc -->|"temporary failure"| temp1["temperror"]
    disc -->|"no DMARC Policy Record"| none["none"]
    disc -->|"a record"| ids["Authenticated identifiers from SPF and DKIM"]
    ids --> align["Alignment of each identifier with the author domain"]
    align -->|"an aligned identifier passed"| pass["pass"]
    align -->|"no aligned pass"| open{"An SPF or DKIM result with a temporary error could align"}
    open -->|"yes"| temp2["temperror"]
    open -->|"an organizational domain unknown"| temp2
    open -->|"no"| fail["fail"]
    pass --> tag["Policy tag, as published"]
    fail --> tag
    tag --> mode["Test mode"]
    mode --> result["DMARC result"]
```

The policy questions go out when the header section ends, so they resolve while the body arrives (DNS-005). DMARC finishes once SPF and DKIM have their results.

## Modes

The verifying caller picks one of the two specifications for each call, and RFC 9989 is the default (DMC-001, [ADR 0040](../../adr/0040-dmarc-supports-rfc-7489-and-dmarcbis-with-dmarcbis-the-default.md)).

| Step | RFC 9989, the default | RFC 7489 | Requirements |
|---|---|---|---|
| Policy discovery | `_dmarc.` the author domain, then the DNS tree walk of §4.10 | `_dmarc.` the author domain, then `_dmarc.` its organizational domain if different | DMC-003, REC-030 |
| Organizational domain | The tree walk of §4.10.2 | The public suffix that the verifying caller answers, plus one label | DMC-003, DMC-010, DMC-011 |
| Several records at one name | All discarded, and the walk goes on | Not applied | REC-030 |
| Tags read | `np`, `psd` and `t` beside the [tags of both modes](#record) | `pct`, `rf` and `ri` beside them | DMC-004, REC-031 |
| Test mode | `t=y` | `pct=0` | DMC-007 |
| Nonexistent subdomain | `np`, then `sp`, then `p`, with the A question of ADR 0076 | No `np` | REC-032 |

## Author domain

| Case | Outcome | Reason | Why | Requirements |
|---|---|---|---|---|
| One From field that parses, whose mailboxes all have one domain with a lookup form, compared without regard to case, such as `a@Void.TEST, b@void.test` or a U-label next to its A-label | DMARC goes on with that domain, as an A-label | None | RFC 9989 §5.3.1 needs exactly one domain | DMC-002, ADS-002, ADS-003 |
| One From field that names more than one domain | `threat` | `several_domains` | A reader may see the spoofed domain among them | DMC-002, ADS-012, RFC 9989 §11.5, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| More than one From field, whatever they hold | `threat` | `several_from_fields`, and `several_domains` when they name more than one domain | RFC 5322 §3.6 allows exactly one From field | DMC-002, ADS-012, RFC 5322 §3.6, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| A domain literal next to a domain that isn't a literal, with or without a lookup form | `threat` | `domain_literal` | A reader sees the other domain | DMC-002, ADS-005, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| A domain with no lookup form, alone or next to others, such as a U-label with an uppercase letter | `threat` | `no_lookup_form` | A reader still sees a domain, though DNS can't look it up | DMC-002, ADS-002, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| A From field that doesn't parse, alone or next to others, including one over the `comment_depth`, `mailbox_count` or `address_size` limit, or one whose domain ends in a dot | `threat` | `from_unparsable` | A reader may show a domain from it, as from `<ceo@bank.test` without its `>` | DMC-002, FLD-055, RFC 9989 §4.2, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| A header section that reaches `header_field_count`, `header_field_size` or `header_section_size` | `threat` | `header_limit`, with the limit, and the cases of the From fields read before it, if any | A From field may lie past the cut, and the sender controls the size | DMC-002, SAF-002, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| No From field | Not applied | `NoFrom` | No domain shows | DMC-002, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| One From field with no mailbox, such as an empty group | Not applied | `NoMailbox` | No domain shows | DMC-002, RFC 6854, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |
| One From field with only domain literals | Not applied | `DomainLiteral` | No domain that a domain owner could protect shows | DMC-002, ADS-005, [ADR 0075](../../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md) |

A readable domain is a domain with a lookup form, one that DMARC can look up. The case `domain_literal` holds when a domain literal sits next to any domain that isn't a literal, with or without a lookup form, since a mail reader shows that domain either way. A `threat` result names in `FromThreat` every case the From fields show: two From fields that name two domains set `several_from_fields` and `several_domains`. The `dmarc.author` step writes the reasons in snake case, such as `no_from` ([trace codes](../trace-codes.md#dmarcauthor)). assaytrum evaluates no policy for it and asks no DNS question, and the verifying caller decides what to do with the message. [Handle DMARC threats](../../how-to/handle-dmarc-threats.md) shows how to reject it, as RFC 9989 §11.5 allows.

## Policy discovery

```mermaid
sequenceDiagram
    participant Check
    participant Caller as Verifying caller
    Check->>Caller: TXT _dmarc.a.b.mail.void.test
    Caller-->>Check: no record
    Check->>Caller: TXT _dmarc.b.mail.void.test
    Caller-->>Check: no record
    Check->>Caller: TXT _dmarc.mail.void.test
    Caller-->>Check: one record with v=DMARC1, no psd
    Check->>Caller: TXT _dmarc.void.test
    Caller-->>Check: one record with v=DMARC1, no psd
    Check->>Caller: TXT _dmarc.test
    Caller-->>Check: no record
    Note over Check: the record of the organizational domain void.test applies, the one with the fewest labels, and its sp or np decides the policy for a subdomain
```

| Rule | Requirements |
|---|---|
| In RFC 9989 mode, the walk asks at most eight names: an author domain of more than eight labels jumps to its last seven after the first question | RFC 9989 §4.10 |
| In RFC 9989 mode, a record at the author domain applies. Otherwise the walk goes on past any record up to the top-level name, and stops early only at a record with `psd=y` or `psd=n` | RFC 9989 §4.10, §4.10.1 |
| The record of the organizational domain applies: a record with `psd=n`, else the record of the domain one label below a record with `psd=y`, or that `psd=y` record itself when that domain has none, else the record with the fewest labels | RFC 9989 §4.10.1, §4.10.2, Appendix B.4 |
| In RFC 7489 mode, the check first asks for the [public suffix](#public-suffixes) of the author domain, and asks no second name when the domain is its own organizational domain | DMC-011, RFC 7489 §6.6.3 |
| A temporary failure, or an unavailable public suffix that the result depends on, gives `temperror` | GEN-005, DMC-011 |

## Public suffixes

In RFC 7489 mode, an organizational domain comes from a public suffix, and the verifying caller answers the questions for it, as it answers DNS questions ([ADR 0077](../../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md)):

| Rule | Requirements |
|---|---|
| The check asks for the public suffix of each distinct domain whose organizational domain it may need. RFC 9989 mode asks no such question | DMC-010 |
| The question for the author domain comes first, as soon as the domain is known. Policy discovery and alignment need it | DMC-010, RFC 7489 §3.1, §6.6.3 |
| Once that answer has come, the check asks for the domains of the identifiers that [relaxed alignment](#alignment) looks up: the MAIL FROM domain, which is the HELO name when MAIL FROM is null, and the `d=` of each DKIM signature | DMC-010, RFC 7489 §3.1.1, §3.1.2 |
| RFC 7489 names no list, so the verifying caller answers from the list of its choice. The answer can name the list, for example by its date or a hash | DMC-010, RFC 7489 §3.2, Appendix A.6.1 |
| The answer gives the public suffix as a number of labels, from 1 to the number of labels in the domain. This number is the x of RFC 7489 §3.2 step 3. A number outside that range gives an error to the verifying caller | DMC-010, DMC-011, CHK-004 |
| The organizational domain is the last x + 1 labels of the domain. When x is the number of labels, the domain is its own organizational domain | DMC-011, RFC 7489 §3.2 step 4 |
| The verifying caller can answer that it has no public suffix, with a description of its own, which the trace records as given. The result is `temperror` if it depends on that organizational domain | DMC-010, DMC-011, GEN-005 |
| The trace records each question, its answer, the name of the list and the organizational domain, and a snapshot keeps the answers | DMC-011, DNS-004 |

## Record

A TXT record counts as a DMARC Policy Record only if its first tag is `v` with the value `DMARC1`, matched exactly (REC-030, RFC 9989 §4.7, RFC 7489 §6.3). [Modes](#modes) says what the check does with several records at one name.

| Part | Rule | Requirements |
|---|---|---|
| Tags | A name, `=` and a value, with `;` between tags. White space may stand around `;` and `=`, and before the first tag | REC-031, RFC 9989 §4.8, RFC 7489 §6.4, [ADR 0073](../../adr/0073-a-dmarc-record-may-start-with-white-space-and-a-piece-that-is-no-tag-is-skipped.md) |
| Case | Tag names keep their case. Keyword values, such as `reject`, are read without regard to case | REC-031, [ADR 0024](../../adr/0024-dmarc-tag-names-keep-their-case-white-space-around-a-value-is-not-part-of-it-and-a-repeated-tag-is-invalid.md) |
| Value | White space at either end isn't part of it. An empty value is invalid | REC-031, ADR 0024 |
| Repeated tag | Every copy is invalid | REC-031, ADR 0024 |
| Piece between semicolons that is no tag | It is skipped, and the rest of the record stands | REC-031, ADR 0073 |
| Tag that the mode doesn't read | It is ignored | REC-031, DMC-004, RFC 9989 §4.7 |

This table gives the tags that each mode reads (REC-031), and what the check takes when a tag is missing or invalid (REC-032).

| Tag | RFC 9989 | RFC 7489 | Value | When missing or invalid |
|---|---|---|---|---|
| `v` | Yes | Yes | `DMARC1`, as the first tag. A later `v` is ignored | The record is no DMARC Policy Record |
| `p` | Yes | Yes, anywhere after `v` | `none`, `quarantine` or `reject` | The rule below the table |
| `sp` | Yes | Yes | As for `p` | `p` when it is missing, the rule below the table when it is invalid |
| `np` | Yes | No | As for `p` | `sp` and then `p` when it is missing, the rule below the table when it is invalid |
| `adkim`, `aspf` | Yes | Yes | `r` or `s` | `r` |
| `fo` | Yes | Yes | `dmarc-fo` of RFC 9989 §4.8, or of RFC 7489 §6.4 | `0` |
| `psd` | Yes | No | `y`, `n` or `u` | `u` |
| `t` | Yes | No | `y` or `n` | `n` |
| `pct` | No | Yes | A number from 0 to 100 | `100` |
| `rf` | No | Yes | `afrf`, without regard to case, the one format in the registry of RFC 7489 §11. Another format makes the tag invalid | `afrf` |
| `ri` | No | Yes | A 32-bit unsigned number | `86400` |
| `rua`, `ruf` | Yes | Yes | URIs with a comma between them, at least one of them valid | No URIs |

A missing or invalid `p`, or an invalid `sp` or `np`, follows RFC 9989 §4.10.1, and RFC 7489 §6.6.3 has the same rule for `p` and `sp`. If `rua` holds at least one valid URI, the policy that applies is `none`, and the record's other valid tags keep their values. Otherwise DMARC isn't applied (REC-032, [ADR 0023](../../adr/0023-dmarc-follows-rfc-9989-section-4-10-1-for-invalid-policy-tags-and-section-4-7-for-nonexistent-subdomains.md)).

Each entry of `rua` and `ruf` is checked on its own against the URI grammar of RFC 3986 §3, in which DMARC requires commas and exclamation marks to be percent-encoded. White space may stand around each comma, and an obsolete size after the URI is ignored (REC-033, RFC 9989 §4.8, RFC 7489 §6.4). The trace records the URIs as published and marks each invalid entry. assaytrum sends no reports.

## Authenticated identifiers

| Identifier | Comes from | Source | Requirements |
|---|---|---|---|
| SPF | The domain of the SPF MAIL FROM check when it gives `pass`. With MAIL FROM `<>`, that is the HELO name. A MAIL FROM whose local part doesn't parse has a domain too (ADS-031) | Same check, an earlier result, or none (`dmarc_spf`) | DMC-005, RFC 9989 §4.4.2 |
| DKIM | The `d=` of each signature that gives `success` | Same check, earlier results, or none (`dmarc_dkim`) | DMC-005, RFC 9989 §4.4.1 |

A signature from a key with `t=y` counts like any other, and the result says when a pass rests only on such keys (DMC-008). An SPF result `temperror` for MAIL FROM and a signature with TEMPFAIL give no identifier. They are [unfinished results](#unfinished-results).

## Alignment

The check compares the domain of each authenticated identifier with the author domain, in the mode that `aspf` or `adkim` of the record sets (DMC-005):

| Mode | An identifier aligns when | Requirements |
|---|---|---|
| Strict, `aspf=s` or `adkim=s` | Its domain equals the author domain, in lookup form without regard to case | DMC-005, ADS-003 |
| Relaxed, the default | Its organizational domain equals the author domain's | DMC-005, RFC 9989 §4.10.2, RFC 7489 §3.1 |

An organizational domain is the domain itself or one of its parents, so relaxed alignment looks up an identifier's organizational domain only when the two can match (DMC-012).

```mermaid
flowchart TD
    id["An identifier in relaxed mode"] --> same{"Its domain is the author domain"}
    same -->|"yes"| al["aligned"]
    same -->|"no"| last{"The two domains end in the same label"}
    last -->|"no"| na1["not_aligned, with the rule different_last_label"]
    last -->|"yes"| aorg["The author domain's organizational domain"]
    aorg -->|"unknown"| unk["unknown, with the rule author_unknown"]
    aorg -->|"found"| below{"The identifier's domain is it or below it"}
    below -->|"no"| na2["not_aligned, with the rule outside"]
    below -->|"yes"| iorg["The identifier's organizational domain, compared"]
```

| Rule | Requirements |
|---|---|
| An identifier that ends in a different label can't align, whatever the walks find, so the check asks nothing for it | DMC-012, RFC 9989 §4.10.2, [ADR 0077](../../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) |
| The author domain's organizational domain comes first. An identifier outside it doesn't align, and the check asks nothing about its domain, so a sender can't turn `fail` into `temperror` with a domain whose questions fail | DMC-012, [ADR 0077](../../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) |
| When the author domain's organizational domain is unknown, an identifier that ends in the same label is unknown, and the check asks nothing about its domain | DMC-012, DMC-011, [ADR 0077](../../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md) |

Each alignment step names the identifier's result by its position, so a verifying caller that ran the checks one at a time can match them (DMC-005).

When SPF gives `fail` or `softfail` for MAIL FROM and an aligned DKIM signature passes, the trace adds a hint under the alignment step: a mediator that kept the original MAIL FROM may have forwarded the message (RFC 7960 §2.2, §3.2.1). The hint names the SPF result and the signature by their positions (DMC-009).

## Unfinished results

A temporary error can keep SPF or a DKIM signature from finishing. Without an aligned pass, DMARC looks at each such result, and gives `temperror` when one could align, because a later check of the same message might pass (RFC 9989 §5.3.6, RFC 7489 §6.6.2, [ADR 0134](../../adr/0134-dmarc-gives-temperror-when-spf-or-dkim-had-a-temporary-error-at-a-domain-that-could-align.md)).

```mermaid
flowchart TD
    res["An unfinished SPF or DKIM result, with no aligned pass"] --> same{"Its domain is the author domain"}
    same -->|"yes"| could["could_align"]
    same -->|"no"| strict{"Strict mode"}
    strict -->|"yes"| no0["not_aligned"]
    strict -->|"no"| last{"The two domains end in the same label"}
    last -->|"no"| no1["not_aligned, with the rule different_last_label"]
    last -->|"yes"| aorg["The author domain's organizational domain"]
    aorg -->|"unknown"| unk["unknown, with the rule author_unknown"]
    aorg -->|"found"| below{"The result's domain is it or below it"}
    below -->|"no"| no2["not_aligned, with the rule outside"]
    below -->|"yes"| could
```

| Rule | Requirements |
|---|---|
| The first of these decides: an aligned identifier that passed, an unfinished result that could align, an organizational domain that is unknown and was needed, and otherwise `fail` | DMC-013 |
| The check asks nothing about the domain of an unfinished result. A sender can't turn `fail` into `temperror` with a domain outside the author domain's organizational domain | DMC-013, DMC-012 |
| When an identifier that passed has the author domain itself, the check asks nothing for the unfinished results | DMC-013 |
| An SPF `permerror`, a signature with PERMFAIL and a limit of the check give no identifier and no unfinished result | DMC-013, SAF-002 |
| Earlier results that the verifying caller passes follow the same rules as results of this check | DMC-013, GEN-001 |

A sender can still name a subdomain of the author domain, or a selector below it, whose DNS doesn't answer, and get `temperror` in place of `fail`. [Handle DMARC temporary errors](../../how-to/handle-dmarc-temporary-errors.md) tells the verifying caller to defer such a message and never to treat it as a pass.

## Policy tag and test mode

```mermaid
flowchart TD
    rec["The record that applies"] --> where{"Found at the author domain"}
    where -->|"yes"| p["p"]
    where -->|"no"| np{"A valid np, in RFC 9989 mode"}
    np -->|"no"| sp["sp, then p"]
    np -->|"yes"| exists["A question at the author domain"]
    exists -->|"name not found"| npv["np"]
    exists -->|"records, or no records of that type"| sp
    exists -->|"temporary failure"| tf{"An aligned identifier passed"}
    tf -->|"yes"| und["pass, with the policy tag undetermined"]
    tf -->|"no"| temp["temperror"]
    tf -->|"alignment can't tell, or an unfinished result could align"| unk["temperror from alignment, with the policy tag undetermined"]
```

| Rule | Requirements |
|---|---|
| The result names the policy tag that applied with its published value, and lists every policy tag as published. Each identifier checked shows whether it aligned, or that its organizational domain is unknown | DMC-005, DMC-006, REC-032 |
| When the policy `none` comes from the [rule for a missing or invalid policy tag](#record), the result names the policy tag as `InvalidTag` | REC-032 |
| The A question goes out only when `np` can change the policy, as soon as the record is found | REC-032, [ADR 0076](../../adr/0076-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-when-the-result-rests-on-it.md) |
| When the A question fails and an organizational domain that relaxed alignment needed is unknown, assaytrum can't tell whether the message fails, so the result doesn't rest on the A answer. The result is `temperror` with alignment's reason, and the policy tag is undetermined | RFC 9989 §5.3.6, [ADR 0076](../../adr/0076-dmarc-asks-whether-the-author-domain-exists-when-np-can-change-the-policy-and-needs-the-answer-only-when-the-result-rests-on-it.md) |
| When the A question fails and an unfinished result could align, the result is `temperror` with that result as its reason, and the policy tag is undetermined | DMC-013, [ADR 0134](../../adr/0134-dmarc-gives-temperror-when-spf-or-dkim-had-a-temporary-error-at-a-domain-that-could-align.md) |
| When DMARC isn't applied under RFC 9989 §4.10.1, the result lists the policy tags as published, and has no test mode and no alignment | REC-032, DMC-006, DMC-007 |
| Test mode comes from `t=y` (RFC 9989 §4.7), or from `pct=0` in RFC 7489 mode, as RFC 9989 Appendix A.6 pairs them. assaytrum samples nothing | DMC-007, [ADR 0020](../../adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md) |
| In RFC 7489 mode, any other `pct` value reads as if `pct` were absent, which means 100, because receivers seldom applied such values accurately (RFC 9989 Appendix A.6). The trace records the value as published, and says that assaytrum supports only 0 and 100 | DMC-007 |
| assaytrum computes no other policy. The verifying caller decides what to do with the message | DMC-006, GEN-006 |

## Results

| Outcome | When | Requirements |
|---|---|---|
| `pass` | An aligned SPF or DKIM identifier passed | RFC 9989 §5.3.5, DMC-006 |
| `fail` | A record applies, no identifier aligned with a pass, and no unfinished result could align | RFC 9989 §5.3.5, DMC-013 |
| `none` | No DMARC Policy Record | DMC-006 |
| `temperror` | A question needed for the result failed, a public suffix needed for it is unavailable, or SPF or DKIM had a temporary error at a domain that could align | GEN-005, DMC-011, DMC-013, REC-032 |
| `permerror` | A step of DMARC reached a limit, such as `dns_question_count` | SAF-002 |
| `threat` | The From fields give no single readable domain: more than one domain or From field, a literal, a domain with no lookup form, a field that doesn't parse, or a header limit | DMC-002, RFC 9989 §11.5, SAF-002 |
| Not applied | No From field, a group with no mailbox, one From field with only domain literals, an invalid policy tag with no valid `rua`, or in RFC 7489 mode more than one record at a name | DMC-002, REC-030, REC-032 |

Each result carries a `DmarcReason` that names the case of this table: the identifier that aligned and passed, the question that failed, the domain without a public suffix, the unfinished SPF or DKIM result, the limit, the cases of a threat, or why DMARC wasn't applied (GEN-004). [Authentication-Results](authentication-results.md#dmarc) maps each reason to a result value.

## Trace

| Step | Code | Records | Requirements |
|---|---|---|---|
| Author domain | `dmarc.author`, with a `dmarc.mailbox` for each mailbox | The From fields, each mailbox and its domain in both forms, the domains found and the case that applied | DMC-002, ADS-030 |
| The result | `dmarc.result` | The outcome and the reason | DMC-006, GEN-004 |
| Policy discovery | `dmarc.discovery`, with `dmarc.suffix`, `dmarc.query`, `dns.txt` and `dmarc.txt_record` | Each question and answer, each public suffix question and answer, the records kept and dropped | TRC-008, DMC-011 |
| The record | `dmarc.record` and `dmarc.tag` | Each tag as published, with its byte range, and why assaytrum ignored or rejected it | REC-031, REC-032, REC-033 |
| Alignment | `dmarc.alignment`, with `dmarc.org_domain` and `dmarc.identifier` | Each identifier, its mode, its organizational domain and the result it came from | DMC-005 |
| Unfinished results | `dmarc.unfinished`, under `dmarc.alignment` | Without an aligned pass, each unfinished result, its mode, and whether it could align | DMC-013 |
| Policy | `dmarc.policy`, with `dns.a` and `dmarc.pct_ignored` | The tag that applied, the existence question, test mode, an ignored `pct` | DMC-006, DMC-007 |
| Hints | `dmarc.hint.forwarded` | The forwarding hint of DMC-009 | DMC-009 |

[Trace codes](../trace-codes.md#the-dmarc-tree) gives the position of each step and the parameters of each code.

Once DMARC has its result, it records the steps that show its answers, from the answers that the check hands over ([Modules](modules.md#inside-the-check)): the steps under `dmarc.discovery`, then the steps from `dmarc.record` to `dmarc.result`, with the `dmarc.query` steps under each `dmarc.org_domain` and the `dns.a` step of the existence question.
