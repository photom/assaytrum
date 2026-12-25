# Addresses and domain names

How assaytrum reads addresses from header fields and from the SMTP envelope, what it keeps of a local part and a domain name, how a domain name gets its lookup form, and how two of them compare. [Domain name rules](../trace-codes.md#domain-name-rules) lists the rules that a name can break, and [Parsers](parsers.md) the rules that every parser shares.

## Contents

- [Two parsers](#two-parsers)
- [Parts of an address](#parts-of-an-address)
- [Domain names](#domain-names)
- [Letters in a domain name](#letters-in-a-domain-name)
- [Header addresses](#header-addresses)
- [Envelope addresses](#envelope-addresses)
- [Addresses in the trace](#addresses-in-the-trace)

## Two parsers

A header field holds addresses in the grammar of RFC 5322, and the envelope in the grammar of RFC 5321. assaytrum has a parser for each, and both give the same parts, so a check can compare a domain from one with a domain from the other. DMARC alignment does (RFC 9989 §4.4), and so does the relaxed domain match of DKIM2 (draft-12 §7) (ADS-001).

| Input | Parser | Grammar | Requirements |
|---|---|---|---|
| A From header field | Header addresses | An address list, RFC 5322 §3.4 and §3.6.2 | ADS-010, ADS-012 |
| MAIL FROM and the decoded DKIM2 `mf=` | Envelope addresses | A Reverse-path, RFC 5321 §4.1.1.2 and §4.1.2 | ADS-020, ADS-024 |
| RCPT TO and each decoded path of the DKIM2 `rt=` | Envelope addresses | A Forward-path, RFC 5321 §4.1.1.3 and §4.1.2 | ADS-021, ADS-024 |
| The HELO or EHLO name | Envelope addresses | A Domain or an address literal, RFC 5321 §4.1.1.1 | ADS-022 |
| A DKIM `i=`, after dkim-quoted-printable decoding | Envelope addresses | An address whose local part may be empty, RFC 6376 §2.9 and §3.5 | ADS-013 |
| A property value of an Authentication-Results field in the form `local-part@domain` | Header addresses | The local part of RFC 5322 §3.4.1 with the UTF-8 of RFC 6531, RFC 8601 §2.2 | ADS-013 |

## Parts of an address

| Part | What assaytrum keeps | Requirements |
|---|---|---|
| Local part | The form in the input, and a value without its quoting: no quote characters, and no backslash of a quoted pair (RFC 5322 §3.2.4, RFC 5321 §4.1.2). The value also leaves out the comments and the folding white space that an obsolete local part allows between words (RFC 5322 §4.4) | ADS-006 |
| Domain name | The form in the input and the lookup form | ADS-002 |
| Literal | The form in the input: a domain literal of a header address (RFC 5322 §3.4.1), or an IPv4, IPv6 or general address literal of the envelope (RFC 5321 §4.1.3) | ADS-005 |

| Rule | Requirements |
|---|---|
| Local parts compare with their case kept (RFC 5321 §2.4), and a UTF-8 local part is never converted (RFC 6532 §3.2, RFC 6531 §3.3, draft-12 §18). DKIM2 compares them [as written](dkim2.md#the-envelope-comparison), quoting included | ADS-006 |
| A literal is no domain name. No check looks one up in the DNS, DKIM2 never matches one (draft-12 §7.2), and a literal gives DMARC [no author domain](dmarc.md#author-domain) | ADS-005 |
| The parsers accept addresses longer than the sizes that RFC 5321 §4.5.3.1 asks everyone to support, up to the [limits](limits.md#limits-of-a-check-or-a-signing), since that section asks for no limits where that is possible | ADS-007 |

## Domain names

```mermaid
flowchart LR
    written["Domain name as written"] --> split["Labels"]
    split --> ascii{"ASCII label without xn--"}
    ascii -->|"yes"| keep["Kept as written, with its case"]
    ascii -->|"no"| check["The checks of RFC 5891 §5.4 and RFC 5893"]
    check -->|"broken"| none["No lookup form. The trace names the rule"]
    check -->|"kept"| puny["A-label, by Punycode"]
    keep --> size["Label and name sizes"]
    puny --> size
    size -->|"too long"| none
    size --> lookup["Lookup form"]
```

| Rule | Requirements |
|---|---|
| Every DNS question and every comparison uses the lookup form (RFC 8616 §3, RFC 7208 §4.3, RFC 9989 §5.3.1, draft-12 §18) | ADS-002 |
| Each U-label becomes an A-label through the lookup protocol of RFC 5891 §5: the checks of §5.4 with the code points of RFC 5892 and RFC 8753, the contextual rules of RFC 5892 Appendix A for CONTEXTJ and CONTEXTO code points, and the bidirectional rule of RFC 5893, then Punycode (RFC 3492) | ADS-002, [ADR 0057](../../adr/0057-the-conversion-to-a-labels-runs-the-contexto-rules.md) |
| assaytrum converts with its own code, from tables computed for Unicode 12.0.0 | ADS-002, [ADR 0012](../../adr/0012-assaytrum-converts-domain-names-to-a-labels-with-its-own-rfc-5891-code.md), [ADR 0055](../../adr/0055-the-idna-tables-use-unicode-12-0-0.md) |
| A name in a DNS question has labels of 1 to 63 octets and at most 255 octets in all, in its lookup form (RFC 1035 §2.3.4). A name outside these sizes has no lookup form, and each check has a rule of its own for it, such as `none` for SPF (RFC 7208 §4.3) | ADS-004 |
| Two names compare in their lookup forms, without regard to ASCII case (RFC 5321 §2.4, RFC 4343, RFC 9989 §4.4) and without regard to a final dot, which stands for the root (RFC 1034 §3.1). A name with no lookup form equals no name | ADS-003 |
| The public function `lookup_form` gives a caller the lookup form of a name of its own, such as one from a configuration file or from a list of public suffixes, by the code that checks use. It maps no character, so an uppercase letter outside ASCII, as in `Ü.test`, is an error (RFC 5891 §5.4, RFC 5892 §2.2). The error names the label, the rule and the code point | ADS-009, [ADR 0135](../../adr/0135-a-public-function-gives-the-lookup-form-of-a-domain-name-and-its-error-names-the-broken-rule.md) |

## Letters in a domain name

The rules of [Domain names](#domain-names) hold for each name below. The characters that a label may hold depend on where the name comes from (ADS-008).

| Name | Labels | Requirements |
|---|---|---|
| The domain of a header address | Any ASCII that `dot-atom` allows, and UTF-8. A check looks the ASCII up as written, since a DNS label may hold any octets (RFC 5322 §3.4.1, RFC 6532 §3.2, RFC 2181 §11) | ADS-004, [ADR 0014](../../adr/0014-assaytrum-looks-up-header-domains-as-written-whatever-ascii-they-hold.md) |
| The domain of an envelope address | Letters, digits, hyphens and UTF-8 (RFC 5321 §4.1.2, RFC 6531 §3.3) | ADS-004 |
| The HELO or EHLO name | Letters, digits and hyphens. An internationalized name has to arrive in A-labels, so one with U-labels is malformed (RFC 8616 §4) | ADS-022 |
| DKIM `d=`, `s=` and the domain of `i=` | Letters, digits and hyphens (RFC 6376 §3.5). In an internationalized message also U-labels. The header hash takes the name as the field writes it (RFC 8616 §5) | ADS-008, HDR-006 |
| DKIM2 `d=` and `nd=` | Letters, digits and hyphens (draft-12 §2.13) | ADS-008 |
| A name that SPF reaches through a mechanism, a modifier or a macro | What [the record grammar](spf.md#record-grammar) and the macros give | ADS-008, REC-015 |
| A DMARC policy domain | The author domain, or a part of it | ADS-008 |

## Header addresses

The From field is the only header field whose addresses a check reads. DMARC takes [the author domain](dmarc.md#author-domain) from it, and DKIM2 checks that it [is Authentic](dkim2.md#the-from-check) (ADS-012).

| Rule | Requirements |
|---|---|
| The parser reads the field as an address list with groups (RFC 6854), comments and folding white space (RFC 5322 §3.2.2), quoted strings (§3.2.4), domain literals (§3.4.1), the obsolete forms of §4.4, and UTF-8 (RFC 6532 §3.2) | ADS-010 |
| It gives each mailbox in order, with the group that holds it, and ignores an obsolete route (RFC 5322 §4.4) | ADS-010 |
| Display names and comments stay raw, encoded words included. An addr-spec can't hold an encoded word (RFC 2047 §5), so no check needs one decoded | ADS-011, [ADR 0011](../../adr/0011-assaytrum-reads-no-mime-structure.md) |
| A message may arrive with more than one From field, although RFC 5322 §3.6 allows one. The parser reads each of them for the trace | ADS-012 |

## Envelope addresses

| Rule | Requirements |
|---|---|
| MAIL FROM is the null path `<>` or a path. The verifying caller passes it without its Mail-parameters, which the DKIM2 `mf=` leaves out too (draft-12 §10.5). SPF reads the domain of a value that is neither (ADS-031) | ADS-020 |
| RCPT TO is a path, or `<Postmaster>` without a domain, in any case of its letters (RFC 5321 §4.1.1.3) | ADS-021 |
| The parser accepts a source route and ignores it (RFC 5321 §4.1.2) | ADS-020 |
| The domain of a DKIM `i=` has to be the `d=` domain or a subdomain of it (RFC 6376 §6.1.1), which [DKIM](dkim.md#field-checks) checks | ADS-013 |

SPF builds its [two identities](spf.md#identities) from MAIL FROM and the HELO name, and DKIM2 [compares the envelope](dkim2.md#the-envelope-comparison) with `mf=` and `rt=`.

## Addresses in the trace

| Address | In the trace | Requirements |
|---|---|---|
| A mailbox of a From field | A [`dmarc.mailbox`](../trace-codes.md#dmarcmailbox) step with the From field that holds it, the local part and the domain as written, and the lookup form or the rule that the domain broke. A literal has no lookup form, and the outcome says so | ADS-030 |
| An SPF identity | The [`spf.mail_from` or `spf.helo`](../trace-codes.md#spfhelo-and-spfmail_from) step, with the `<sender>` and the `<domain>` that `check_host()` uses, or the value as written when no domain can be read from it. For a MAIL FROM that isn't a path, the step also has the rule that it broke and the offset | ADS-030, ADS-023 |
| A path of the envelope or of a DKIM2 field | As written, in the step of the check that reads it | ADS-030, ADS-024 |
