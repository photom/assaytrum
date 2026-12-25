# ADR 0135: A public function gives the lookup form of a domain name, and its error names the broken rule

- Status: Accepted
- Date: 2026-12-25
- Affects: the public API of the `assaytrum` crate, callers that compare domain names of their own with those of a check, and the documentation of suffix sources

## Context

A check gives its caller domain names in lookup form: in DNS questions, in public suffix questions and in `Domain::lookup` of the results. Each non-ASCII label is an A-label there, such as `xn--tda` for `ü` (ADS-002).

A caller often holds domain names of its own and compares them with these. A suffix source answers from a list, and the Public Suffix List writes its rules in Unicode. A milter reads domains from a configuration file. Before the comparison, the caller has to convert its names.

That conversion is more than Punycode. RFC 5891 §5.4 has the caller check the label against the tables of RFC 5892, the contextual rules and the Bidi Rule. assaytrum has this code ([ADR 0012](0012-assaytrum-converts-domain-names-to-a-labels-with-its-own-rfc-5891-code.md)), and only its checks can call it. A caller with a conversion of its own can get another form for the same name, for example because it maps characters first or has the tables of another Unicode version. Two names that are equal then compare as different, and nothing reports an error.

## Options considered

What the library offers:

- (a) Nothing. Each caller converts with code of its own.
- (b) A function from a domain name to its lookup form.
- (c) A function that says whether two domain names are the same.
- (d) A function from the lookup form back to Unicode.

What happens to the case of ASCII labels:

- (e) They stay as written, as in the names that a check gives.
- (f) The function lowercases the whole name.

What the error says:

- (g) That the name has no lookup form.
- (h) Which label breaks which rule, and with which code point.

## Decision

Options (b), (e) and (h).

- `lookup_form` takes the name as text and gives its lookup form. It runs the code that the checks run, so both sides get the same form.
- ASCII labels keep their case. An A-label comes out in lowercase (RFC 5891 §5.3). The caller compares without regard to ASCII case (ADS-003), and the documentation of the function and of the public suffix question says so.
- The function maps no character to another one. An uppercase non-ASCII letter, as in `Ü.test`, is an error, and so is an uppercase ASCII letter in a label with a non-ASCII one, as in `Bücher.test`. RFC 5891 §5.2 leaves such a mapping to the caller, before the lookup.
- The error type is `DomainError`. `domain.label_invalid` carries the number of the label, the keyword of the rule and the code point. The keywords are the ones that the trace writes for a name without a lookup form. `domain.name_too_long` is for the name as a whole.
- The function checks what DNS needs and no more. An ASCII label can hold any character ([ADR 0014](0014-assaytrum-looks-up-header-domains-as-written-whatever-ascii-they-hold.md)), and the function doesn't tell an address literal from a name.

With option (c), a caller with a list would convert each of its names again for each comparison. With option (b), it converts the list once. No caller needs option (d) today, and a name shown in Unicode can look like another one (THR-003). Option (f) would give a form that differs from the one in a check's questions and results. With option (g), the author of a configuration file learns that a name is wrong and has to find out why.

One error variant for each rule would also be possible. The keyword in one variant leads the reader to the same table as the trace does, and a rule added later needs no new variant.

## Consequences

Positive:

- A caller writes no IDNA code, and its names compare with those of a check as the check compares them.
- The error of a wrong name in a configuration file points at the label and the character.

Negative:

- The keywords of the domain name rules are part of the API now, so they keep their meaning within a major version (STB-001).
- A name with a code point that Unicode 12.0.0 leaves unassigned is an error ([ADR 0055](0055-the-idna-tables-use-unicode-12-0-0.md)). A list that holds such a name can't be converted as a whole until the tables change.
- A caller that forgets the case compares `Void.test` and `void.test` as different names.

## References

- [RFC 5891 §5.2](https://www.rfc-editor.org/rfc/rfc5891.html#section-5.2), [§5.3](https://www.rfc-editor.org/rfc/rfc5891.html#section-5.3) and [§5.4](https://www.rfc-editor.org/rfc/rfc5891.html#section-5.4)
- [RFC 5892 §2.2](https://www.rfc-editor.org/rfc/rfc5892.html#section-2.2)
- [ADR 0065](0065-the-public-api-follows-one-set-of-conventions-and-each-api-checks-the-limits-it-takes.md), the conventions of the API
- [requirements.md: Addresses and domain names](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#addresses-and-domain-names), ADS-002, ADS-003 and ADS-009
- [Trace codes: Domain name rules](../reference/trace-codes.md#domain-name-rules)
