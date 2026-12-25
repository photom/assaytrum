# Tag lists

The parse of a tag=value list and the decoding of its values: where tag lists appear, the parse, the decoders, and the outcome of each error. One parser serves DKIM and DKIM2, because the grammars of RFC 6376 §3.2 and draft-12 §8 differ only in the white space around an empty value (HDR-006).

## Contents

- [Where tag lists appear](#where-tag-lists-appear)
- [Parsing a list](#parsing-a-list)
- [Rules](#rules)
- [Value decoders](#value-decoders)
- [Errors and their outcomes](#errors-and-their-outcomes)
- [Trace](#trace)

## Where tag lists appear

| Source | Specification | UTF-8 in values | Requirements |
|---|---|---|---|
| DKIM-Signature field | RFC 6376 §3.5 | Yes: a field that holds UTF-8 is itself an internationalized header field (RFC 6532 §3) | HDR-006, RFC 8616 §5 |
| DKIM key record | RFC 6376 §3.6.1 | No | REC-050 |
| Message-Instance field | draft-12 §9 | No | HDR-006 |
| DKIM2-Signature field | draft-12 §10 | No | HDR-006 |
| DKIM2 key record | dns-04 §4 | No | DK2-011 |
| Domain Policy Record | dns-04 §5 | No | REC-054 |

In an internationalized message, `d=`, `i=` and `s=` of a DKIM-Signature should carry U-labels (RFC 8616 §5), and RFC 6376 §3.2 advises against ruling out UTF-8 in tag values.

A field's list is its value after the colon, folds included. A record's list is its TXT strings joined with nothing between them (DNS-006).

## Parsing a list

```mermaid
flowchart TD
    start["Value bytes"] --> spec["Read a tag-spec: optional FWS, a tag-name, optional FWS, an equals sign, optional FWS, a tag-value, optional FWS"]
    spec --> name{"tag-name: a letter, then letters, digits or underscores"}
    name -->|"no"| bad["Error: the tag-name rule and its offset"]
    name -->|"yes"| equals{"Optional FWS, then an equals sign"}
    equals -->|"no"| bads["Error: the tag-spec rule and its offset"]
    spec -->|"an FWS with more folds than it allows"| bads
    equals -->|"yes"| value["Read the tag-value: runs of VALCHAR, or of UTF-8 where the source allows it, with WSP or FWS between them"]
    value -->|"an FWS with more folds than it allows"| bads
    value -->|"ill-formed UTF-8"| badv["Error: the tag-value rule and its offset"]
    value -->|"the value ends"| dup{"Name seen before in this list"}
    dup -->|"yes"| badd["Error: the whole list is invalid, and the error names the tag"]
    dup -->|"no"| keep["Keep the name, the value and their byte ranges"]
    keep --> next{"Next byte"}
    next -->|"semicolon, then more input"| spec
    next -->|"semicolon at the end, or the end"| done["The list"]
    next -->|"anything else"| badt["Error: the tag-list rule and its offset"]
```

The parser reads left to right without recursion (PAR-005). A semicolon can't occur in a value, so each semicolon ends a tag-spec (RFC 6376 §3.2, draft-12 §8).

The source decides the grammar. DKIM lists follow RFC 6376 §3.2 as erratum 5070 corrects it, and DKIM2 lists follow draft-12 §8. The two differ only in the white space around an empty value. Values hold well-formed UTF-8 only in a DKIM-Signature field of a message with internationalized header fields.

## Rules

| Rule | Example | Requirements | Scenario |
|---|---|---|---|
| A tag-name is a letter followed by letters, digits and underscores | `1a=x` is an error at offset 0 | HDR-006 | TAG-007 |
| Tag names are case-sensitive | `V=1` is a tag named `V`, not `v` | HDR-006 | TAG-006, TAG-019 |
| White space around a tag and before the semicolon isn't part of the value, and white space inside it is | ` a = x y ;` gives `x y` | HDR-006 | TAG-002 |
| The last semicolon is optional | `b=z;` is valid | HDR-006 | TAG-002 |
| A tag-spec follows every semicolon but a last one at the end, and a list holds at least one tag-spec. White space after the last semicolon is an error, because ADR 0010 holds the parser to the ABNF | `a=1; ` is an error at offset 5 | HDR-006 | TAG-015 |
| An equals sign follows the tag name | `a:1` is an error at offset 1 | HDR-006 | TAG-010 |
| An FWS holds at most one CRLF, and a CRLF folds only before WSP (RFC 6376 §2.8) | `a=1\r\nb=2` is an error at offset 3 | HDR-006 | TAG-014 |
| One FWS may surround an empty value in DKIM (erratum 5070), and two in DKIM2 (draft-12 §8) | `a=\r\n \r\n ;` | HDR-006 | TAG-011, TAG-012 |
| Any run of WSP and FWS may separate two tvals, and it stays in the value | `a=x\r\n \r\n y` gives `x\r\n \r\n y` | HDR-006 | TAG-013 |
| A tag named twice makes the whole list invalid. Reading left to right, the first repeat in a complete tag-spec wins over a later fault | `a=1; a=2` | HDR-006, PAR-005 | TAG-003, TAG-018 |
| A tag the check doesn't know is ignored | `zz=9` in a DKIM-Signature | HDR-006 | TAG-004 |
| An empty value differs from an omitted tag | `a=;` | HDR-006 | TAG-005 |
| A VALCHAR is `%x21-3A / %x3C-7E`. In a DKIM-Signature of an internationalized message, well-formed UTF-8 is allowed too | `d=例え.test` | HDR-006, RFC 3629 §4 | TAG-008, TAG-017 |
| DKIM2 values stay ASCII | `d=例え.test` in a DKIM2-Signature is a syntax error | HDR-006 | TAG-009, TAG-016 |
| Tag names in Message-Instance and DKIM2-Signature fields are lowercase (draft-12 §9, §10). A name with an uppercase letter makes the field a syntax error, though §8 ignores a tag it doesn't know | `M=1` and `Foo=x` in a Message-Instance | HDR-006, [ADR 0079](../../adr/0079-a-tag-name-with-an-uppercase-letter-makes-a-dkim2-header-field-a-syntax-error.md) | TAG-058 |

## Value decoders

The name of a tag decides how its value decodes (RFC 6376 §3.2).

| Value kind | Tags | Rule | Requirements | Scenario |
|---|---|---|---|---|
| base64 | DKIM `b=`, `bh=`, key `p=`, DKIM2 hashes and signatures | One FWS between two symbols and one before each `=` are ignored. The value is canonical: `=` completes the last group of four symbols, and the pad bits are zero | HDR-007, ADR 0066, RFC 6376 §2.10, draft-12 §2.14, RFC 4648 §3.5 | TAG-020, TAG-031 to TAG-034 |
| dkim-quoted-printable | DKIM `i=`, and the values of `z=` copies | Each octet is a dkim-safe-char or `=` with two uppercase hex digits. FWS between them isn't part of the value. FWS between `=` and its digits is an error: the prose of RFC 6376 §2.11 lets FWS go "at arbitrary locations", but its ABNF allows FWS only between tokens, and assaytrum follows the ABNF (ADR 0010). In an internationalized message, well-formed UTF-8 may stay unencoded | HDR-007, RFC 6376 §2.11, RFC 8616 §5 | TAG-021, TAG-022, TAG-024, TAG-025, TAG-036 |
| Copied header fields | DKIM `z=` | Each copy is a field name, an optional FWS, a colon and a dkim-quoted-printable value with `\|` encoded. A `\|` and an optional FWS separate two copies. A `\|` is a meta-character in `z=`, so no name holds one, although ftext allows it | HDR-007, RFC 6376 §3.5, RFC 5322 §3.6.8 | TAG-021, TAG-035, TAG-038 |
| Colon-separated names | DKIM `h=` | Header field names (RFC 5322 §3.6.8), with one optional FWS on each side of each colon. A `\|` is ftext here, so a name may hold one | HDR-007, RFC 6376 §3.5, RFC 5322 §3.6.8 | TAG-023, TAG-037 |
| Query methods | DKIM `q=` | Methods joined by `:`, with one optional FWS on each side of each colon. A method is a hyphenated-word, which `/` and a qp-hdr-value with `\|` encoded can follow. The value of `q=` doesn't change the key lookup (DKV-015) | HDR-007, RFC 6376 §2.10, §2.11, §3.5 | VER-011, VER-026 |
| Canonicalization pair | DKIM `c=` | One or two hyphenated-words joined by `/`. One name sets the header algorithm and leaves the body `simple`, and a missing `c=` means `simple/simple`. Only `simple` and `relaxed`, written in lowercase, name an algorithm, and any other name is unrecognized (ADR 0067). RFC 6376 §3.4 has the verifier ignore such a signature, and the DKIM check reports PERMFAIL (unsupported canonicalization) (ADR 0068) | HDR-007, ADR 0067, ADR 0068, RFC 6376 §2.10, §3.4, §3.5 | TAG-026, TAG-027, TAG-039, TAG-048 |
| Number | DKIM `t=`, `x=`, `l=`, DKIM2 `t=`, `m=`, `i=` | Digits only, at least one, and at most 76 in DKIM `l=`. Read with overflow checks. A DKIM `t=` or `x=` of more than 12 digits is infinite, and any other value too large for 64 bits is larger than what it is compared with | HDR-013, RFC 6376 §3.5, draft-12 §9.1, §10.1, §10.2, §10.4 | TAG-028, TAG-029, TAG-030, TAG-049, TAG-050 |
| Groups | DKIM2 `s=`, Message-Instance `h=` | Sets joined by `,` form a group, and `\|` separates two groups, so `,` binds more tightly. A hash set is an algorithm name, a header hash and a body hash, and a signature set is a selector, an algorithm name and a signature, with a colon between two parts. A selector is an RFC 5321 Domain (draft-12 §3.7). Algorithm names match as written (draft-12 §2.14), and so do selectors, under the default of draft-12 §8, which makes values case-sensitive where the draft says nothing else. Draft-12 doesn't say whether RFC 5321 §2.4, which makes domains case-insensitive, applies to selectors. An algorithm in `h=` or a selector in `s=` named twice makes the value invalid. Reading left to right, the first repeat in a complete set wins over a later fault. An algorithm name is a textstring, which carries its own FWS, so two FWS may stand on each side of it. Before a selector, one FWS may stand on each side of a `,` or `\|`. No FWS follows a colon before a base64 value, as the ABNF says (ADR 0010) | HDR-007, PAR-005, ADR 0010, draft-12 §2.14, §3.7, §8, §9.3, §10.9, RFC 5321 §2.4, §4.1.2 | TAG-040, TAG-042, TAG-051 to TAG-054 |
| Flags | DKIM2 `f=` | Textstrings joined by `,`, each of letters, digits, `-` and `_`. A textstring carries its own FWS, so two FWS may stand on each side of a comma. Flag names match as written (draft-12 §2.14), and a flag that the draft doesn't define has no effect (§10.10) | HDR-007, draft-12 §2.14, §10.10 | TAG-066, TAG-067 |
| Nonce | DKIM2 `n=` | At most 64 octets, each printable ASCII other than `;`, with no white space | draft-12 §10.3 | TAG-068 |
| Paths | DKIM2 `mf=`, `rt=` | base64 of an RFC 5321 path, angle brackets included: a Reverse-path in `mf=`, and in `rt=` Forward-paths, each its own base64string, joined by `,` with no white space around it. A path holds at most `address_size` octets, and `rt=` at most `rt_entry_count` paths | HDR-008, SAF-002, draft-12 §10.5, §10.6 | TAG-044, TAG-045, TAG-072, TAG-073 |
| Recipes | Message-Instance `r=` | base64 of a JSON object (draft-12 §9.2). The JSON follows RFC 8259, as draft-12 §2 cites it. Names differ within an object and strings are UTF-8 (§5), so a lone surrogate escape is an error, and a noncharacter is allowed. The decoded JSON holds at most `recipe_size` octets, checked before it is read, and nests at most `recipe_depth` levels, checked while it is read (PAR-005). A text over a limit is refused before its validity is known, because draft-12 §14.2 leaves what is unacceptably complex to the verifier. The DKIM2 check reads the keys and the steps against the schema of §5, and checks that each key is lowercase (§5) and that `h` names no unsigned field (§5.1). The numbers of a `c` step are plain decimal integers (ADR 0081). Each keeps its digits as written, so a number with more than 64 bits can still be quoted (ADR 0096), and a `d` step and a `u` step stay apart for the trace | HDR-008, SAF-002, PAR-005, draft-12 §2, §5, §5.1, §9.2, RFC 8259 | TAG-046, TAG-047, TAG-055, TAG-074 to TAG-077, TAG-080 |

## Errors and their outcomes

A byte that the grammar doesn't allow is a syntax error of the record that the check selected, and never a reason to drop that record (REC-001). A parse error never becomes a returned error. It gives the outcome of the protocol that read the list (PAR-001, INV-010).

| Source | Outcome | Requirements |
|---|---|---|
| DKIM-Signature field | PERMFAIL for that signature (RFC 6376 §6.1.1) | DKV-004 |
| DKIM key record | PERMFAIL for the signature that asked for the key | REC-050 |
| Message-Instance or DKIM2-Signature field | PERMERROR, with the string of draft-12 §14 | DK2-013 |
| DKIM2 key record | The outcome REC-053 gives | REC-053 |
| Domain Policy Record | PERMERROR | REC-054 |

A value that doesn't decode, such as base64 that breaks ADR 0066, gives the same outcome as a list that doesn't parse, from the same source. For a DKIM-Signature field, RFC 6376 §6.1.1 gives PERMFAIL (signature syntax error) for any value that breaks its format. An unrecognized `c=` name has the right syntax (ADR 0067). RFC 6376 §3.4 has the verifier ignore such a signature, and the DKIM check reports it as PERMFAIL (unsupported canonicalization), not as a syntax error (ADR 0068). An empty `p=` isn't decoded: it means that the key has been revoked (RFC 6376 §3.6.1, dns-04 §4.3).

## Trace

| Step | Records | Requirements |
|---|---|---|
| A list that parses | Each tag the check reads, with its byte range in the field or record | PAR-002, TRC-002 |
| A list that doesn't parse | The rule that failed, the offset and the input, as a data value | PAR-001, TRC-013 |
| A value that doesn't decode | The rule that failed, the offset in the field or record, and the value, as a data value. The offset is the value's start plus the decoder's offset. A rule that fails because the value ends, such as a missing base64 `=` or a `\|` with no copy after it, gives the end of the value, or in a DKIM2 group value the end of the base64string. The rules are the base64string rule, the padding and the pad bits of base64, hex-octet and dkim-quoted-printable, hdr-name of `h=` and `z=`, sig-h-tag of `h=`, sig-z-tag-copy of `z=`, sig-c-tag of `c=`, hash-name, hash-set and hash-any of `h=` and selector, sig-name, sig-set and sig-any of `s=` in DKIM2, the JSON text, the object, the size and the nesting of `r=`, whose JSON offsets count in the decoded JSON and whose size error gives the value's start, and the rule of each numeric tag, which the caller names from its tag | PAR-001, TRC-013, ADR 0066 |
| A repeated algorithm in DKIM2 `h=` or selector in `s=` | The repeat and its range in the field: the value's start plus the decoder's range | PAR-002, TRC-013, draft-12 §9.3, §10.9 |
| An unrecognized `c=` name | The header name if it is unrecognized, else the body name, with its range in the field: the value's start plus the decoder's range. The value has the right syntax, and RFC 6376 §3.4 has the verifier ignore the signature | PAR-002, TRC-002, ADR 0067, ADR 0068, RFC 6376 §3.4 |
| An ignored tag | Its name | HDR-006 |
