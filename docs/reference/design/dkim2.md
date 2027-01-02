# DKIM2

The steps of DKIM2 verification and signing (draft-12): the verifier actions of draft-12 §14 in order, the recipe rebuilds, the output state, and the signer actions of §12. DKIM2 is behind the feature [`unstable-dkim2`](crates.md#features).

## Contents

- [Verification](#verification)
- [Steps](#steps)
- [Message-Instance fields](#message-instance-fields)
- [DKIM2-Signature fields](#dkim2-signature-fields)
- [The DKIM2 fields of a message](#the-dkim2-fields-of-a-message)
- [The timestamps](#the-timestamps)
- [DKIM2 key records](#dkim2-key-records)
- [The signatures](#the-signatures)
- [Domain Policy Records](#domain-policy-records)
- [The relaxed domain match](#the-relaxed-domain-match)
- [The envelope comparison](#the-envelope-comparison)
- [The chain of custody](#the-chain-of-custody)
- [Recipe rebuilds](#recipe-rebuilds)
- [The hash comparison](#the-hash-comparison)
- [The From check](#the-from-check)
- [Output states](#output-states)
- [Null body recipes](#null-body-recipes)
- [The text of a result](#the-text-of-a-result)
- [Signing](#signing)
- [Trace](#trace)

## Verification

```mermaid
flowchart TD
    start["Header section ends"] --> any{"Any DKIM2-Signature or Message-Instance field"}
    any -->|"no"| none["NONE"]
    any -->|"yes"| valid{"The fields are valid: tag lists, m= and i= in sequence, within the limits"}
    valid -->|"no"| perm1["PERMERROR with its text"]
    valid -->|"yes"| times{"Each t= within 14 days before and 1 day after the time the message was accepted"}
    times -->|"no, with time checks on"| fail1["FAIL"]
    times -->|"yes, or time checks off"| custody{"The chain of custody holds: mf= and rt= of the last signature match the envelope, and nd= links each hop"}
    custody -->|"no"| fail2["FAIL"]
    custody -->|"yes"| keys["Key questions for each selector of each signature"]
    keys --> sigs{"Each signature's s= passes by sig-all and sig-any"}
    sigs -->|"every signature that does not pass has a key question that failed"| temp["TEMPERROR"]
    sigs -->|"no"| fail3["FAIL or PERMERROR"]
    sigs -->|"yes"| hashes{"The body and header hashes of each Message-Instance match, with the earlier versions rebuilt"}
    hashes -->|"no"| fail4["FAIL"]
    hashes -->|"no hash fails, and an algorithm is unknown or a recipe goes past the end"| perm3["PERMERROR"]
    hashes -->|"yes"| from{"Each From field since the first signature is Authentic, and no body changed under a From field that isn't"}
    from -->|"no"| fail5["FAIL"]
    from -->|"a policy question failed"| temp2["TEMPERROR"]
    from -->|"the body changed and the From field didn't, a policy record can't be used, or its question was refused"| perm2["PERMERROR"]
    from -->|"yes"| null{"Any Message-Instance has a null body recipe"}
    null -->|"no"| pass["PASS"]
    null -->|"yes"| local["LOCALPASS, with each null body recipe and its signing domain"]
```

assaytrum verifies DKIM2 in these steps and signs it as [Signing](#signing) says (DK2-003). [Canonicalization](canonicalization.md#dkim2-header-hash) gives the header hashes and the signing input.

The key questions and the policy questions go out when the header section ends, and the body hashes and rebuilds run while the body arrives (DNS-005, DK2-006). The check reports the first state that decides the outcome, as draft-12 §14.1 lets a verifier stop once the outcome is known, and the trace keeps every step it ran.

## Steps

| Step | Rule | Outcome when it fails | Requirements |
|---|---|---|---|
| Fields valid | Each Message-Instance and DKIM2-Signature field parses as a tag list with ASCII values and lowercase tag names, and holds its required tags. No `m=` or `i=` is missing or repeated, no Message-Instance has an `m=` above every signature's, and no hash algorithm or selector repeats. Recipes are valid JSON within the recipe limits and in order. `i=1` has no `exploded` flag. The counts stay within `message_instance_count`, `dkim2_signature_count` and `dkim2_sig_set_count` | PERMERROR, with the string of draft-12 §14.2 where it has one | DK2-003, DK2-007, HDR-006, draft-12 §14.2 |
| Timestamps | Each `t=` lies from 14 days before to 1 day after the verification time | FAIL, unless time checks are off | TIM-002, draft-12 §14.3 |
| Chain of custody | The decoded `mf=` and `rt=` of the highest signature match MAIL FROM and RCPT TO. Domains compare in lookup form without regard to case, and local parts as written. A highest signature whose `nd=` names a domain the verifying caller signs as leaves the message awaiting the caller's signature | FAIL, or FAIL with the reason `AwaitingSignature` when that awaiting is all that keeps the message from PASS | ADS-024, draft-12 §14.4, ADR 0086 |
| Keys | Each selector's key record follows dns-04 §4 | The text of REC-053: TEMPERROR or PERMERROR | DK2-011, REC-053 |
| Signatures | Each signature verifies over the signing input. Groups combine by `sig-all` and `sig-any`, and the signatures combine as `sig-all`. An algorithm assaytrum doesn't implement, or a key it treats as too short, gives a PERMERROR intermediate result | FAIL, TEMPERROR or PERMERROR | DK2-009, DK2-010, HCN-007, draft-12 §14.6, [ADR 0095](../../adr/0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md) |
| Hashes | The body and header hashes of each Message-Instance match the message, or the earlier version its recipes rebuild. Hash sets combine by `hash-all` and `hash-any`, and the Message-Instances combine as `hash-all` | FAIL, or PERMERROR for a hash algorithm that assaytrum doesn't implement or a recipe that goes past the end | DK2-006, DK2-010, HCN-005, draft-12 §14.7, [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |
| Authentic From | Each From field present since the first signature, as [The From check](#the-from-check) picks them, matches a signing domain by the relaxed domain match, in both directions, with domains in lookup form. A version with no From field or more than one, a From field that doesn't parse, holds only empty groups or more than one address, a domain literal and a domain with no lookup form never match, as the table in [The From check](#the-from-check) orders them. A subdomain match fetches the Domain Policy Record, and its `strict` flag cancels the match. A system that changed the body under an unchanged From field needs that field to match its signing domain in the same way | FAIL, PERMERROR for an unchanged From field, TEMPERROR for a policy question that failed or whose answer went over `answer_size`, or PERMERROR for more than one policy record, a malformed one, or a policy question refused past `dns_question_count` | DK2-012, REC-054, ADS-003, draft-12 §11.2, §14.8, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |

## Message-Instance fields

The checks of one Message-Instance field run in this order, and the first that fails gives its string. Inside `r=`, the reader takes the JSON in the order it's written. The string names the field by its `m=` digits whenever the tag list parses and `m=` holds digits, even when another tag fails. Otherwise the result carries no draft string ([ADR 0080](../../adr/0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)), and its text names the field by its place, as [The text of a result](#the-text-of-a-result) says. Tags that the draft doesn't define are ignored (draft-12 §8).

| Check | Fault | String after `PERMERROR: Message-Instance m=<x>` | Requirements |
|---|---|---|---|
| Tag list | The list breaks draft-12 §8, or a value holds an octet outside ASCII | None, because no `m=` digits can be read | HDR-006 |
| Tag names | A name holds an uppercase letter | `syntax error` | HDR-006, [ADR 0079](../../adr/0079-a-tag-name-with-an-uppercase-letter-makes-a-dkim2-header-field-a-syntax-error.md) |
| Values, in the order of the field | `m=` isn't `1*DIGIT` | None, because `m=` holds no digits | HDR-013, draft-12 §9.1 |
| Values, in the order of the field | `h=` breaks hash-any, or a hash breaks the base64 rules | `syntax error` | HDR-007, ADR 0066 |
| Values, in the order of the field | `h=` names an algorithm twice | `has a duplicate hash algorithm` | HDR-007, draft-12 §9.3 |
| Values, in the order of the field | `r=` breaks the base64 rules | `syntax error` | HDR-008, ADR 0066 |
| Values, in the order of the field | `r=` decodes to text that breaks RFC 8259, or to JSON that isn't an object | `contains invalid JSON` | HDR-008, draft-12 §9.2 |
| Values, in the order of the field | `r=` decodes to more than `recipe_size` octets, or nests deeper than `recipe_depth` | `JSON is unacceptably complex` | SAF-002, draft-12 §14.2 |
| Values, in the order of the field | `r=` decodes to JSON that breaks the schema of draft-12 §5 outside a step: neither `h` nor `b`, an `h` that isn't an object of step arrays with a member, a `b` that is neither an array nor null, a key with an uppercase letter at any depth outside a step, an `h` key that isn't a header field name (RFC 5322 §3.6.8), or an `h` name that §4 or §6.2 leaves unsigned | `contains invalid JSON` | HDR-008, ADR 0079, draft-12 §5, §5.1 |
| Values, in the order of the field | A recipe with more steps than `recipe_step_count` | `JSON is unacceptably complex` | SAF-002, DK2-007, draft-12 §14.2 |
| Values, in the order of the field | A step that breaks the schema or §5.1 and §5.2: not exactly one of `c`, `d` and `u`, a `c` that isn't two plain decimal numbers of at least 1, a `d` or `u` with no line, a line with CR or LF, a `u` line that isn't canonical base64 with no white space, a `c` step whose end is below its start, or one whose start isn't above the end of every `c` step before it in its recipe | `recipe <value> is invalid`, where `<value>` is the step as compact JSON | HDR-008, [ADR 0081](../../adr/0081-the-numbers-of-a-dkim2-copy-step-are-plain-decimal-integers.md), draft-12 §5, §5.1, §5.2 |
| Required tags | `m=` is missing, which is checked before `h=` | None, because there is no `m=` | draft-12 §9 |
| Required tags | `h=` is missing | `tag=h missing` | draft-12 §9 |

The checks across fields, such as a missing or repeated `m=`, and the checks of the recipe steps are in [Steps](#steps).

## DKIM2-Signature fields

The checks of one DKIM2-Signature field run in this order, and the first that fails gives its string. The string names the field by its `i=` digits whenever the tag list parses and `i=` holds digits, even when another tag fails. Otherwise the result carries no draft string ([ADR 0080](../../adr/0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)), and its text names the field by its place, as [The text of a result](#the-text-of-a-result) says. Tags that the draft doesn't define are ignored (draft-12 §8).

| Check | Fault | String after `PERMERROR: DKIM2-Signature i=<x>` | Requirements |
|---|---|---|---|
| Tag list | The list breaks draft-12 §8, or a value holds an octet outside ASCII | None, because no `i=` digits can be read | HDR-006 |
| Tag names | A name holds an uppercase letter | `syntax error` | HDR-006, [ADR 0079](../../adr/0079-a-tag-name-with-an-uppercase-letter-makes-a-dkim2-header-field-a-syntax-error.md) |
| Values, in the order of the field | `i=` isn't `1*DIGIT` | None, because `i=` holds no digits | HDR-013, draft-12 §10.1 |
| Values, in the order of the field | `m=` or `t=` isn't `1*DIGIT` | `syntax error` | HDR-013, draft-12 §10.2, §10.4 |
| Values, in the order of the field | `d=` isn't an RFC 5321 Domain, which may have one label | `syntax error` | ADS-008, draft-12 §2.13, §10.8 |
| Values, in the order of the field | `s=` breaks sig-any, or a signature breaks the base64 rules | `syntax error` | HDR-007, ADR 0066 |
| Values, in the order of the field | `s=` names a selector twice | `has a duplicate selector` | HDR-007, draft-12 §10.9 |
| Values, in the order of the field | `n=` holds more than 64 octets, or white space | `syntax error` | draft-12 §10.3 |
| Values, in the order of the field | `f=` breaks sig-f-tag | `syntax error` | HDR-007, draft-12 §10.10 |
| Values, in the order of the field | `mf=` or `rt=` breaks the base64 rules, or doesn't decode to a Reverse-path or Forward-paths | `syntax error` | HDR-008, draft-12 §10.5, §10.6 |
| Values, in the order of the field | `rt=` holds more paths than `rt_entry_count`, or a path of `mf=` or `rt=` more octets than `address_size` | None: PERMERROR with the limit, for which the draft has no string | SAF-002, DK2-013 |
| Values, in the order of the field | `nd=` isn't an RFC 5321 Domain | `syntax error` | ADS-008, draft-12 §10.7 |
| Required tags | `i=` is missing, which is checked first | None, because there is no `i=` | draft-12 §10 |
| Required tags | `m=`, `t=`, `d=` or `s=` is missing, checked in that order | `tag=m missing`, `tag=t missing`, `tag=d missing` or `tag=s missing` | draft-12 §10 |
| Chain of custody tags | None of `nd=`, `mf=` and `rt=`, or `rt=` without `mf=` | `tag=mf missing` | draft-12 §10 |
| Chain of custody tags | `mf=` without `rt=` | `tag=rt missing` | draft-12 §10 |
| Chain of custody tags | `nd=` with `mf=`, or with `rt=` alone | `tag=mf was unexpected`, or `tag=rt was unexpected` | draft-12 §10.7 |
| Exploded flag | `i=` is 1, and `f=` holds `exploded` | `has an exploded flag`, after `i=1` however the field writes the digits, because the draft's string has no placeholder | draft-12 §12.5, §14.2 |

## The DKIM2 fields of a message

A message with no Message-Instance and no DKIM2-Signature field gets NONE, with the string `NONE: No DKIM2 header fields found` (draft-12 §14.2). Otherwise the checks below run in order, and the first that fails gives the string. A number that the checks across fields name is the lowest that breaks the rule, written in decimal.

| Check | Fault | String | Requirements |
|---|---|---|---|
| Counts, before any field is read | More Message-Instance fields than `message_instance_count`, or DKIM2-Signature fields than `dkim2_signature_count` | None: PERMERROR with the limit | SAF-002, DK2-013 |
| Each field | Message-Instance fields, then DKIM2-Signature fields, each kind from the top of the header section | The field's string, from the two tables above | draft-12 §14.2 |
| Count of the signatures | More signatures in the `s=` tags of all DKIM2-Signature fields together than `dkim2_sig_set_count` | None: PERMERROR with the limit | SAF-002, DK2-013, [ADR 0147](../../adr/0147-a-limit-on-the-signatures-of-all-dkim2-signature-fields-leaves-spf-and-dmarc-their-dns-questions.md) |
| `m=` numbering | A number from 1 to the count of Message-Instance fields that no field has, or that two have, so a field numbered 0 leaves one without a field. With none of those, `m=1` when the message has no Message-Instance field, then `m=0` when a DKIM2-Signature's `m=` is 0, which names a Message-Instance that no message holds, then one past the count when a DKIM2-Signature's `m=` is higher than it | `PERMERROR: Message-Instance m=<x> missing`, or `is duplicated` | draft-12 §9.1, §10.2, §12.1 |
| `i=` numbering | A number from 1 to the count of DKIM2-Signature fields that no field has, or that two have, so a field numbered 0 leaves one without a field, or `i=1` when the message has no DKIM2-Signature field | `PERMERROR: DKIM2-Signature i=<x> missing`, or `is duplicated` | draft-12 §10.1 |
| Signed instances | A Message-Instance whose `m=` is higher than the `m=` of every DKIM2-Signature | `PERMERROR: Message-Instance m=<x> is not signed` | draft-12 §14.2 |

Draft-12 names the fields by number and states no position for them, so fields out of order pass. Both kinds are trace fields (draft-12 §9, §10). RFC 5322 §3.6 forbids reordering them and has them prepended to the message, so the newest stands at the top. For each kind that doesn't stand in descending order from the top, the trace adds the caution `dkim2.caution.field_order` (DK2-003).

## The timestamps

Each DKIM2-Signature's `t=` is compared with the verification time, the time the message was accepted over SMTP (TIM-001, draft-12 §14.3). The signatures are checked from the lowest `i=` up, and the first that fails gives the string, with its `i=` digits as written ([ADR 0080](../../adr/0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)).

| Case | Outcome | String | Requirements |
|---|---|---|---|
| `t=` lies from 14 days (1,209,600 seconds) before the verification time to one day (86,400 seconds) after it, both ends included | Passes | None | draft-12 §14.3 |
| `t=` lies more than 14 days before the verification time | FAIL | `FAIL: DKIM2-Signature i=<x> signature expired` | draft-12 §14.3 |
| `t=` lies more than one day after the verification time, or is too large for 64 bits, which puts it more than a day in the future | FAIL | `FAIL: DKIM2-Signature i=<x> signature is from the future` | HDR-013, draft-12 §14.3 |
| Time checks are off | Each signature still gets what its check would have given, for the trace, and none fails | None | TIM-002, TIM-004 |

## DKIM2 key records

Each selector of each signature has its key at `<s1>._domainkey.<d>`, asked in lookup form (dns-04 §3, DNS-008), where `<s1>` is the selector and `<d>` the signature's `d=`.

The evaluation asks its key questions once the chain of custody holds or awaits the verifying caller's signature: by ascending `i=`, and in `s=` order within a signature, each key name once without regard to ASCII case (DNS-007, ADS-003). A sig-set whose sig-name names no algorithm of draft-12 §3 needs no key, so it asks nothing. The evaluation keeps no answer. Once every key question has its answer, the check hands the answers over from its question table, and the signatures are checked then.

The question and its answer give these outcomes before any record is read. Each string follows `DKIM2-Signature i=<x> public key <s1>`, with the `i=` digits and the selector as the field writes them ([ADR 0080](../../adr/0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)).

| Case | Outcome | String | Requirements |
|---|---|---|---|
| The key name has no lookup form within ADS-004 | PERMERROR, and no question goes out | `does not exist` | ADS-004, DNS-008, [ADR 0089](../../adr/0089-a-dkim2-key-name-with-no-lookup-form-asks-no-question-and-its-key-does-not-exist.md) |
| The question failed, or its answer went over `answer_size` | TEMPERROR | `could not be fetched` | REC-053, GEN-005 |
| The name doesn't exist, or has no TXT records | PERMERROR | `does not exist` | REC-053 |
| The check refused the question, past `dns_question_count` | PERMERROR with the limit | None | SAF-002 |
| TXT records | The rules below | The strings below | dns-04 §3 |

The key question of a selector gives TXT records, each with its strings joined (dns-04 §3). Each problem gives the string of draft-12 §14.5 that follows `PERMERROR: DKIM2-Signature i=<x> public key <s1>`.

| Check | Fault | String | Requirements |
|---|---|---|---|
| The records | A record whose first tag is `v=` with another value than `DKIM1` is dropped, also when the rest of it doesn't parse. No record left | `does not exist` | REC-053, dns-04 §3, §4.1 |
| The records | More than one record left | `has multiple records` | REC-053, dns-04 §3 |
| The record's tags, in the order of the record | A tag list that breaks draft-12 §8, a `v=` that isn't the first tag, a `k=` that isn't a hyphenated-word, a `p=` that isn't a base64string, or no `p=` | `has a syntax error` | REC-053, dns-04 §2.4, §4.1 to §4.3 |
| The key | An empty `p=` | `has been revoked` | REC-053, dns-04 §4.3 |
| The key, for the signature's algorithm | A `k=` that doesn't fit the algorithm: `rsa` for `rsa-sha256`, `ed25519` for `ed25519-sha256`, `nistp384` for `nistp384-sha384`, `mldsa44` for `mldsa44` | `algorithm mismatch` | REC-053, draft-12 §14.5 |
| The key, for the signature's algorithm | Key data of the wrong form or size, or with values that no key of its type has: RSA key data that is neither an RSAPublicKey nor a SubjectPublicKeyInfo of `rsaEncryption` holding one, or whose modulus or exponent no RSA key has, such as an exponent of 1; an Ed25519 key that isn't 32 octets or isn't a point of the curve; a P-384 key that isn't 97 octets, doesn't start with 0x04 or isn't a point of the curve; or an ML-DSA-44 key that isn't 1,312 octets | `is malformed` | REC-053, DK2-011, dns-04 §4.2, §4.3, ADR 0026, RFC 8017 §3.1, RFC 8032 §5.1.3 |
| The key, for the signature's algorithm | An RSA key that passed the row above, whose public exponent isn't 65537 | `algorithm mismatch` | REC-053, draft-12 §3.2, ADR 0043 |

`k=` defaults to `rsa`, and a type that the reader doesn't know fits no signature algorithm. The size of an RSA key is the signature's to check (draft-12 §3.2, §14.6). DKIM2 ignores `h=`, `n=`, `s=` and `t=` whatever they hold (dns-04 §4).

## The signatures

Each sig-set of a DKIM2-Signature's `s=` is checked with the key of its selector over the signing input of draft-12 §12.8 and §14.6 (HCN-007), which gives the set an intermediate result. A sig-name matches as written, and only `rsa-sha256`, `ed25519-sha256`, `nistp384-sha384` and `mldsa44` name an algorithm (draft-12 §2.14, §3). Each string follows `DKIM2-Signature i=<x>`, with the `i=` digits and the selector as the field writes them ([ADR 0080](../../adr/0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)).

The evaluation checks the signatures by ascending `i=` once the check has handed over the answers to its key questions. A sig-set whose sig-name names an algorithm takes the answer for its key name, so sets that share a key name share one answer. A key name with no lookup form gives no key (ADR 0089), and a sig-set with another sig-name needs none. A missing answer leaves the signatures unchecked.

| Case | Intermediate result | String | Requirements |
|---|---|---|---|
| Another sig-name | PERMERROR | `selector <s1> algorithm unknown` | DK2-010, draft-12 §14.6 |
| The selector's key couldn't be had | TEMPERROR or PERMERROR, as [DKIM2 key records](#dkim2-key-records) gives | The string of draft-12 §14.5 | draft-12 §14.5, §14.6 |
| The selector's key was found but can't check the signature: RSA key data that the key check decoded but that gives no RSA key | PERMERROR | `public key <s1> is malformed`, the string of draft-12 §14.5 | draft-12 §14.5, §14.6 step 3 |
| An RSA key whose modulus has fewer than 1,024 bits, the fewest that §3.2 lets a signer use | PERMERROR | `public key <s1> too short` | DK2-010, draft-12 §3.2, §14.6, [ADR 0090](../../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) |
| An RSA key whose modulus has more bits than `rsa_key_bits` | PERMERROR with the limit | None | SAF-002, draft-12 §3.2 |
| `rsa-sha256`: the RSASSA-PKCS1-v1_5 signature of the SHA-256 of the signing input. `ed25519-sha256`: the Ed25519 signature of the SHA-256 of the signing input. `nistp384-sha384`: the ECDSA signature on P-384 of the SHA-384 of the signing input, r and then s, 48 octets each. `mldsa44`: the pure ML-DSA-44 signature of the signing input, with the context string `DKIM2` | PASS when the signature verifies, otherwise FAIL | `selector <s1> incorrect signature` | DK2-009, draft-12 §3.2 to §3.5 |

The sets combine by `sig-all` and `sig-any` (draft-12 §14.6, DK2-010), and the result carries the string of the set that decides it ([ADR 0090](../../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md)):

| Combination | Result | String | Requirements |
|---|---|---|---|
| A group of sets joined by `,` | PASS when every set passes. TEMPERROR when every set that doesn't pass is TEMPERROR. FAIL when any set fails. Otherwise PERMERROR | | draft-12 §14.6 |
| The groups joined by `\|` | PASS when any group passes. TEMPERROR when any group is TEMPERROR. FAIL when any group fails. Otherwise PERMERROR | | draft-12 §14.6 |
| FAIL, with one group | FAIL | `selector <s1> incorrect signature`, for the first set in it that fails | [ADR 0090](../../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) |
| FAIL, with more than one group | FAIL | `no group of signatures passed` | [ADR 0090](../../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) |
| TEMPERROR or PERMERROR | TEMPERROR or PERMERROR | The string of the first set with that result, within the first group with that result | [ADR 0090](../../adr/0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md) |
| The DKIM2-Signature fields together | PASS when every signature passes. FAIL when any signature fails. TEMPERROR when every signature that doesn't pass is TEMPERROR. Otherwise PERMERROR | The string of the signature with the lowest `i=` whose result is the combined one, or none when it has none | draft-12 §13, [ADR 0095](../../adr/0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md) |

A key answer over `answer_size` is TEMPERROR and a key question that the check refused is PERMERROR, as [DKIM2 key records](#dkim2-key-records) gives, so they rank apart in the combination. assaytrum implements the four signing algorithms of draft-12 §3 and regards none as insecure, so the string `selector <s1> algorithm insecure` doesn't arise.

A combined result other than PASS decides at once, since every check of §14 before the signatures passed and the result is the first state that decides (§14.1). Its reason names a step of the signature that gives it:

| Failure | Reason | Step |
|---|---|---|
| A key that couldn't be had | `Keys` | The set's `dkim2.key`, or the `dkim2.key_record` of the one record that fails its checks |
| A PERMERROR that a limit decides | `Limit` with the limit | None ([ADR 0098](../../adr/0098-a-dkim2-permerror-that-a-limit-decides-has-the-reason-limit-also-where-the-draft-gives-it-a-string.md)) |
| FAIL with more than one group | `Signatures` | The `dkim2.signature`, which holds the string and names no set |
| Any other failure | `Signatures` | The `dkim2.sig_set` of the set that the result names |

`header.i` is that signature's `i=`. Signatures that pass leave the result to the later checks, and the chain of custody records its steps once a check decides or every check has run.

## Domain Policy Records

The From check of a signature whose domain matches the From domain only as its subdomain asks for the TXT records at `_domainkey.<From domain>`, in lookup form (dns-04 §5, DK2-012, DNS-008). `<value>` in the strings is the From domain in lookup form, whose ASCII letters keep the case that the From field wrote, and the From check composes the whole string of draft-12 §14.8. The question and its answer give these outcomes before any record is read.

| Case | Outcome | Requirements |
|---|---|---|
| The policy name has no lookup form within ADS-004 | No question goes out, and the domain has no policy, so the subdomains are authorized | ADS-004, DNS-008, dns-04 §5, [ADR 0094](../../adr/0094-a-dkim2-policy-name-with-no-lookup-form-asks-no-question-and-its-domain-has-no-domain-policy-record.md) |
| The question failed, or its answer went over `answer_size` | TEMPERROR `policy for <value> unavailable` | REC-054, GEN-005, draft-12 §14.8 |
| The name doesn't exist, or has no TXT records | No policy, so the subdomains are authorized. A policy record applies only to the domain that holds it, so assaytrum looks at no other name | REC-054, dns-04 §5 |
| The check refused the question, past `dns_question_count` | PERMERROR with the limit, and no draft text | SAF-002 |
| TXT records | The rules below | dns-04 §5 |

The reader takes the TXT records, each with its strings joined.

| Check | Case | Outcome | Requirements |
|---|---|---|---|
| The records | A record whose first tag isn't `v=` with the value `DKIM1` is dropped, also when the rest of it doesn't parse, so `v=DKIM1x` and `v=DKIM10` begin no record that applies. No record left | No policy, so the subdomains are authorized | REC-054, ADR 0083, dns-04 §5, §5.1 |
| The records | More than one record left | PERMERROR `multiple records for <value> policy` | REC-054, draft-12 §14.8 |
| The record's tags, in the order of the record | A tag list that breaks draft-12 §8, such as a repeated tag, or an `f=` that isn't a list of hyphenated-words joined by `:` | PERMERROR with no draft text | REC-054, ADR 0027, dns-04 §5.2 |
| `f=` | `strict` among the flags | The subdomains aren't authorized, and the From check gives FAIL `From <value> forbids subdomain signing` | DK2-012, dns-04 §5.2, draft-12 §14.8 |

The reader finds the first tag past one FWS, and one FWS may stand on each side of `=` (dns-04 §5.1). An FWS holds one fold at most (dns-04 §2.1). `f=` may be empty. The reader ignores a flag it doesn't know (dns-04 §5.2) and a tag it doesn't know (draft-12 §8). Tag names and flags are compared as written, so `F=strict` and `f=STRICT` set no flag.

## The relaxed domain match

Draft-12 §7.2 compares two domains, Parameter1 and Parameter2, in their lookup forms (ADS-002, ADS-003). Each use in §7.1 says which value comes first. The use reads the domain part of an address before the match, and gives a literal no match itself (§7.2 step 2), since the From check and the chain of custody each have their own outcome for it.

| Step | Case | Outcome | Requirements |
|---|---|---|---|
| The lookup forms | Either domain has no lookup form | No match, kept apart from the no match of step 4 so the trace can name it. The match removes no label from such a domain, so `Bücher.void.test`, whose U-label has an uppercase letter, never reaches `void.test` | ADS-002, ADS-003, DK2-012 |
| Compare | Parameter1 equals Parameter2 without regard to ASCII case | A match, with the number of leftmost labels gone from Parameter1 | draft-12 §7.2 step 3 |
| Remove a label | Parameter1 has a dot | Its leftmost label and that dot go, and the comparison runs again | draft-12 §7.2 step 5 |
| Remove a label | Parameter1 has no dot | No match | draft-12 §7.2 step 4 |

Only Parameter1 loses labels, so the match depends on the order. The From check runs it in both directions (§7.1 item 3), and the number of labels gone tells the trace how far up Parameter1 had to go.

## The envelope comparison

The chain of custody compares MAIL FROM with the decoded `mf=`, and each RCPT TO with a path of the decoded `rt=`, of the highest DKIM2-Signature (draft-12 §12.2, §14.4). Both sides are paths with their angle brackets, read by the envelope address parser (ADS-024), and the signature keeps the decoded octets of each path, so the comparison can read a local part as written.

| Part | Rule | Requirements |
|---|---|---|
| The path | `<>` matches only `<>`, and `<Postmaster>` matches only `<Postmaster>` written the same, since its local part compares as written | ADR 0016, RFC 5321 §4.1.1.2, §4.1.1.3 |
| A source route | Ignored on either side | ADR 0016, RFC 5321 §4.1.2 |
| The local part | As written, quotes and backslashes included, so the case of letters counts | ADR 0016, draft-12 §12.2 |
| A domain | The lookup forms, without regard to ASCII case. A domain with no lookup form matches no domain, not even itself | ADS-002, ADS-003, draft-12 §14.4 |
| An address literal | As written, brackets included, without regard to ASCII case. A literal never matches a domain | ADR 0084 |
| A value that isn't a path | A MAIL FROM or RCPT TO that doesn't parse, or that is longer than `Limits.address_size`, matches no path, and the trace names the rule or the limit. The string of draft-12 §14.4 shows the first `address_size` octets of the value, with each octet below U+0020 as U+FFFD, and the trace keeps it whole | ADR 0102, ADS-020, ADS-021 |

When the hosts match and the local parts differ only in their quoting, the comparison fails with a flag for the hint of ADS-024, since RFC 5321 §4.1.2 treats the two local parts as one mailbox. A RCPT TO that fails names the first path of `rt=` that differs from it only in quoting, so the hint can show both local parts. The chain-of-custody check composes the strings of draft-12 §14.4.

## The chain of custody

The chain of custody runs its checks in the order of draft-12 §14.4 and names the first failure, and within one check the lowest `i=` ([ADR 0085](../../adr/0085-the-dkim2-chain-of-custody-follows-the-order-of-section-14-4-and-an-nd-in-the-highest-signature-awaits-a-caller-that-signs-as-it.md)). Each string starts `FAIL: DKIM2-Signature`, and `<x>` and `<y>` take the `i=` digits as written (ADR 0080).

| Check, in order | Case | Outcome | Requirements |
|---|---|---|---|
| The envelope, against the highest signature | MAIL FROM doesn't match `mf=` | `i=<x> MAIL FROM <value> did not match`, with MAIL FROM as `<value>` | draft-12 §12.2, §14.4 |
| The envelope, against the highest signature | A RCPT TO matches no path of `rt=` | `i=<x> RCPT TO <value> did not match`, with the first such RCPT TO as `<value>` | draft-12 §12.2, §14.4 |
| The envelope, against the highest signature | The highest signature has `nd=`, and the verifying caller doesn't sign as that domain | `i=<x> unexpected nd= tag` | ADR 0085, draft-12 §12.3 |
| The envelope, against the highest signature | The highest signature has `nd=`, and the verifying caller signs as that domain, one of `CheckOptions::dkim2_next_domains` | Not yet Fully Verified, awaiting the caller's signature, and the checks below still run. When every other check passes, the result is FAIL with the reason `AwaitingSignature` and no draft text | ADR 0085, ADR 0086, draft-12 §12.3, §14.1, §14.4 |
| `d=` against `mf=`, for each signature from `i=1` up | The domain of `mf=`, Parameter1, doesn't match `d=`, Parameter2, under the relaxed domain match, or `mf=` has an address literal. A signature with `mf=<>` or `nd=` skips the check | `i=<x> mf= and d= do not match` | draft-12 §7.1 item 2, §14.4 |
| The walk, for each signature from `i=2` up, against the one below | The one below has `nd=`, and `d=` has another lookup form, without regard to ASCII case | `i=<y> nd= does not match`, with the signature that holds `nd=` as `<y>` | ADR 0085, draft-12 §7.1 item 1, §12.3 |
| The walk, for each signature from `i=2` up, against the one below | `mf=` isn't `<>`, and its domain, Parameter1, matches no `rt=` address of the one below, Parameter2 | `i=<x> mf= does not match the rt= of i=<y>` | draft-12 §7.1 item 1, §14.4 |
| The walk, for each signature from `i=2` up, against the one below | `mf=` is `<>`, or the signature has `nd=`, and no `rt=` address of the one below, Parameter1, matches `d=`, Parameter2 | `i=<x> d= does not match the rt= of i=<y>` | ADR 0085, draft-12 §7.1 item 1, §14.4 |

An address literal never matches in the relaxed domain match (§7.2 step 2), and neither does `<Postmaster>`, which has no domain. A signature above one with `nd=` skips the relaxed matches of the walk, since the one below has no `rt=`.

Besides the first failure, the check returns each check that passed, in the order it ran, for the trace: the envelope, or the `nd=` that awaits the caller's signature; then `d=` against `mf=` for each signature, matched or with nothing to compare; then each step of the walk with what it compared: the domain of `mf=` against the `rt=` below, `d=` against the `rt=` below, or `d=` against the `nd=` below. The checks after the first failure don't run and leave nothing.

## Recipe rebuilds

```mermaid
stateDiagram-v2
    [*] --> Parsed : r= decodes to JSON within the recipe limits
    Parsed --> Rejected : c steps out of order or overlapping, PERMERROR
    Parsed --> NullRecipe : the body recipe is null in m=2 or above
    Parsed --> Streaming : body chunks arrive
    Streaming --> Streaming : copy lines that a c step names, add lines that a d step gives
    Streaming --> Ended : end of body
    Ended --> Rejected : a c step names a line past the end, PERMERROR
    Ended --> Hashed : the rebuilt version's hashes are ready
    Rejected --> [*]
    NullRecipe --> [*]
    Hashed --> [*]
```

| Rule | Requirements |
|---|---|
| The check rebuilds every earlier version of the body that the recipes describe in one pass over the body, for all signatures of the chain. draft-12 §5.1 and §5.2 require the `c` steps of a recipe to be in ascending order without overlap, so a rebuild takes its lines as they stream past | DK2-006 |
| Each rebuild keeps its position in its recipe and one buffer of a fixed size, never the body | DK2-006, STR-001 |
| Line numbers count the raw body, before draft-12 §6.1 drops empty lines at the end. A recipe that copies one of those lines gets a trace note | DK2-008, [ADR 0008](../../adr/0008-dkim2-recipe-line-numbers-count-the-raw-body.md) |
| A recipe that breaks the order is hostile input, and gives PERMERROR with the string of draft-12 §14.2 that names it | DK2-007 |
| A null body recipe in a Message-Instance numbered 2 or above ends the rebuilds. Nobody can rebuild the body that an instance below it hashes, so only the header hashes of those instances are compared, and [the result names the recipe](#null-body-recipes) | DK2-007, [ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md), draft-12 §5.2, §13 |
| A `c` step emits each line it copies followed by CRLF, also a last line of the body that has none, as `d` and `u` steps do. A copy of such a last line gets a trace note | DK2-008, [ADR 0087](../../adr/0087-a-dkim2-copy-step-emits-each-line-with-crlf-also-a-last-line-that-has-none.md), draft-12 §5.2 |

### One recipe

A recipe stage rebuilds one earlier body from the body it reads in chunks, as one body recipe describes it (draft-12 §5.2). Lines end at CRLF, and a bare CR or LF is an octet of its line (ADR 0037). Line numbers count the raw body (ADR 0008).

| What the stage reads | What it writes | Requirements |
|---|---|---|
| A line that the running `c` step names | The line and its CRLF, or a CRLF that the stage adds when the line ends the body without one | ADR 0087, draft-12 §5.2 |
| A line that comes before the running `c` step, or after the last step | Nothing | draft-12 §5.2 |
| A `d` or `u` step, once the steps before it are done | Each of its lines, then CRLF | draft-12 §5.2 |
| The end of the body, with a `c` step that names a line past it | PERMERROR, with the string `recipe <value> is invalid` that names the step | DK2-007, draft-12 §14.2, [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

The stage holds the running step, the number of the line it reads, its place in the lines of a `d` or `u` step, and a CR that a chunk ends with. It holds no line of the body (DK2-006). When the body ends, it gives the notes of the trace: each `c` step that copied an empty line at the end of the raw body, with the first such line (ADR 0008), and the `c` step that copied a last line with no CRLF, with that line (ADR 0087).

### The chain of versions

The body recipe of Message-Instance `m=k` rebuilds version `k-1` from version `k` (draft-12 §9.2), and the current body is version `n`, the highest instance. The chain rebuilds every earlier version in the same pass over the body (DK2-006), with a level for each version that a body recipe changes:

```mermaid
flowchart LR
    body["The current body, version n"] --> s1["Stage of m=n: version n-1"]
    s1 --> s2["Stage of m=n-1: version n-2"]
    s2 --> more["..."]
    s1 --> c1["simple canonical octets of version n-1"]
    s2 --> c2["simple canonical octets of version n-2"]
```

| Case | What the chain does | Requirements |
|---|---|---|
| Message-Instance `m=k` has a body recipe with steps | A level rebuilds version `k-1` from the octets of version `k` | draft-12 §5.2, §9.2 |
| Message-Instance `m=k` has no `r=`, or no `b` in it | Version `k-1` is the body of version `k`, and the chain names that version instead of rebuilding it | draft-12 §5.2 |
| Message-Instance `m=k` has a null body recipe, and `k` is 2 or more | The chain ends: it has no level for version `k-1` or for any version below, whose bodies nobody can rebuild | draft-12 §5.2, §13 |
| Message-Instance `m=1` | No level: no version comes before the first instance, so its recipes have none to rebuild | draft-12 §12.1, ADR 0120 |
| A level's octets | Go to the level below and to the level's own `simple` canonicalizer, whose octets the hashes of draft-12 §6.1 take | DK2-006, draft-12 §6.1 |
| The end of the body | Each level ends in turn from the top, once the level above has handed out all of its octets | DK2-006 |
| A `c` step past the end of its version | PERMERROR for the Message-Instance that holds the recipe, with the step, as [The hash comparison](#the-hash-comparison) gives. The versions below aren't built | DK2-007, draft-12 §14.2, [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

Each level holds one buffer of rebuilt octets, which the level below and the canonicalizer both read before the level writes more, so the chain holds one buffer and one stage for each level, never a whole version. The caller takes canonical octets of each version as the body pipeline hands out its forms.

The DKIM2 mode of the public `Canonicalizer` runs the same chain (STR-012, DK2-006). Its caller names a version and gives the Message-Instance values from the highest `m=` down to that version. The chain then has levels only for the versions above and for the one named, and the canonicalizer hands out the octets of that version alone. A version that no body recipe changes streams from the version whose body it is, or from the current body.

The evaluation reads the body as it arrives, while the key questions are still open (DNS-005, DK2-006). The current version goes through a `simple` form of the body pipeline, which also gives the facts of the body as received for the trace (TRC-010), and the earlier versions go through the chain. Each version's canonical octets go to a `sha256` and a `sha512` hash as they come, so no version is held whole:

| Version | Body hashes when the body ends | Requirements |
|---|---|---|
| The current version, the highest `m=` | Its own, from the body pipeline | draft-12 §6.1 |
| A version that a level rebuilds | Its own, from the level's canonicalizer | DK2-006, draft-12 §6.1, §9.2 |
| A version that no body recipe changes | Those of the version whose body it is | draft-12 §5.2 |
| A version below a null body recipe | None: the version keeps its header fields, and its body isn't known | draft-12 §5.2, §13 |
| A version below a body recipe whose `c` step goes past the end | None: the version isn't built, and the evaluation keeps the recipe and its step | [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

Each version's body hashes come with the count of canonical octets they took, and the chain's notes come with the body.

### Header recipes

The header recipes of Message-Instance `m=k` rebuild the header fields of version `k-1` from those of version `k` (draft-12 §5.1, §9.2). The header section is held whole, so each version's set of fields is built in memory, and the header hash of draft-12 §6.2 reads it.

| Case | What the rebuild does | Requirements |
|---|---|---|
| Message-Instance `m=1` | No rebuild: no version comes before the first instance, so its header recipes don't run | draft-12 §9.2 |
| A field name with no recipe | Its fields stay as they are | draft-12 §5.1 |
| A field name with a recipe | The recipe's output replaces all of its fields. An empty recipe removes them | draft-12 §5.1 |
| A `c` step | Copies the fields of that name numbered from start to end, which count from 1 at the bottom of the header section | draft-12 §5.1 |
| A `d` or `u` step | Gives a field of that name for each value, which the hash takes in the `relaxed` form | draft-12 §5.1, §6.2, HCN-005 |
| A `c` step that names a field past the count of that name | PERMERROR for the Message-Instance that holds the recipe, with the string `recipe <value> is invalid` that names the step, as [The hash comparison](#the-hash-comparison) gives. The versions below aren't built | DK2-007, draft-12 §14.2, [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

A field that a recipe emits later stands above one it emits earlier (§5.1), so each name's fields of a rebuilt version are in the order of the recipe from the bottom up, the order in which the hash takes fields of one name (§6.2). The fields that the hash leaves out of the current version (HCN-009) take no part in any version.

## The hash comparison

Each Message-Instance's `h=` is compared with the header and body hashes of the version it describes, which the verifier computes as draft-12 §6.1 and §6.2 set out, with the earlier versions rebuilt from the recipes (draft-12 §14.7). The verifier computes them with both hashes of draft-12 §3.1, which §3 requires every verifier to implement. A hash-name matches as written, and only `sha256` and `sha512` name a hash (draft-12 §2.14, §3.1).

The evaluation builds the versions from the highest `m=` down. Each built version's header hash takes its set of fields, as [Header recipes](#header-recipes) rebuilds them, and its body hash comes from the body as it arrived (DK2-006). A Message-Instance whose recipes have a `c` step past the end holds that step, and the versions below it aren't built. When a header recipe and the body recipe of one instance both have such a step, the instance holds the first in the order of the trace: the header recipes in the order of `h`, then the body recipe.

| Case | Intermediate result | Requirements |
|---|---|---|
| A hash-set of `sha256` or `sha512` whose header hash and body hash both match | PASS | draft-12 §14.7 |
| A hash-set of `sha256` or `sha512` whose header hash or body hash differs, also one of another length than the digest | FAIL | draft-12 §14.7 |
| A hash-set of `sha256` or `sha512` in a Message-Instance below a null body recipe | PASS when its header hash matches, and FAIL when it differs. Its body hash isn't compared, since the body isn't known | draft-12 §13, §14.7 |
| A hash-set with another hash-name, such as `sha1` or `SHA256` | PERMERROR | DK2-010, draft-12 §2.14, §14.7 |
| A group of hash-sets joined by `,` | PASS when every set passes, FAIL when any set fails, otherwise PERMERROR | DK2-010, draft-12 §14.7 |
| The groups joined by `\|` | PASS when any group passes, FAIL when any group fails, otherwise PERMERROR | DK2-010, draft-12 §14.7 |
| A Message-Instance that holds a recipe with a `c` step past the end of the version it reads | FAIL when its own hashes fail, otherwise PERMERROR | DK2-007, draft-12 §14.2, [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |
| A Message-Instance below such a recipe | No result: its version isn't built, its hashes aren't compared, and it takes no part in the combination | [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |
| The Message-Instance fields together | PASS when every instance compared passes, FAIL when any fails, otherwise PERMERROR | draft-12 §13, [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

A result other than PASS carries one of these strings, each after `Message-Instance m=<x>`, where `<x>` is the `m=` digits as written ([ADR 0080](../../adr/0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md)). `<value>` is a hash-name as written, which draft-12 §14.7 asks the string to name ([ADR 0088](../../adr/0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md)).

| Result | Case | String | Requirements |
|---|---|---|---|
| FAIL | `h=` has one group, and the first hash-set in it that fails has a header hash that differs, with or without its body hash | `FAIL: Message-Instance m=<x> header hash <value> mismatch` | draft-12 §14.7 |
| FAIL | `h=` has one group, and the first hash-set in it that fails has a header hash that matches and a body hash that differs | `FAIL: Message-Instance m=<x> body hash <value> mismatch` | draft-12 §14.7 |
| FAIL | `h=` has more than one group, none passes, and a group fails | `FAIL: Message-Instance m=<x> no group of hashes passed` | draft-12 §14.7 |
| PERMERROR | No group passes or fails, and `<value>` is the first hash-name in `h=` that isn't `sha256` or `sha512` | `PERMERROR: Message-Instance m=<x> algorithm <value> unknown` | DK2-010, draft-12 §14.7 |
| PERMERROR | The instance's own hashes pass, and a `c` step of its recipes goes past the end of the version it reads, where `<value>` is the step as compact JSON | `PERMERROR: Message-Instance m=<x> recipe <value> is invalid` | DK2-007, draft-12 §14.2, [ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md) |

The Message-Instances together carry the string of the instance with the highest `m=` whose result is the combined one ([ADR 0096](../../adr/0096-dkim2-message-instances-combine-as-hash-all-the-highest-m-gives-the-string-and-a-recipe-past-the-end-is-its-holders-permerror.md)). Each version is rebuilt from the one above it, so the highest instance that fails lies just below the latest change that no recipe undoes.

assaytrum implements both hashes of draft-12 §3.1 and regards neither as insecure, so the string `algorithm <value> insecure` doesn't arise.

The evaluation compares the hashes once the signatures have passed and the body has ended, whichever comes last. A result other than PASS decides at once, since every check of §14 before the hashes passed (§14.1). Its reason is `Hashes`, at the deepest step on the decided path:

| Failure | Step |
|---|---|
| A FAIL or PERMERROR whose string names a hash-set | That `dkim2.hash_set` |
| FAIL with more than one group | The `dkim2.instance`, which holds the string and names no set |
| A recipe whose `c` step goes past the end | That `dkim2.recipe_step` |

`header.i` is the `i=` of the one DKIM2-Signature whose `m=` names the instance that decides, and none when two or none name it (authres-03 §3.2.2, [ADR 0099](../../adr/0099-the-dkim2-header-d-and-header-i-of-a-field-failure-come-from-the-tags-that-keep-their-rules.md)). When the signatures fail after the body ended, the hash steps are recorded off the decided path.

## The From check

The From check reads the From fields of the version that `i=1` signed, and of each later version that changed them or changed the body, and checks each version's From fields against one signature (draft-12 §11, §11.2, §14.8, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md)). Version `k` is the message that Message-Instance `m=k` describes, and the header recipes of `m=k` rebuild version `k-1` from it, as [Header recipes](#header-recipes) says.

| Version | Checked against | Requirements |
|---|---|---|
| The version that the `m=` of `i=1` names | `i=1` | DK2-012, draft-12 §11 |
| A later version `k` whose From fields differ from those of version `k-1` in number, in order, or in the form that the header hash of §6.2 takes. A change of the display name alone counts, and a refolding doesn't | The lowest `i=` whose `m=` is `k` or more | DK2-012, draft-12 §6.2, §11, §12.1, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| A later version with the From fields of the version before, also when its Message-Instance holds a recipe for `from`, whose body changed: its Message-Instance has a body recipe that isn't null, and the body hashes that the verifier computed for the two versions differ. Below a null body recipe, the verifier knows neither body, and the recipe alone counts as a change | The lowest `i=` whose `m=` is `k` or more, which gives the signing domain for the change | DK2-012, draft-12 §11.2, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| Any other later version with the From fields of the version before. The body stayed the same, or the body recipe is null, which needs no new From field (§11.2) | None: the check doesn't read it | draft-12 §11, §11.2, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |

The versions are checked in ascending order. Two versions `j` and `k`, with `j` below `k`, are checked against the same signature when no signature has an `m=` from `j` to `k-1`: one system added both Message-Instance fields, changed the From field or the body in each, and then signed. The version that `i=1` signed is always the first one, so a change that `i=1` covers needs no other From field (§11.2).

The body hashes of the comparison are the ones that the verifier computes. The values in `h=` don't show a change for certain, because `h=` can hold a group of hash sets with wrong values beside a group that passes (draft-12 §9.3, §14.7).

Each version's From fields are checked against the `d=` of its signature in this order, and the first row that applies decides (draft-12 §7.1 item 3, §11, §14.8, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md)). Each string follows `DKIM2-Signature i=<x>`, with the `i=` of that signature.

| The From fields | Result | Requirements |
|---|---|---|
| More than one From field, also when they hold the same address or one holds only empty groups | FAIL `From has more than one address` | DK2-012, draft-12 §11, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| No From field | FAIL `matching From is not authentic` | DK2-012, draft-12 §14.1, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| A From field that doesn't parse as an address list, also one over the `comment_depth`, `mailbox_count` or `address_size` limit of [Limits](limits.md) | FAIL `matching From is not authentic` | DK2-012, RFC 5322 §3.6.2, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| A From field with only empty groups | FAIL `matching From is not authentic` | RFC 6854 §2.1, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| A From field with more than one address, in a group or not. An empty group adds none | FAIL `From has more than one address` | draft-12 §11, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| An address with a domain literal | FAIL `From uses a domain literal` | DK2-012, draft-12 §7.2 step 2, §11, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| A From domain or `d=` with no lookup form | FAIL `matching From is not authentic` | ADS-003, DK2-012, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| A From domain that matches `d=`, with the From domain as Parameter1 | Authentic | draft-12 §7.1 item 3, §7.2 |
| A From domain that `d=` matches, with `d=` as Parameter1, so that `d=` is a subdomain of it | The Domain Policy Record of the From domain decides | draft-12 §3.9, §7.1 item 3, §11.1 |
| A From domain that matches `d=` in neither direction | FAIL `matching From is not authentic` | draft-12 §7.1 item 3 |

A version that is checked because of its body goes through the same table. Where a row gives FAIL, and where the Domain Policy Record has the `strict` flag, the result is `PERMERROR: Message-Instance m=<x> From header field is unchanged`, with the `m=` of the version as written (draft-12 §11.2, §14.8, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md)). A policy question that failed and a policy record that can't be used give what [Domain Policy Records](#domain-policy-records) says.

The check reads each From field as written: the current fields from the header section, and those of an earlier version from the `d` and `u` steps that give them. The comparison of versions reads the form of §6.2 instead.

The evaluation reads the From fields of every version and checks them against `d=` when the header section ends, since the header recipes need no body. The policy question of each version whose `d=` matches the From domain as its subdomain then goes out with the key questions, after them and by ascending version, and a name already asked goes out once (DNS-005, DNS-007). At that time, a version with unchanged From fields and a body recipe that isn't null counts as changed. When the hashes later show that the recipe rebuilt the same body, the check leaves the version out and doesn't read its answer. A policy name with no lookup form asks nothing ([ADR 0094](../../adr/0094-a-dkim2-policy-name-with-no-lookup-form-asks-no-question-and-its-domain-has-no-domain-policy-record.md)). When a header recipe has a `c` step past the end, the versions below it aren't built, so the From check asks nothing and doesn't run, and the hashes don't pass either. Once every policy question has its answer, the answers decide the checks that match as a subdomain, as [Domain Policy Records](#domain-policy-records) gives, and a missing answer leaves those checks undecided.

The checks of the versions combine as `sig-all` in draft-12 §14.6 step 6 ([ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md)). The check of the lowest version whose result is the combined one gives the result its draft string, or no draft string when the draft has none for that check. A policy answer over `answer_size` is TEMPERROR and a policy question that the check refused is PERMERROR, as [Domain Policy Records](#domain-policy-records) gives, so they rank apart in the combination, and a check that fails decides before either.

A From field with more than one address, with a domain literal or with no domain that can be read can fail in the version that brought it in, and again in a later version that changed the body under it. The first check gives FAIL and the second PERMERROR. The FAIL decides, and its string names the fault of the field.

| The checks of the versions | Result | Requirements |
|---|---|---|
| Each is Authentic | Authentic | DK2-012, draft-12 §14.8 |
| A check fails, by its From fields or by a `strict` policy | FAIL | DK2-012, draft-12 §14.6, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| No check fails, and each that isn't Authentic is TEMPERROR | TEMPERROR | GEN-005, draft-12 §14.6, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |
| No check fails, and at least one is PERMERROR, such as an unchanged From field under a changed body | PERMERROR | DK2-012, draft-12 §14.6, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md) |

The evaluation runs the From check once the hashes pass, with the answers that the check hands over. When the body has ended before the hand-over that checks the signatures, the From check runs in that hand-over. When the hashes pass at the end of the body, the evaluation lists its key names and policy names again, and the check hands over the same answers a second time. A result other than PASS decides at once, since every check of §14 before the From check passed (§14.1). Its reason names a step of the version that decides:

| Failure | Reason | Step |
|---|---|---|
| From fields that don't match `d=` | `AuthenticFrom` | The version's `dkim2.from_version` |
| A changed body under unchanged From fields that don't match `d=`, or whose policy is `strict` | `FromUnchanged` | The version's `dkim2.from_version`, or its `dkim2.policy` for `strict` |
| A Domain Policy Record that breaks a rule | `AuthenticFrom` | That `dkim2.policy_record` |
| A policy question that the check refused, past `dns_question_count` | `Limit` with the limit | None ([ADR 0098](../../adr/0098-a-dkim2-permerror-that-a-limit-decides-has-the-reason-limit-also-where-the-draft-gives-it-a-string.md)) |
| Any other policy failure | `AuthenticFrom` | The version's `dkim2.policy`, since a `dns.txt` outcome isn't a DKIM2 state |

`header.i` is the `i=` of the signature that the version is checked against, which the string names. With `FromUnchanged`, the string names a Message-Instance, and `header.i` is the `i=` of the one DKIM2-Signature whose `m=` names it, and none when two or none do (authres-03 §3.2.2, [ADR 0099](../../adr/0099-the-dkim2-header-d-and-header-i-of-a-field-failure-come-from-the-tags-that-keep-their-rules.md)). A From check that passes decides the result at once, since it is the last check of §14: FAIL with the reason `AwaitingSignature` when the chain of custody awaits the verifying caller's signature ([ADR 0086](../../adr/0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md)), LOCALPASS when a Message-Instance has a null body recipe, and PASS otherwise. Until the From check runs, the evaluation has no result. When the version checks are missing although the hashes passed, the From check doesn't run and the evaluation stays without a result.

## Output states

| State | Meaning | Requirements |
|---|---|---|
| `NONE` | No DKIM2 field | DK2-013, AR-004 |
| `PASS` | A Fully Verified DKIM2 Message | DK2-013 |
| `LOCALPASS` | A Correctly Transported DKIM2 Message that isn't Fully Verified: every check passed, and the message has a null body recipe. It isn't a pass: [Null body recipes](#null-body-recipes) says when to refuse the message | DK2-007, DK2-013, [ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md) |
| `FAIL` | Verification finished, and the message isn't a Correctly Transported DKIM2 Message | DK2-013 |
| `PERMERROR` | A field is absent or malformed, or another error that can't recover | DK2-013 |
| `TEMPERROR` | A DNS record couldn't be fetched | DK2-013, GEN-005 |

No function, English text or example of assaytrum groups `LOCALPASS` with `PASS`.

A state other than `PASS` carries the human-readable string of draft-12 §14 with its placeholders filled in, or none where the draft has none (DK2-013). It also carries a text: the same string, or one of assaytrum's own where the draft has none, as [The text of a result](#the-text-of-a-result) lists.

## Null body recipes

For a `LOCALPASS`, and for a message that awaits the signature of the caller, `Dkim2Result::null_recipes` has an entry for each Message-Instance with a null body recipe, `m=1` included, in ascending order of `m=` ([ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md)).

| Field | Value | Requirements |
|---|---|---|
| `instance` | The `m=` of the Message-Instance | DK2-007 |
| `signature` | The `i=` of the signature for the change: the lowest `i=` whose `m=` is at least `instance` | draft-12 §11.2 |
| `domain` | The signing domain for the change: the `d=` of that signature, as written and in lookup form | DK2-007, ADS-002, draft-12 §11.2 |

| Result | Entries |
|---|---|
| `LOCALPASS` | One or more |
| `FAIL` with the reason `AwaitingSignature` | One for each null body recipe, if the message has any. The caller that `nd=` names decides whether to sign the message (draft-12 §12) |
| Any other | None, because a signature or a check that didn't pass leaves the domains unproven |

A system that writes a null body recipe can keep the From field (draft-12 §11.2). So anyone who received a signed message can send another body under the same From field, and the result is LOCALPASS (THR-029). The verifying caller refuses the message unless it trusts every signing domain that the result names. One domain that it doesn't trust is enough, because that system could have replaced the whole body. Domains compare in lookup form, without regard to ASCII case (ADS-003).

Draft-12 §14.2 asks a verifier that refuses the message to report PERMERROR with `Message-Instance m=<x> has a null recipe`. The verifying caller writes that string, since assaytrum gives LOCALPASS and no draft string.

## The text of a result

`Dkim2Result::text` holds a string for every state other than `PASS` ([ADR 0117](../../adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md)). Where the sections above give a string of draft-12 §14, the text is that string. Otherwise the text is one of the strings of assaytrum's own below, and `draft_text` holds none. `<limit>` is the value that the caller set for the limit, in decimal, and the other placeholders are filled as in the draft's strings. Each value stands unescaped and whole, so it can be as long as the limit on its input, such as `recipe_size` for a recipe step. Only a MAIL FROM or RCPT TO longer than `Limits.address_size` shows its first `address_size` octets ([ADR 0102](../../adr/0102-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature-and-its-string-shows-at-most-address-size-octets-of-it-with-no-control-octet.md)). No value holds CR, LF or another control character below U+0020: each value from a tag is one token, such as digits, a selector, a hash name or a domain, whose grammar excludes them, so does an envelope path that parses, the string shows each such octet of a MAIL FROM or RCPT TO that doesn't parse as U+FFFD (ADR 0102), and the compact JSON of a recipe step escapes them (RFC 8259 §7). A value can hold DEL or UTF-8 beyond ASCII. A caller that puts the text into an SMTP reply or a delivery status notification must fit it to the limits of that place, such as the 512 octets of an SMTP reply line (RFC 5321 §4.5.3.1.5) and the HT and printable ASCII of its text (RFC 5321 §4.2).

`<field>` stands for `Message-Instance m=<x>` or `DKIM2-Signature i=<x>`. A field with no `m=` or `i=` digits, because its tag list breaks draft-12 §8, a value holds an octet outside ASCII, or `m=` or `i=` is missing or isn't `1*DIGIT`, is named by its place instead: `Message-Instance field <n> from the top` or `DKIM2-Signature field <n> from the top`, where `<n>` counts the fields of its kind from 1 at the top of the header section. Each row below applies to the check that decides, which the field tables above order, so a field with no `i=` whose `m=` isn't digits gives `syntax error`.

| Case | Text | Requirements |
|---|---|---|
| A field with no `m=` or `i=` digits, and a fault for which [Message-Instance fields](#message-instance-fields) or [DKIM2-Signature fields](#dkim2-signature-fields) give a string | `PERMERROR: <field>`, then that string | ADR 0080 |
| A tag list that breaks draft-12 §8, a value with an octet outside ASCII, or an `m=` or `i=` that isn't `1*DIGIT` | `PERMERROR: <field> syntax error` | HDR-006, HDR-013 |
| A Message-Instance field with no `m=`, or a DKIM2-Signature field with no `i=` | `PERMERROR: <field> tag=m missing` or `PERMERROR: <field> tag=i missing` | draft-12 §9, §10 |
| More Message-Instance fields than `message_instance_count` | `PERMERROR: more than <limit> Message-Instance fields` | SAF-002 |
| More DKIM2-Signature fields than `dkim2_signature_count` | `PERMERROR: more than <limit> DKIM2-Signature fields` | SAF-002 |
| More signatures in the DKIM2-Signature fields together than `dkim2_sig_set_count` | `PERMERROR: more than <limit> signatures in the DKIM2-Signature fields` | SAF-002 |
| `rt=` with more paths than `rt_entry_count` | `PERMERROR: <field> rt= has more than <limit> addresses` | SAF-002 |
| A path of `mf=` or `rt=` with more octets than `address_size` | `PERMERROR: <field> mf= has an address of more than <limit> octets`, or the same with `rt=` | SAF-002 |
| A key question that the check refused, past `dns_question_count` | `PERMERROR: DKIM2-Signature i=<x> public key <s1> not fetched, past the verifier's limit of <limit> distinct DNS queries for the message` | SAF-002 |
| An RSA key whose modulus has more bits than `rsa_key_bits` | `PERMERROR: DKIM2-Signature i=<x> public key <s1> has more than <limit> bits` | SAF-002, draft-12 §3.2 |
| A malformed Domain Policy Record | `PERMERROR: DKIM2-Signature i=<x> policy for <value> has a syntax error` | REC-054, [ADR 0027](../../adr/0027-a-malformed-dkim2-domain-policy-record-gives-permerror.md) |
| A policy question that the check refused, past `dns_question_count` | `PERMERROR: DKIM2-Signature i=<x> policy for <value> not fetched, past the verifier's limit of <limit> distinct DNS queries for the message` | SAF-002 |
| A message that awaits the verifying caller's signature | `FAIL: DKIM2-Signature i=<x> awaits the signature of <value>`, with the `i=` of the highest signature as `<x>` and its `nd=` as written as `<value>` | [ADR 0086](../../adr/0086-a-dkim2-message-that-awaits-the-callers-signature-is-fail-with-a-reason-of-its-own-and-the-check-options-name-the-domains-the-caller-signs-as.md) |
| A message whose every check passed and that has a null body recipe | `LOCALPASS: Message-Instance m=<x> has a null recipe from d=<value>`, with the `m=` in decimal as `<x>` and the signing domain for the change as written as `<value>`. For each further null body recipe, `, ` and the words from `Message-Instance` on follow | [ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md) |
| More header fields and malformed lines than `header_field_count` | `PERMERROR: header section has more than <limit> fields and malformed lines` | SAF-002 |
| A header field with more octets than `header_field_size` | `PERMERROR: header section has a field of more than <limit> octets` | SAF-002 |
| A header section with more octets than `header_section_size` | `PERMERROR: header section has more than <limit> octets` | SAF-002 |

Combined sig-sets take their draft string and their text from the set that decides them ([The signatures](#the-signatures)). When that set's key is past a limit, `draft_text` holds none and the text is the string for that limit. The Authentication-Results writer puts the text in a comment, with the changes that [Comments](authentication-results.md#comments) lists.

## Signing

```mermaid
sequenceDiagram
    participant Signing
    participant Caller as Signing caller
    Note over Signing: options checked at Signing::new (VAL-230 to VAL-246)
    Signing->>Signing: header section ends: check the earlier DKIM2 fields, the exploded flag, the chain of custody and the From field
    Signing->>Signing: body streams: body hash, and the rebuild from the revision
    Signing->>Signing: message ends: compare the rebuild with the highest Message-Instance
    Signing->>Signing: write the Message-Instance, then the DKIM2-Signature with empty signature values
    Signing-->>Caller: one SigningRequest for each signer
    Caller->>Signing: Signatures
    Signing->>Signing: size check, and verification if asked
    Signing-->>Caller: Message-Instance and DKIM2-Signature fields in the results
```

| Rule | Requirements |
|---|---|
| A Reviser describes its changes, and assaytrum writes the recipes from that description. Signing compares no bodies. A signing caller that has the message as it arrived and as it goes out can get the description from [a comparison of the two](#comparing-two-messages) | DK2-014 |
| The recipe of a changed field gives all of its earlier values, unfolded, and copies no field of the message. The values and lines that are UTF-8 go into `d` steps, and only the others into `u` steps | DK2-014, draft-12 §5, §5.1, SIGN-074 |
| assaytrum rebuilds the earlier version from the recipes it wrote, in the same pass that hashes the new body. Signing stops if the hashes of that version differ from the ones in the highest Message-Instance, or if a recipe copies a line that the new body doesn't have. With no revision, the message itself needs the hashes of the highest Message-Instance | DK2-014, draft-12 §12.1, SIGN-020 to SIGN-023, SIGN-025, SIGN-099 |
| A null body recipe leaves the earlier body unknown, so signing compares only the header hashes | DK2-014, draft-12 §12.1, SIGN-097 |
| The hash sets of the highest Message-Instance combine as in verification, and signing stops when they give FAIL. When assaytrum knows none of the algorithms, it can't tell whether the message changed, and signing goes on | draft-12 §14.7, SIGN-098 |
| A last line with no CRLF that lines follow in the earlier version goes into the recipe as a `d` step, or as a `u` step when it isn't UTF-8, so verifiers that read draft-12 §5.2 either way rebuild the same body. A line that holds a bare CR or LF fits neither step, and the recipe copies it | [ADR 0087](../../adr/0087-a-dkim2-copy-step-emits-each-line-with-crlf-also-a-last-line-that-has-none.md), draft-12 §5.2, SIGN-041, SIGN-105 |
| An unchanged empty line at the end of the new body goes into the recipe as a `d` step, so verifiers rebuild the same body whether they number the lines before or after draft-12 §6.1 drops it | DK2-008, [ADR 0008](../../adr/0008-dkim2-recipe-line-numbers-count-the-raw-body.md), SIGN-103 |
| Signing learns which lines end the body only at the end of the message. It checks the limits at the end of the header section, with a recipe that copies these lines, and again at the end of the message, with the recipe that it writes | DK2-016, STR-001, SIGN-104 |
| `mf=` and `rt=` record the outgoing envelope, or `nd=` replaces them | draft-12 §10.5 to §10.7, VAL-237 |
| `mf=` and `rt=` hold no source route | RFC 5321 §4.1.2, [ADR 0016](../../adr/0016-dkim2-compares-local-parts-as-written-and-ignores-source-routes.md) |
| `Signing::new` refuses a MAIL FROM whose domain is neither `d=` nor a subdomain of it, since no verifier passes that signature | draft-12 §10.8, VAL-246 |
| `exploded` on a message with no DKIM2-Signature yet stops signing | draft-12 §12.5, SIGN-026 |
| A DKIM2 field of the message that breaks a rule of [the DKIM2 fields](#the-dkim2-fields-of-a-message), or their numbering, stops signing, and so does a header recipe that copies a field past the last one. An earlier null body recipe doesn't, since the signing caller can have an arrangement with the next system | DK2-015, draft-12 §12, §13.1, [ADR 0125](../../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), SIGN-078, SIGN-079, SIGN-095 |
| DKIM2 signing stops at [a first line that starts with white space](header-section.md#a-first-line-that-starts-with-white-space) | SGN-007, SIGN-094 |
| A broken link of [the chain of custody](#the-chain-of-custody) stops signing: the checks of `d=` against `mf=` and of the walk, over the earlier signatures and the new one. The outgoing envelope is the one that the new signature records, so nothing else compares it | DK2-015, draft-12 §7.1, §12.2, [ADR 0125](../../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), SIGN-080, SIGN-081 |
| When the new signature is `i=1`, or the revision changes the From fields in the form of §6.2, a From field that fails [the From check](#the-from-check) against `d=` stops signing. When `d=` is a subdomain of the From domain, signing goes ahead, and the signing caller looks at the Domain Policy Record | DK2-015, draft-12 §12.4, [ADR 0125](../../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), SIGN-082 to SIGN-084 |
| When a revision describes the earlier body and the new signature isn't `i=1`, a From field that stays the same has to pass [the From check](#the-from-check) against `d=` too. Otherwise signing stops with `signature.from_unchanged`. A description of the same body counts as a change as well, because signing knows the new body only at the end of the message. A null body recipe needs no new From field | DK2-015, draft-12 §11.2, §12.1, [ADR 0124](../../adr/0124-the-dkim2-from-check-reads-each-version-whose-from-fields-or-body-changed-needs-exactly-one-address-with-a-domain-and-combines-as-sig-all.md), [ADR 0125](../../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), SIGN-116 |
| `i=` is one more than the highest DKIM2-Signature, and `m=` names the highest Message-Instance | draft-12 §10.1, §10.2 |
| A message with no Message-Instance gets `m=1`, and a revision gets the next `m=`. A message that nobody changed gets no new Message-Instance. On a message with no Message-Instance, the recipes of a revision go into `m=1`, and record what changed before the message entered DKIM2 | draft-12 §12.1, SIGN-085, SIGN-096 |
| A new Message-Instance holds one hash set, `sha256`, in the order `m=`, `h=`, `r=` | [ADR 0125](../../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), SIGN-085 |
| The DKIM2-Signature holds `i=`, `m=`, `t=`, `d=`, then `mf=` and `rt=` or `nd=`, then `n=` and `f=` when they are set, and `s=` last | [ADR 0125](../../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), SIGN-086 |
| Both fields fold as a [DKIM-Signature field](dkim.md#signing) does. A value folds only where the draft allows FWS: between two characters of one base64 value, and in `s=` also after the `:` of a selector and after a `,` or a `\|`. No fold stands after a `,` of `rt=` or a `:` of `h=` | draft-12 §2.14, §9.3, §10.5, §10.6, §10.9, [ADR 0125](../../adr/0125-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-the-from-field-or-a-body-change-breaks-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md), SIGN-086 |
| Signing stops with an error that names the limit when a new recipe goes over `recipe_step_count`, `recipe_size` or `recipe_depth`, a new field over `header_field_size`, the fields of its kind over `dkim2_signature_count` or `message_instance_count`, or the signatures in them over `dkim2_sig_set_count`, because a verifier with the same limits refuses the message. For a long `rt=`, the signing caller can send the message to fewer recipients at a time. For a long body recipe, it can ask for a null body recipe, but verification then gives LOCALPASS, and each receiver decides whether to accept the message ([ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md)) | DK2-016, SAF-002, SIGN-087 |
| Each signer of each group gets its own signing request, with the data that [its algorithm](signers.md#algorithms) signs | SGN-002, DK2-009, SIGN-100, SIGN-112 |
| When every request has its answer, DKIM2 signing checks the size of each signature, and with `Dkim2Signing.verify` on also that it verifies, as [Signers](signers.md#the-signer) says. A signer failure, a signature of the wrong size or one that doesn't verify stops DKIM2 signing, and the error names the first such signer in the order of `s=`, whatever the order of the answers | SGN-004, SGN-006, CHK-003, SIGN-101, SIGN-102, SIGN-113 |
| The results hold the DKIM2-Signature first, then the new Message-Instance, both in the form of `SigningOptions.field_form` | DK2-003, STR-009, SIGN-085, SIGN-086 |

### Comparing two messages

`Revision::between` takes the message as it arrived and the message as it goes out, each as one piece, and gives the `Revision` for DKIM2 signing ([ADR 0126](../../adr/0126-a-function-compares-the-original-and-the-edited-message-and-describes-the-changes-for-dkim2-signing.md)). It is a function of its own, because `Signing` takes the body as a stream and holds no earlier body (STR-001).

```mermaid
flowchart TB
    start(["Both messages"]) --> fields["Group the signed fields of each by name, in the form of §6.2"]
    fields --> field{"The fields of a name differ, and an earlier value has a bare CR or LF"}
    field -->|"yes"| fieldError["revision.header_field_break"]
    field -->|"no"| body{"The bodies differ in the form of §6.1"}
    body -->|"no"| none["No body change"]
    body -->|"yes, and the signing caller asks for Null"| null["A null body recipe"]
    body -->|"yes, and it asks for Lines"| lines["Find the unchanged lines"]
    lines --> line{"A replaced line has a bare CR or LF"}
    line -->|"yes"| lineError["revision.body_line_break"]
    line -->|"no"| runs["The earlier lines, unchanged and replaced"]
```

| Rule | Requirements |
|---|---|
| A name whose fields differ gets all its earlier values, from the bottom of the header section up. The names go in ascending order, in lowercase. A name that DKIM2 doesn't sign gets no entry, and a line that isn't a header field counts for nothing | DK2-014, HCN-005, HCN-006, draft-12 §5.1, §6.2, SIGN-117 |
| The earlier values have the form that the signing caller names, as in `SigningOptions.field_form` | DK2-014, STR-008, SIGN-118 |
| The bodies are the same when they differ only in the empty lines at the end and in the CRLF of the last line. The result then has no body change, also when the signing caller asks for a null body recipe | DK2-014, draft-12 §6.1, SIGN-119 |
| The unchanged lines are the equal ones at the start and at the end, then the ones that occur once in each of the parts between them, as far as they keep their order, and the equal lines next to those. Every other line of the original is replaced | DK2-014, draft-12 §5.2, SIGN-120 |
| The time grows as n log n with the size of the messages, and the memory with their size | SAF-004 |
| A changed field or a replaced line that no recipe can hold gives an error. The function never asks for a null body recipe on its own | DK2-014, draft-12 §5, §5.1, API-260, API-261 |

Signing checks the result as it checks any revision, so a wrong original stops signing when the message has a Message-Instance. The guide [Forward a changed message with DKIM2](../../how-to/forward-a-changed-message.md#compare-two-versions-of-the-message) shows the steps for the signing caller.

## Trace

The trace covers every DKIM2 signature of the message, and every change to the message that the DKIM2 fields record (DK2-004).

| Step | Records | Requirements |
|---|---|---|
| Each field | Its tags and their byte ranges | TRC-002 |
| Each step of the verification | Its inputs and outcome, with the section it applies | DK2-004 |
| The chain of custody | The paths compared, and the hint of ADS-024 | ADS-024 |
| Each recipe step | The lines it copied or added | DK2-004 |
| The header hashes | The fields taken and the fields left out, with their rules | HCN-009 |
| The result | The output state and the draft's string | DK2-013 |

[Trace codes](../trace-codes.md#the-dkim2-tree) gives the position of each step and the parameters of each code. The tree has one step for each verifier action of draft-12 §14.2 to §14.8, in the order of the sections, with the key questions of §14.5 under the signatures of §14.6, and the result as its last step.

Signing records the checks that it shares with verification under the same codes ([ADR 0118](../../adr/0118-dkim2-signing-records-the-checks-it-shares-with-verification-under-the-trace-codes-of-verification.md)). [The DKIM2 signing tree](../trace-codes.md#the-dkim2-signing-tree) gives their positions.
