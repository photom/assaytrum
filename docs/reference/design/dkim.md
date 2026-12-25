# DKIM

The steps of DKIM verification and signing (RFC 6376): each signature from its field to its result, the key lookup, the hashes, time checks, the cautions and hints, and the signing path. [Header section](header-section.md), [Tag lists](tag-lists.md) and [Canonicalization](canonicalization.md) cover the steps that DKIM shares with DKIM2.

## Contents

- [Signatures of a message](#signatures-of-a-message)
- [One signature](#one-signature)
- [Field checks](#field-checks)
- [Key checks](#key-checks)
- [Time checks](#time-checks)
- [Results](#results)
- [Cautions and hints](#cautions-and-hints)
- [Signing](#signing)
- [Trace](#trace)

## Signatures of a message

| Rule | Requirements |
|---|---|
| assaytrum verifies DKIM-Signature fields as RFC 6376 says, with the `simple` and `relaxed` canonicalizations for the header fields and for the body | DKV-001 |
| Each DKIM-Signature field is verified on its own, in header order, and gets its own result | DKV-004 |
| Fields after the first `dkim_signature_count` get PERMFAIL with a reason that names the limit | DKV-004, SAF-002 |
| A header limit that stops the splitter gives the whole DKIM check `permerror` | SAF-002 |
| The key questions of all signatures go out when the header section ends, and the body hashes run while the body arrives | DNS-005, STR-001 |
| Two signatures with the same `s=` and `d=` share one key question | DNS-007 |
| Internationalized domain names and addresses in a signature follow RFC 8616 | DKV-007 |
| Every DKIM-Signature field is read with the grammar of internationalized header fields: a field that holds UTF-8 is itself one (RFC 6532 §3), so its values may hold UTF-8 as RFC 8616 §5 allows, with no input that says the message is internationalized | HDR-006 |

## One signature

```mermaid
flowchart TD
    field["DKIM-Signature field"] --> tags{"The tag list parses"}
    tags -->|"no"| syn["PERMFAIL, signature syntax error"]
    tags -->|"yes"| checks{"The field checks pass"}
    checks -->|"no"| permf["PERMFAIL with the check's reason"]
    checks -->|"yes"| key["Key question: s._domainkey.d"]
    key -->|"temporary failure"| temp["TEMPFAIL, key unavailable"]
    key -->|"no key record"| nokey["PERMFAIL, no key for signature"]
    key -->|"records"| keyok{"A key record passes the key checks"}
    keyok -->|"no"| keyfail["PERMFAIL with the key's reason"]
    keyok -->|"yes"| body{"The computed body hash equals bh="}
    body -->|"no"| bh["PERMFAIL, body hash did not verify"]
    body -->|"yes"| sig{"The signature verifies over the header hash"}
    sig -->|"no"| bad["PERMFAIL, signature did not verify"]
    sig -->|"yes"| ok["SUCCESS"]
```

The body hash and the header hash come from [Canonicalization](canonicalization.md). The body hash runs for every signature that passed its field checks, so a key that arrives late costs no second pass (STR-010).

## Field checks

A field check is one check of a DKIM-Signature field before its key is looked up. assaytrum runs them in the order of this table, and the first that fails decides the outcome. [`DkimFieldCheck`](https://photom.github.io/assaytrum/api/assaytrum/enum.DkimFieldCheck.html) names each one.

| Check | Fails with | Requirements |
|---|---|---|
| The tag list parses, with no tag twice, and then each tag that RFC 6376 defines decodes under its own rule, in the order of the field. `dkim.tags` records the first that fails, before any other check runs | PERMFAIL, signature syntax error | HDR-006, HDR-007, RFC 6376 §3.5, RFC 6376 §6.1.1 |
| `v`, `a`, `b`, `bh`, `d`, `h` and `s` are present | PERMFAIL, signature missing required tag | RFC 6376 §6.1.1 |
| `v=1` | PERMFAIL, incompatible version | RFC 6376 §6.1.1 |
| `a=` is `rsa-sha256` or `ed25519-sha256` (RFC 8463). `rsa-sha1` never verifies. `nistp384-sha384`, which dns-04 §6.1 leaves optional for DKIM, is an unsupported algorithm | PERMFAIL, the algorithm | DKV-002, RFC 8301 §3.1, [ADR 0121](../../adr/0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md) |
| Each name in `c=` is `simple` or `relaxed`, as written. A missing `c=` or body name means `simple` | PERMFAIL, unsupported canonicalization | HDR-007, RFC 6376 §3.4, ADR 0068 |
| The domain of `i=` is `d=` or a subdomain of it, compared in lookup form. A `d=` with no lookup form passes this check, so a later check fails it: the DNS-name check, unless one before it fails first. An `i=` domain with no lookup form fails this one | PERMFAIL, domain mismatch | ADS-002, ADS-013, RFC 6376 §6.1.1 |
| `h=` names From | PERMFAIL, From field not signed | RFC 6376 §6.1.1 |
| `x=` is later than `t=` | PERMFAIL, the times | TIM-003, RFC 6376 §3.5 |
| `d=`, `s=` and the key name `s._domainkey.d` have lookup forms that fit ADS-004 | PERMFAIL, the name rule | ADS-004, ADS-008, DNS-008 |
| `x=` hasn't passed, and `t=` isn't in the future | PERMFAIL, signature expired, or a future timestamp, unless time checks are off | TIM-002 |

## Key checks

The key comes from the TXT records at `s._domainkey.d`. This is the query method `dns/txt`, the default of `q=` and the only method that RFC 6376 defines. assaytrum ignores any other method in `q=` (RFC 6376 §3.5), and the default applies when `q=` names no known method. So `q=` never changes the lookup (DKV-015).

A DKIM key record is a [tag list](tag-lists.md) with the tags of RFC 6376 §3.6.1, as erratum 5137 corrects them (DKV-005, REC-050).

| Check | Fails with | Requirements |
|---|---|---|
| A record whose first tag is `v=` with another value than `DKIM1`, as written, is dropped before its other values are read, also when the rest of it doesn't parse as a DKIM1 tag list | The next record, or no key | REC-050 |
| At most `key_record_count` records are left after that drop | PERMFAIL before any is tried | REC-052, SAF-002, [ADR 0025](../../adr/0025-a-dkim-selector-with-several-key-records-passes-if-any-of-them-verifies-the-signature.md) |
| The tag list parses, `v=` is the first tag if it appears, and then each tag of RFC 6376 §3.6.1 decodes under its rule, in the order of the record, before the service check. `p=` is present | PERMFAIL, key syntax error | REC-050, RFC 6376 §6.1.2 |
| `s=` lists `*` or `email`, checked once every value decoded, so a record not for email never reaches the checks below | The record is dropped | REC-050 |
| `h=` lists the hash of `a=`, if the record has `h=` | PERMFAIL, inappropriate hash algorithm | REC-051, RFC 6376 §6.1.2 |
| `p=` isn't empty | PERMFAIL, key revoked | REC-051, RFC 6376 §6.1.2 |
| `k=` fits `a=` | PERMFAIL, inappropriate key algorithm | REC-051, RFC 6376 §6.1.2 |
| With `t=s` in the key, the domain of `i=` equals `d=` | PERMFAIL, domain mismatch | REC-050, [ADR 0044](../../adr/0044-a-dkim-signature-that-breaks-the-s-flag-of-its-key-gets-permfail-domain-mismatch.md) |
| The key data decodes: an RSAPublicKey, a SubjectPublicKeyInfo that holds one, or 32 octets of Ed25519 | PERMFAIL, key syntax error | REC-051, [ADR 0026](../../adr/0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md) |
| An RSA modulus has from 1,024 bits to `rsa_key_bits`, and an exponent of at most `rsa_exponent_bits` | PERMFAIL with the size | DKV-003, REC-051, [ADR 0043](../../adr/0043-rsa-public-exponents-have-a-size-limit-in-dkim-and-must-be-65537-in-dkim2.md) |

`h=`, `s=` and `t=` are lists separated by colons, and an entry that assaytrum doesn't know is ignored. `n=` has to fit its grammar and has no other effect (REC-050).

With several records left, the signature passes if any of them verifies it, and the result lists each record with its own reason (REC-052, [ADR 0025](../../adr/0025-a-dkim-selector-with-several-key-records-passes-if-any-of-them-verifies-the-signature.md)). assaytrum tries the records in ascending order of their octets, so neither the result nor the trace depends on the order of the records in the answer. When none verifies it, the signature takes the reason of the first record tried that passed its key checks, or of the first record if none did ([ADR 0056](../../adr/0056-authentication-results-map-each-typed-reason-to-one-result-value.md)).

## Time checks

```mermaid
flowchart LR
    t["t= and x="] --> order{"x= later than t="}
    order -->|"no"| fail1["PERMFAIL, always"]
    order -->|"yes"| on{"Time checks on"}
    on -->|"yes"| cmp{"x= passed, or t= in the future"}
    cmp -->|"yes"| fail2["PERMFAIL"]
    cmp -->|"no"| go["Go on"]
    on -->|"no"| skip["Go on, and record what the check would have said"]
```

| Rule | Requirements |
|---|---|
| The verification time is the time the message was received, never a clock | TIM-001 |
| Time checks are on by default, and the verifying caller can turn them off, since RFC 6376 §3.5 makes both checks optional for verifiers | TIM-002 |
| Checks that don't use the verification time still run | TIM-003 |
| With time checks off, the trace records the skipped check and its outcome | TIM-004 |
| A `t=` or `x=` of more than 12 digits is infinite | HDR-013 |
| `x=` has passed when the verification time is later than it, and `t=` is in the future when it is later than the verification time. An infinite `x=` never passes, and an infinite `t=` is always in the future | RFC 6376 §3.5, HDR-013 |
| Both time checks run and go into the trace, `dkim.expiration` then `dkim.timestamp`, and the one that fails gives the signature its reason. They can't both fail, since `x=` is later than `t=` | TIM-002, TIM-003, TIM-004 |

## Results

| Outcome | Reasons | Requirements |
|---|---|---|
| `success` | The signature verified, with the testing flag, set when a key that verified it has `t=y`, and the octets after any `l=` cut | DKV-006, DKV-009, REC-052 |
| `permfail` | The field check (`DkimFieldCheck`), key check (`DkimKeyCheck`), body hash or signature that failed, or the limit, such as `dns_question_count` when the check refused the key question. The testing flag is set when a key record that assaytrum tried has `t=y` | DKV-009, GEN-004, RFC 6376 §3.6.1, §3.9, SAF-002 |
| `tempfail` | The key question failed, with the resolver's description or the limit the answer went over | GEN-005, DNS-009, SAF-004 |
| `permerror` for the check | A header limit stopped the splitter | SAF-002 |

The testing flag says that the domain tests DKIM. A key record with `t=y` verifies a signature like any other key record, because the steps of RFC 6376 §6 never read the flag. RFC 6376 §3.6.1 tells a verifier to treat mail from a signer in testing mode like unsigned mail, also when the signature fails, and the verifying caller applies that (DKV-009, [ADR 0020](../../adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md)).

DMARC takes each `d=` of a `success` as a DKIM identifier, by its position (DMC-005). [Authentication-Results](authentication-results.md#dkim) maps each reason to a result value.

## Cautions and hints

| Kind | When | Requirements |
|---|---|---|
| Caution | A pass with an RSA key under 2,048 bits, with an `l=` tag, or with an `h=` that names From only as often as the message has From fields | DKV-010 |
| Caution | `h=` selects the signature's own field | HCN-004 |
| Fact | The body hash matched and the signature failed | DKV-012 |
| Hint | That fact, with Subject, Reply-To or Sender in `h=` | DKV-012 |
| Hint | The body hash didn't match | DKV-013 |
| Hint | A `simple` header signature failed while its body hash matched | DKV-014 |

None of them changes a result (TRC-003).

## Signing

```mermaid
sequenceDiagram
    participant Signing
    participant Caller as Signing caller
    Note over Signing: options checked at Signing::new (VAL-220 to VAL-229)
    Signing->>Signing: header section ends: stop at a header limit, at a folded first line, or unless there is one From field, then build h= from the list and the names to oversign
    Signing->>Signing: body streams through the body hash
    Signing->>Signing: message ends: build the field with b= empty, and its header hash input
    Signing-->>Caller: SigningRequest with the SHA-256 hash
    Caller->>Signing: Signature
    Signing->>Signing: size check, and verification if asked
    Signing-->>Caller: DKIM-Signature field in the results
```

| Rule | Requirements |
|---|---|
| assaytrum signs with `rsa-sha256` and `ed25519-sha256`, through [the signer](signers.md#the-signer) of the signing caller, and refuses an RSA key under 1,024 bits | DKS-001, SGN-001, SGN-003 |
| `h=` names each listed field the message has, as often as it has it, plus one more when the field is oversigned, even when the message lacks it. From is always listed, and the names to oversign are From, Reply-To, Subject, To and Cc by default | DKS-003, [ADR 0105](../../adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md) |
| A name listed twice counts once, at the place of its first listing, and `h=` writes each name in ASCII lowercase. RFC 6376 §3.5 compares names without regard to case | DKS-003, [ADR 0105](../../adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md) |
| Each name to oversign is one of the list, and isn't DKIM-Signature, so `Signing::new` refuses any other (VAL-229) | DKS-006, [ADR 0105](../../adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md) |
| DKIM signing stops with `signature.from_count` unless the header section holds exactly one From field, which RFC 5322 §3.6 requires and DMARC needs | DKS-003, [ADR 0105](../../adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md) |
| DKIM signing stops at [a first line that starts with white space](header-section.md#a-first-line-that-starts-with-white-space) | SGN-007 |
| DKIM signing reads the header section once, when it ends, and stops with `signature.header_limit` when the section reached a header limit. A line outside the octets of the section, which no split gives, stops it the same way with `header_section_size`, so the signing still finishes without a panic | SAF-002, SGN-004, [ADR 0004](../../adr/0004-no-input-makes-assaytrum-panic.md) |
| `h=` names `dkim-signature` once for each such field at signing time, and never for the new one | DKS-006 |
| No name in `h=` holds `;`. RFC 5322 allows it in a field name, but RFC 6376 §3.2 keeps it out of a tag value, so `Signing::new` refuses such a name (VAL-226) | DKS-003, RFC 6376 §3.2 |
| No name in `h=` has more than 994 octets, so `Signing::new` refuses a longer one (VAL-226). A name never breaks, and a name too long for a line stands on a line of the fold's tab, `h=`, the name and `:` or `;`, which then stays within the 998 octets of RFC 5322 §2.1.1 | DKS-003, [ADR 0106](../../adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) |
| `t=` is the signing time of the signing options, and `x=` is `t=` plus the expiration, both in decimal seconds. No `l=` is written | DKS-004 |
| The field holds `v=1`, `a=`, `c=`, `d=`, `s=`, `t=`, `x=` when there is an expiration, `h=`, `bh=` and `b=`, in that order. `c=` names both algorithms, and `i=`, `q=` and `z=` stay out because their defaults hold | DKS-004, [ADR 0106](../../adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) |
| Lines hold at most 78 characters, counted from `DKIM-Signature: ` and in characters (RFC 6532 §3.4). A tag that doesn't fit on its line after one space comes after a fold: the line break of `FieldForm` and one tab. Only `h=` can be longer than a line, and it breaks after a colon. A name never breaks | STR-009, [ADR 0106](../../adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) |
| `b=` comes last. It starts on the current line when ` b=` fits there, and its value fills each line, so the field hashed with `b=` empty (RFC 6376 §3.7) holds the octets of the field written up to `b=` | HCN-003, [ADR 0106](../../adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) |
| The header hash input of the field being written takes the fields that `h=` selects, from the bottom up, then the field with `b=` empty as the message will hold it: `DKIM-Signature: ` and CRLF folds, whatever `FieldForm` the signing caller asks for, as STR-008 rebuilds a field that a milter hands over. The field is in no line of the header section, so no name selects it | HCN-003, STR-008, STR-009 |
| The signing caller puts the fields above the first header field, as RFC 6376 §3.5 asks. Placed below a DKIM-Signature field that its `h=` names, a field would select itself at verification, and its signature would fail | DKS-005, [ADR 0028](../../adr/0028-dkim-h-selection-counts-the-signatures-own-dkim-signature-field.md) |
| Each `DkimSigning` gives one field, so RSA and Ed25519 can sign together | DKS-002 |
| `Signing::new` keeps the tag values it checked for each entry: `a=`, `c=`, `d=` and `s=` as given and in lookup form, `t=` as the signing time, `x=` as the signing time plus the expiration, so `x=` is greater than `t=` (RFC 6376 §3.5), and the size of the signature that the stated key gives. The end of the message builds each field from them | DKS-004, [ADR 0104](../../adr/0104-dkim-signing-writes-d-and-s-in-u-labels-only-when-the-header-section-already-holds-utf-8.md) |
| At the end of the message, DKIM signing hands out one signing request for each field, in the order of the entries. It holds the SHA-256 hash of the field's header hash input, and the domain and the selector in lookup form, which together name the key record. A step that no input fails, such as a missing body hash, stops DKIM signing with `header_section_size`, as at the end of the header section | SGN-002, RFC 6376 §3.7, RFC 8463 §3, [ADR 0004](../../adr/0004-no-input-makes-assaytrum-panic.md) |
| When every request has its answer, DKIM signing checks the size of each signature, and with `DkimSigning.verify` on also that it verifies, as [Signers](signers.md#the-signer) says. It then writes each field with its signature, in the order of the entries and in the form of `SigningOptions.field_form`, with `d=` and `s=` in the form the request hashed. A signer failure, a signature of the wrong size or one that doesn't verify stops DKIM signing. The results keep the error of the lowest entry that stopped, whatever the order of the answers, and the error names the signer in lookup form, as its request does | SGN-004, SGN-006, STR-009, CHK-003, RFC 8017 §8.2.1, RFC 8032 §5.1.6 |
| DKIM signing holds a pipeline with one form for each distinct body canonicalization of its fields, with no `l=`, and one SHA-256 state for each form, so fields that share a body canonicalization share one body hash | STR-010, DKS-004 |
| `d=` and `s=` keep the form the signing caller gave when the header section holds an octet outside ASCII, the new field not counted, and are in A-labels otherwise | ADS-008, [ADR 0104](../../adr/0104-dkim-signing-writes-d-and-s-in-u-labels-only-when-the-header-section-already-holds-utf-8.md) |
| Only the header fields to add come back, top to bottom: the field of `dkim[0]` first. The library never returns the whole signed message, because a signature exists only after the body has streamed past (STR-001) | DKS-005, [ADR 0106](../../adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md) |

## Trace

| Step | Code | Records | Requirements |
|---|---|---|---|
| Each signature | `dkim.signature`, with `dkim.tags`, `dkim.tag`, `dkim.fields`, `dkim.expiration` and `dkim.timestamp` | Its tags with their byte ranges, each check and its outcome, and each time check, skipped or not | TRC-002, TIM-004 |
| The key | `dkim.key`, with `dns.txt` and `dkim.key_record` | The question, the answer, each record with its flags and its own outcome | TRC-008, REC-052 |
| `h=` | `dkim.h_name`, under `dkim.header_hash` | The instance each name selected, or none | DKV-011 |
| The hashes | `dkim.header_hash`, `dkim.signature_field`, `dkim.body_hash` and the `body.*` steps | The header hash input, the body steps, the computed and stated hashes | HCN-009, TRC-010 |
| The signature | `dkim.verification`, with `dkim.header_changed` | The key record that decided, and what a body hash match with a failed signature shows | DKV-012 |
| Cautions | `dkim.caution.*` | The cautions of DKV-010, HCN-004 and REC-052 | TRC-003 |
| Signing | `dkim.sign`, `dkim.sign.signature` and its children | The `h=` list, the hashes, the request to the signer, the size check and the field written, with no byte of a key | DKS-005, SGN-004, SEC-002 |

[Trace codes](../trace-codes.md#the-dkim-tree) gives the position of each step and the parameters of each code, and [the signing tree](../trace-codes.md#the-signing-tree) those of signing.
