# Authentication-Results

How assaytrum writes an Authentication-Results header field from the results of a check (RFC 8601), and how it reads one: the order of the results, the result value and properties of each method, the `reason` and comment texts, how values are quoted and folded, the grammar that the parser takes, and the comparison of an authserv-id. [ADR 0056](../../adr/0056-authentication-results-map-each-typed-reason-to-one-result-value.md) records the mappings. [`AuthenticationResults`](https://photom.github.io/assaytrum/api/assaytrum/struct.AuthenticationResults.html) gives the API.

## Contents

- [The field](#the-field)
- [SPF](#spf)
- [DKIM](#dkim)
- [DMARC](#dmarc)
- [DKIM2](#dkim2)
- [Values](#values)
- [Comments](#comments)
- [Folding](#folding)
- [Reading a field](#reading-a-field)

## The field

```mermaid
flowchart TD
    results["Results of a check"] --> id["authserv-id, and the time-checks comment if they were off"]
    id --> spf["spf for HELO, then spf for MAIL FROM"]
    spf --> dkim["dkim, one result per signature in header order"]
    dkim --> dkim2["dkim2, one result"]
    dkim2 --> dmarc["dmarc, one result"]
```

| Rule | Requirements |
|---|---|
| assaytrum writes one field with every result of the check, in the order of the diagram. A kind that didn't run has no result | AR-001, RFC 8601 §4 |
| Each typed reason gives one result value, and each result carries the properties of RFC 8601 §2.7.1 and §2.7.2 and the `header.from` of RFC 9989 §9.1, as the sections below list them | AR-006, [ADR 0056](../../adr/0056-authentication-results-map-each-typed-reason-to-one-result-value.md) |
| The field holds no version after the authserv-id, which means version 1 | RFC 8601 §2.2 |
| Each result has a `reason`, a fixed phrase that the typed reason selects, and never a value from the message, the envelope or DNS | AR-002 |
| assaytrum never writes the `policy` result or the `policy` ptype, because it applies no local policy | GEN-006, RFC 8601 §2.4 |
| The explanation of an SPF `fail` (`exp=`) never enters the field. It is text from a third party, and the result carries it | REC-016, TRC-013 |

## SPF

One result for each identity that SPF checked: HELO first, then MAIL FROM.

| Outcome | Result |
|---|---|
| `none`, `neutral`, `pass`, `fail`, `softfail`, `temperror`, `permerror` | The same word (RFC 8601 §2.7.2) |

| Property | Value | Requirements |
|---|---|---|
| `smtp.helo` | The HELO name, for the HELO identity. The property is left out when the name isn't ASCII: a client may send only ASCII names in HELO, and the message may be one that can't hold a header field with UTF-8 | RFC 8601 §2.7.2, RFC 6531 §3.7.1, ADS-022 |
| `smtp.mailfrom` | The domain of MAIL FROM, for the MAIL FROM identity. With a null MAIL FROM, SPF checks `postmaster@` the HELO name as that identity, and the value is the HELO name. The property is left out when that domain has no lookup form: for a MAIL FROM whose domain can't be read, the result holds all of it, with its local part | RFC 8601 §2.7.2, RFC 7208 §2.4 |

The value never holds the local part, because assaytrum can't tell whether a record provides for authenticating it (RFC 8601 §2.7.2). Reported erratum 6027 against RFC 8601 reads `smtp.mailfrom` as a mailbox, and a new ADR replaces ADR 0056 if the erratum is verified.

| `SpfReason` | `reason` |
|---|---|
| `Matched` | `mechanism matched` |
| `Default` | `no mechanism matched` |
| `NoValidDomain` | `no valid domain` |
| `NoRecord` | `no SPF record` |
| `SeveralRecords` | `several SPF records` |
| `TemporaryFailure` | `DNS temporary failure` |
| `Syntax` | `SPF record syntax error` |
| `LookupLimit` | `too many DNS lookups` |
| `VoidLookupLimit` | `too many void lookups` |
| `MxLimit` | `too many MX records` |
| `CheckLimit` | `limit reached` |
| `Nested` | `error in included or redirected record` |

## DKIM

One result for each DKIM-Signature field up to `dkim_signature_count`, in header order (RFC 8601 §2.7.1). The signatures after them share one result, `dkim=permerror (signatures not checked: N) reason="limit reached"`, without properties ([ADR 0114](../../adr/0114-a-generated-authentication-results-field-has-one-result-for-the-dkim-signatures-past-the-limit-and-no-value-over-320-octets.md)). A message with no DKIM-Signature field gives `dkim=none`. A header limit that stops DKIM before any signature gives one `dkim=permerror` with the reason `header limit reached` and no properties.

| `DkimReason` | Result | `reason` |
|---|---|---|
| `Verified` | `pass` | `signature verified` |
| `BodyHash` | `fail` | `body hash did not verify` |
| `Signature` | `fail` | `signature did not verify` |
| `Field` with `Expired` | `fail` | `signature expired` |
| `Field` with `FutureTimestamp` | `fail` | `timestamp in the future` |
| `Field` with `Syntax` | `neutral` | `signature syntax error` |
| `Field` with `MissingTag` | `neutral` | `signature missing required tag` |
| `Field` with `Version` | `neutral` | `incompatible version` |
| `Field` with `Algorithm` | `neutral` | `unsupported algorithm` |
| `Field` with `Canonicalization` | `neutral` | `unsupported canonicalization` |
| `Field` with `DomainMismatch` | `neutral` | `domain mismatch` |
| `Field` with `FromNotSigned` | `neutral` | `From field not signed` |
| `Field` with `TimeOrder` | `neutral` | `expiration not after timestamp` |
| `Field` with `Name` | `neutral` | `invalid domain or selector` |
| `Key` with `NoKey` | `permerror` | `no key for signature` |
| `Key` with `Syntax` | `permerror` | `key syntax error` |
| `Key` with `Revoked` | `permerror` | `key revoked` |
| `Key` with `KeyAlgorithm` | `permerror` | `inappropriate key algorithm` |
| `Key` with `HashAlgorithm` | `permerror` | `inappropriate hash algorithm` |
| `Key` with `DomainMismatch` | `permerror` | `domain mismatch` |
| `Key` with `KeySize` | `permerror` | `key size out of range` |
| `Key` with `ExponentSize` | `permerror` | `key exponent too large` |
| `Limit` | `permerror` | `limit reached` |
| `KeyTemporaryFailure` | `temperror` | `key unavailable` |

Where RFC 6376 §6.1 names the failure, the phrase is its text. RFC 8601 §2.7.1 gives `fail` to a signature that failed verification, `neutral` to one that couldn't be processed, and `permerror` to an error that a later attempt won't fix. When a selector has several key records and none verifies the signature, the result comes from the reason of the first record that passed its key checks, so a usable key gives `fail` and only unusable keys give `permerror` ([dkim.md](dkim.md#key-checks)).

| Property | Value | Written when | Requirements |
|---|---|---|---|
| `header.d` | `d=` as written | The field has a `d=` whose value keeps its rule, even one whose labels don't fit | RFC 8601 §2.7.1 |
| `header.i` | `i=` after dkim-quoted-printable decoding | The field has an `i=` whose value keeps its rule | RFC 8601 §2.7.1, ADS-013 |
| `header.a` | `a=` as written | The field has `a=` | RFC 8601 §6.3.1 |
| `header.s` | `s=` as written | The field has `s=` | RFC 8601 §6.3.2 |

The properties appear with every result of a signature that the check read, as in RFC 8601 Appendix B.6, so a reader can tell the signatures apart.

## DMARC

One result (DMC-002).

| `DmarcReason` | Result | `reason` |
|---|---|---|
| `AlignedPass` | `pass` | `aligned identifier passed` |
| `NoAlignedPass` | `fail` | `no aligned identifier passed` |
| `NoRecord` | `none` | `no DMARC policy record` |
| `TemporaryFailure` | `temperror` | `DNS temporary failure` |
| `SuffixUnavailable` | `temperror` | `public suffix unavailable` |
| `UnfinishedResult` | `temperror` | `SPF or DKIM temporary error` |
| `Limit` | `permerror` | `limit reached` |
| `Threat` | `permerror` | `From field threat` |
| `NotApplied` with `NoFrom` | `permerror` | `no From field` |
| `NotApplied` with `NoMailbox` | `permerror` | `no mailbox in From field` |
| `NotApplied` with `DomainLiteral` | `permerror` | `From domain is a literal` |
| `NotApplied` with `SeveralRecords` | `permerror` | `several DMARC records` |
| `NotApplied` with `NoValidPolicy` | `permerror` | `no valid policy` |

RFC 9989 §9.2 and RFC 7489 §11.2 register no result for a message that DMARC can't evaluate, or for the denial of DMARC processing attack of RFC 9989 §11.5. Of the registered results, `permerror` is the one for an error that a later attempt won't fix.

| Property | Value | Written when | Requirements |
|---|---|---|---|
| `header.from` | The author domain as written in the From field, without the comments and white space inside it, so that a comment can't pass for a part of the domain | The result has an author domain | RFC 9989 §9.1, RFC 7489 §11.1, RFC 5322 §4.4 |

assaytrum never writes `policy.dmarc`: RFC 9989 §9.1 defines it as the policy applied after policy options, and the verifying caller decides that (GEN-006).

## DKIM2

The `dkim2` result follows AR-004: one result, the values of authres-03 §3.1, and `header.d` and `header.i` as authres-03 §3.2 says. A result other than `pass` or `none` also has the text of the DKIM2 result in a [comment](#comments). authres-03 §3.3 asks for it except with `localpass`, whose comment names each null body recipe and its signing domain.

| `Dkim2Reason` | Result | `reason` |
|---|---|---|
| `NoFields` | `none` | `no DKIM2 header fields found` |
| `Verified` | `pass` | `signatures and chain of custody verified` |
| `NullRecipe` | `localpass` | `null recipe hides an earlier body` |
| `Fields` | `permerror` | `DKIM2 header fields not valid` |
| `Timestamps` | `fail` | `timestamp out of range` |
| `ChainOfCustody` | `fail` | `chain of custody broken` |
| `AwaitingSignature` | `fail` | `message awaits the next signature` |
| `Keys` | `temperror` | `public key unavailable` |
| `Keys` | `permerror` | `public key missing or not usable` |
| `Signatures` | `fail` | `signature did not verify` |
| `Signatures` | `permerror` | `signature could not be checked` |
| `Hashes` | `fail` | `header or body hash did not match` |
| `Hashes` | `permerror` | `message hashes could not be checked` |
| `AuthenticFrom` | `fail` | `From field not authentic` |
| `AuthenticFrom` | `temperror` | `domain policy unavailable` |
| `AuthenticFrom` | `permerror` | `domain policy not usable` |
| `FromUnchanged` | `permerror` | `From field unchanged under a changed body` |
| `Limit` | `permerror` | `limit reached` |

The result value is the state (authres-03 §3.1). A verifying caller that refuses a message with LOCALPASS still gets `localpass` in the field ([ADR 0120](../../adr/0120-a-null-body-recipe-gives-localpass-and-the-result-names-each-one-with-its-signing-domain.md)). Four reasons occur with more than one state, and there the state selects the phrase too. With `temperror` or `permerror`, a key, a hash algorithm, a recipe or a policy record kept the check from finishing.

| Property | Value | Written when | Requirements |
|---|---|---|---|
| `header.d` | `d=` as written | One DKIM2-Signature field within `dkim2_signature_count` has a tag list that parses, an `i=` whose value is 1, and a `d=` that keeps its rule, even if another of its tags breaks | authres-03 §3.2.1, AR-004, [ADR 0099](../../adr/0099-the-dkim2-header-d-and-header-i-of-a-field-failure-come-from-the-tags-that-keep-their-rules.md) |
| `header.i` | The `i=` of the signature that the failure is attributed to, as the draft string names it (ADR 0080): its digits as written, or the value for a duplicated `i=` | The result isn't `pass`, `localpass` or `none`, and the failure names one signature | authres-03 §3.2.2, AR-004, [ADR 0099](../../adr/0099-the-dkim2-header-d-and-header-i-of-a-field-failure-come-from-the-tags-that-keep-their-rules.md) |

`header.d` appears with every result, as for DKIM1. With `pass`, it is an authenticated identity. With `localpass`, the signature of the domain verified too, but the body as received belongs to the system that wrote the null body recipe. With any other result, nothing proves the domain (authres-03 §3.2.1). A header section that a header limit stopped gives neither property, since DKIM2 reads no field of it.

A failure of draft-12 §14.2 names a signature as follows. Each DKIM2-Signature field within `dkim2_signature_count` is read as far as its tag list, and its `i=` and `m=` count only where they keep their rule.

| Failure | Signature named |
|---|---|
| A DKIM2-Signature field fails its own checks | That field, if its `i=` keeps its rule |
| Two DKIM2-Signature fields have the same `i=` | That `i=` |
| A Message-Instance field fails its own checks with an `m=` that keeps its rule, is missing, or is duplicated | The one DKIM2-Signature field whose `m=` has that value, if its `i=` keeps its rule. None when two fields or none have it, or when the `m=` is too large to hold |
| More fields of a kind than its count limit, a missing `i=`, or a Message-Instance field that no signature covers | None |

A timestamp failure of draft-12 §14.3 names the signature that its draft string names, the lowest `i=` whose `t=` fails. A failure of the chain of custody of draft-12 §14.4 names the signature that follows `DKIM2-Signature` in its draft string: the highest signature for the envelope, the signature whose `d=` doesn't match its `mf=`, the signature with `nd=` for an `nd=` that the signature above doesn't match, and the upper signature of the other links. A message that awaits the verifying caller's signature names the highest signature. The checks of draft-12 §14.5 to §14.8 name their signature with their steps. A failure of the hashes of §14.7 names the one DKIM2-Signature whose `m=` has the value of the Message-Instance that decides, and none when two or none have it. A failure of the From check of §14.8 names the signature that the deciding version is checked against, which its draft string names. When its draft string names a Message-Instance, because the body changed and the From field didn't, it names a signature as a failure of the hashes does.

## Values

| Item | Form | Requirements |
|---|---|---|
| `reason` | A quoted-string, because every phrase holds spaces | RFC 8601 §2.2, RFC 2045 §5.1 |
| A domain, or `local-part@domain` | Bare when it matches `domain-name` of RFC 6376 §3.5, or `[local-part] "@" domain-name` with the local part of RFC 5322 §3.4.1. The local part may hold UTF-8, and the domain U-labels. An email identity has to use this form | RFC 8601 §1.5.2, §2.2, §2.7.1, RFC 6531 §3.3 |
| `header.a`, `header.s` | Bare when it is a token of RFC 2045 §5.1 | RFC 8601 §2.2 |
| Any other value | A quoted-string, with `"` and `\` as quoted-pairs, and UTF-8 as RFC 6532 §3.2 allows. A fold in the value loses its CRLF | RFC 8601 §2.2, RFC 5322 §2.2.3, §3.2.4, RFC 6532 §3.2 |
| A value that no quoted-string can hold, because it isn't UTF-8 or has a control character besides the tab | The property is left out. A changed value would name something that the message doesn't | RFC 5322 §4, RFC 6532 §3.2 |
| A value over 320 octets before quoting | The property is left out | [ADR 0114](../../adr/0114-a-generated-authentication-results-field-has-one-result-for-the-dkim-signatures-past-the-limit-and-no-value-over-320-octets.md), RFC 5321 §4.5.3.1 |
| Between two properties | One space. That is valid both under `1*propspec` of RFC 8601 §2.2, whose `pvalue` ends in CFWS, and under Reported erratum 6026 | RFC 8601 §2.2 |

No value holds CR or LF, and a value that a sender controls can't end the field or a comment (THR-023).

The verifying caller puts the field above the header section. If the line below it starts with a space or a tab, that line becomes part of the field (RFC 5322 §2.2.3), and a sender can add a result with it, such as ` ; dmarc=pass`. `AuthenticationResults::generate` writes the field without the message, and `CheckResults::first_line_folded` tells the verifying caller about the line (AR-007, THR-028, [ADR 0129](../../adr/0129-signing-stops-and-a-check-says-so-when-the-first-line-of-the-header-section-starts-with-a-space-or-a-tab.md)).

## Comments

Each comment but the one of a `dkim2` result is a fixed text. The only values in it are a count and a policy keyword from a fixed set, so no other value from the message, the envelope or DNS enters it. A reader can't rely on comments (RFC 8601 §2.2), so each one repeats a fact that the result's type carries.

| Comment | Place | When | Requirements |
|---|---|---|---|
| `(time checks off)` | After the authserv-id | The check ran with time checks off | TIM-005 |
| `(key in test mode)` | After the result value of a `dkim` result | The signature counts as testing | DKV-009 |
| `(N body octets unsigned)` | After the result value of a `dkim` result | `l=` left N octets unsigned, and N isn't 0 | DKV-006 |
| `(signatures not checked: N)` | After the result value of the `dkim` result for the signatures after `dkim_signature_count` | There are N such signatures | DKV-004, [ADR 0114](../../adr/0114-a-generated-authentication-results-field-has-one-result-for-the-dkim-signatures-past-the-limit-and-no-value-over-320-octets.md) |
| `(test mode)` | After the result value of a `dmarc` result | The record asks for test mode | DMC-007 |
| `(pass rests on testing keys)` | After the result value of a `dmarc` result | DMC-008 applies | DMC-008 |
| `(policy p=reject)`, with the tag and keyword that applied | After the result value of a `dmarc` result | The policy tag that applied holds `none`, `quarantine` or `reject`, written in lowercase | DMC-006 |
| `(FAIL: DKIM2-Signature i=1 signature expired)`, or another `Dkim2Result::text` | After the result value of a `dkim2` result | The result isn't `pass` or `none`, and `text` isn't `None` | AR-004, authres-03 §3.3 |

The text of a DKIM2 result can hold values from the message, the envelope and DNS, so the writer changes it for the comment ([ADR 0117](../../adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md)):

| Part of the text | In the comment | Requirements |
|---|---|---|
| `(`, `)` and `\` | A quoted-pair | authres-03 §3.3.2, RFC 5322 §3.2.2 |
| A control character, DEL included, and each character outside ASCII | `?` | RFC 5322 §3.2.2, RFC 6532 §3.2 |
| The middle of a text over 400 characters | `...` between the first 200 characters and the last 197 | authres-03 §3.3.2, RFC 5322 §2.1.1 |
| A space | A space, or a fold when the next word doesn't fit on the line | RFC 5322 §3.2.2 |

The text can name a recipient that no `rt=` of the message lists, such as a blind copy. A verifying caller that delivers one copy of the message to several recipients can set `Dkim2Result::text` to `None` before it generates the field.

## Folding

| Rule | Requirements |
|---|---|
| Each result starts on a new line: the `;` before it ends the line above, and a fold begins its line | RFC 5322 §2.2.3 |
| A result whose line would pass 78 characters, with the `;` after it, folds before a property, a `reason` or a comment, and at a space in the comment of a `dkim2` result. A value is never folded | RFC 5322 §2.1.1 |
| The value starts with a space or without one, as `FieldForm` asks. A fold is the line break that `FieldForm` asks for, followed by one tab | STR-009 |

## Reading a field

A verifying caller can read the results of an upstream host that it trusts (AR-003). It states the form of the value, as for a field from a milter (STR-008), and an error gives the offset in the value as given.

| Part | What the parser takes | Requirements |
|---|---|---|
| The whole value | `authres-payload` of RFC 8601 §2.2: the authserv-id, an optional version, and `none` or the results | HDR-009 |
| A result | The method with an optional version, its value, an optional `reason` and the properties | HDR-009 |
| Comments | Allowed wherever the grammar allows CFWS. They don't appear in the parsed value | HDR-009 |
| A value | A token or a quoted-string of RFC 2045 §5.1. A quoted-string may hold UTF-8 (RFC 6532), as RFC 8601 §2.2 says | HDR-009 |
| A property value | A value, or an address or a domain name, with the UTF-8 and the U-labels that RFC 8601 §1.5.2 allows | HDR-009, ADS-013 |

An MTA has to delete the fields that carry its own authserv-id and didn't come from a trusted MTA (RFC 8601 §5). `AuthenticationResults::carries_authserv_id` tells the verifying caller which fields carry an authserv-id, and assaytrum deletes nothing itself (AR-005, GEN-006). The comparison follows [ADR 0116](../../adr/0116-an-authentication-results-field-carries-an-authserv-id-that-is-equal-without-regard-to-ascii-case-and-a-labels.md):

| Rule | Requirements |
|---|---|
| An A-label counts as its U-label, as RFC 8601 §5 says for internationalized messages | AR-005 |
| The case of ASCII letters doesn't count | AR-005 |
| The field is read up to its authserv-id, so whatever follows doesn't matter | AR-005 |

An MTA also has to remove the fields with a version that it doesn't support, unless the message comes from a trusted internal MTA (RFC 8601 §5). `AuthenticationResults::parse_version` gives the version of a field, whatever its authserv-id is, and the verifying caller decides which versions it supports (AR-008, GEN-006). It reads a field as [ADR 0148](../../adr/0148-a-function-gives-the-version-of-an-authentication-results-field-and-reads-nothing-after-it.md) says:

| Beginning of the field | Answer | Requirements |
|---|---|---|
| The authserv-id, CFWS and digits | The digits as written. Whatever follows them doesn't matter | AR-008 |
| The authserv-id, and then the end of the value, a `;` or other printable text | No version, which means version 1 (RFC 8601 §2.2) | AR-008 |
| An authserv-id or a comment that doesn't parse, or an octet before the version that fits nowhere: a control character, an octet that isn't ASCII, or a digit without CFWS before it | A syntax error, because another reader may find a version there | AR-008 |
