# ADR 0124: The DKIM2 From check reads each version whose From fields or body changed, needs exactly one address with a domain, and combines as sig-all

- Status: Accepted
- Date: 2026-12-24
- Affects: the DKIM2 From check, its result strings, `Dkim2Reason`, and the `reason` of the `dkim2` result
- Supersedes: [ADR 0092](0092-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-with-a-domain-and-combine-their-checks-as-sig-all.md)

## Context

Draft-12 §11 requires each From field to be Authentic: its domain matches the `d=` of the relevant DKIM2-Signature by the relaxed domain match of §7. When the From field hasn't been modified since `i=1` was created, `i=1` is the relevant signature. "If another system modifies the From header field, which will be apparent by inspecting the Header Recipes (see Section 5.1), then the lowest numbered (i=) DKIM2-Signature header field whose m= value is greater than or equal to the revision number (m=) of the Message-Instance header field with the Recipe will, along with the new From header field, be the relevant header fields for comparison."

§11.2 adds a rule for the body. A system that changes the body of an incoming message and records the change in a Message-Instance has to change the From field in the same Message-Instance. It names three exceptions:

1. The change is recorded as a null recipe.
2. The signing domain for the change comes from `i=1`.
3. The From field is already Authentic for the system that made the change.

The signing domain for the change is the `d=` of the lowest `i=` whose `m=` is at least the `m=` of that Message-Instance.

§14.8 asks the verifier to check both rules. Its strings for a FAIL are `matching From is not authentic`, `From <value> forbids subdomain signing`, `From has more than one address` and `From uses a domain literal`, each after `DKIM2-Signature i=<x>`. For the Domain Policy Record it has a TEMPERROR and a PERMERROR, and for the rule of §11.2 `PERMERROR: Message-Instance m=<x> From header field is unchanged`.

The draft leaves these things open:

- What counts as a modification of the From field. §5.1 requires a recipe for a header field that changed, and keeps every field of a name with no recipe. It doesn't forbid a recipe for a field that didn't change, such as a `c` step that copies the one From field. §12.1 adds a Message-Instance when the hashes of the header fields change, and §6.2 gives the form in which the hash takes each field.
- What counts as a change of the body. §11.2 and §14.8 ask for the check when the body changed, and §13 when a Message-Instance "provides a Body Recipe". Such a recipe can rebuild the same body, for example one that copies every line. `h=` can hold several groups of hash sets joined by `|`, and one group that passes is enough (§9.3, §14.7), so a Message-Instance that passes can hold a hash set with wrong values.
- A version whose From fields give no domain that can be read: no From field, only empty groups, which RFC 6854 §2.1 allows, or a From field that doesn't parse. A field over the `comment_depth`, `mailbox_count` or `address_size` limit doesn't parse either. §14.1 can read this as FAIL, "Verification of the message was completed", or as PERMERROR, "a required header field being absent or malformed". §14.8 has no string for it.
- A version with more than one From field, which RFC 5322 §3.6 forbids. §11 says that "A From header field with more than one email address ... can never be Authentic", and the draft doesn't say whether several fields count together.
- A From field with more than one address, one of them a domain literal. §11 names both faults and doesn't rank them.
- An unchanged From field that only the Domain Policy Record can make Authentic for the system that changed the body.
- How the checks of several versions combine, and which one's string the result carries.

[assaytrum#246](https://github.com/photom/assaytrum/issues/246) describes two of these gaps: a version whose From fields give no domain that can be read, and one with more than one From field. [assaytrum#473](https://github.com/photom/assaytrum/issues/473) describes the difference between §13 and §14.8.

## Options considered

For a modification of the From field by Message-Instance `m=k`:

- (a) The header recipes of `m=k` hold a recipe for `from`.
- (b) The From fields of version `k`, in the form of §6.2 and in order, differ from those of version `k-1`, including a From field that one version has and the other lacks.

For a change of the body by Message-Instance `m=k`:

- (c) `m=k` has a body recipe that isn't null.
- (d) The body hashes in the `h=` of `m=k` and `m=k-1` differ.
- (e) `m=k` has a body recipe that isn't null, and the body hashes that the verifier computes for versions `k` and `k-1` differ.

For a version whose From fields give no domain that can be read:

- (f) FAIL with no string.
- (g) PERMERROR with no string.
- (h) FAIL `DKIM2-Signature i=<x> matching From is not authentic`.
- (i) Nothing to check, so the version passes.

For a version with more than one From field:

- (j) More than one From field counts as more than one address.
- (k) Each From field is checked on its own.

For a From field with more than one address and a domain literal:

- (l) The count of addresses decides first.
- (m) The domain literal decides first.

For a From field that a system left unchanged although it changed the body, when no exception of §11.2 holds:

- (n) The PERMERROR of §14.8 for an unchanged From field, whatever keeps the field from being Authentic, a `strict` policy included. A policy question that failed and a policy record that can't be used give the TEMPERROR or PERMERROR that they give for a changed From field.
- (o) The strings of a From field that changed.

For the combination:

- (p) As `sig-all` in §14.6 step 6: FAIL when any check fails, TEMPERROR when every check that doesn't pass is TEMPERROR, otherwise PERMERROR. The string comes from the first check in ascending order of version whose result is the combined one.
- (q) The first check in ascending order of version that doesn't pass decides, with its result and string.

For the reason of a result that the unchanged From field decides:

- (r) A variant of its own, `Dkim2Reason::FromUnchanged`.
- (s) `Dkim2Reason::AuthenticFrom`, as for the other From checks.

## Decision

Options (b), (e), (h), (j), (l), (n), (p) and (r).

The versions and their signatures:

- The From fields of the version that `i=1` signed, the version its `m=` names, are checked against `i=1`. No earlier version is checked, which covers the second exception of §11.2.
- A later version `k` whose From fields differ from those of version `k-1` in number, in order or in the form of §6.2 is checked against the lowest `i=` whose `m=` is `k` or more. A change of the display name alone counts, and a refolding doesn't.
- A later version `k` with the From fields of version `k-1` is checked against the same signature when its body changed: its Message-Instance has a body recipe that isn't null, and the body hashes computed for the two versions differ. Below a null body recipe, the verifier knows neither body, and the recipe alone counts as a change.

The check of one version:

- A version with more than one From field gives FAIL `DKIM2-Signature i=<x> From has more than one address`, also when the fields hold the same address or one of them holds only empty groups, and before its fields are parsed.
- A version whose From fields give no domain that can be read gives FAIL `DKIM2-Signature i=<x> matching From is not authentic`: no From field, a From field with only empty groups, and a From field that doesn't parse, including one over a limit. So does a domain with no lookup form, since domains compare only in their lookup form (ADS-003).
- In one From field, the count of addresses decides first. A field with more than one address gives `From has more than one address`, and a domain literal gives `From uses a domain literal` only in a field with exactly one address.
- For a version that is checked because of its body, each of these FAILs is `PERMERROR: Message-Instance m=<x> From header field is unchanged` instead, and so is a Domain Policy Record with the `strict` flag. `<x>` is the `m=` of the version as written.

The checks combine as option (p) says. A From field with more than one address, with a domain literal or with no domain that can be read can fail twice in one message: in the version that brought it in, and in a later version that changed the body under it. The first check gives FAIL and the second PERMERROR, so the FAIL decides, with the string that names the fault of the field.

When the PERMERROR for an unchanged From field decides, the reason is `FromUnchanged`, with the step that decided. `header.i` follows [ADR 0099](0099-the-dkim2-header-d-and-header-i-of-a-field-failure-come-from-the-tags-that-keep-their-rules.md), as for each string that names a Message-Instance.

§11 makes a modification the condition, and the recipes the way a verifier sees it. A recipe that rebuilds the same field or the same body modifies nothing. §13 leaves the specific checks to §14, and §14.8 asks for this one only "if a change has been made to the message body". §12.1 and §6 already define a change by the form that the hashes take, so assaytrum needs no comparison rule of its own. Option (d) reads values that the sender chose. A system can put the old `sha256` values beside right `sha512` values, joined by `|`: its Message-Instance passes by the `sha512` group, and the `sha256` values show no change. With option (e), only values that the verifier computed decide.

A From field with no address that can be read has nothing that can be Authentic, which is what `matching From is not authentic` says, and verification completes, which is the FAIL of §14.1. A version with several From fields counts as a From field with more than one address, the case that §11 says can never be Authentic, and §11 names more than one address before domain literals. Every From version has to be Authentic, and `sig-all` is the combination of the draft in which every member has to pass. The string follows the pattern of [ADR 0095](0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md).

With option (n), the string tells the sender what to change, and a policy question that failed leaves the message for a later attempt. Option (o) would never use the string that §14.8 has for the case. With option (s), a caller would have to read a string to tell a From field that nobody changed from a policy record that can't be used, since both give PERMERROR.

## Consequences

Positive:
- A list that adds a footer and keeps the author's From field fails, as §11.2 asks, and the string names the Message-Instance that has the change.
- The check of a modification needs no rule beyond the hashes, and takes no value from `h=`.
- A signer that writes a recipe for a From field or a body it left alone isn't held to that field.
- Every From check that fails carries a string of §14.8, and the strings follow the same pattern as the signature strings.

Negative:
- A message with no From field, or with one that doesn't parse, fails, where another verifier may give PERMERROR.
- `matching From is not authentic` doesn't tell a missing or malformed From field from a domain that doesn't match. The trace records which it was.
- A From field over the `mailbox_count` limit gives `matching From is not authentic`, not `From has more than one address`.
- A version whose From fields name one author twice, or one author and an empty group, fails.
- With several versions, a TEMPERROR or PERMERROR names one check, though another version may have failed for another reason. The trace records every check.
- A verifier that asks for a new From field with each body recipe, as §13 says, can refuse a message that assaytrum passes. The body of that message didn't change.
- The policy questions go out before the body ends (DNS-005), so a body recipe that rebuilds the same body can cost a DNS question whose answer nothing reads.

## References

- [draft-ietf-dkim-dkim2-spec-12 §11](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-11), [§11.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-11.2), [§14.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.8), [§14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.1), [§14.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.6), [§14.7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-14.7), [§12.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-12.1), [§13](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-13), [§9.3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-9.3), [§7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-7), [§6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-6) and [§5.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-5.1)
- [RFC 5322 §3.6](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6) and [RFC 6854 §2.1](https://www.rfc-editor.org/rfc/rfc6854.html#section-2.1)
- [assaytrum#246](https://github.com/photom/assaytrum/issues/246) and [assaytrum#473](https://github.com/photom/assaytrum/issues/473)
- [ADR 0095](0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md), the signature strings
- [ADR 0099](0099-the-dkim2-header-d-and-header-i-of-a-field-failure-come-from-the-tags-that-keep-their-rules.md), `header.i`
- [DKIM2 design: The From check](../reference/design/dkim2.md#the-from-check)
- [Limits](../reference/design/limits.md), for `comment_depth`, `mailbox_count` and `address_size`
