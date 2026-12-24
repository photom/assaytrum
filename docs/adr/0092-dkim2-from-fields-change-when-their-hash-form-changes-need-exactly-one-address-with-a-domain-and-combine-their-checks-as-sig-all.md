# ADR 0092: DKIM2 From fields change when their hash form changes, need exactly one address with a domain, and combine their checks as sig-all

- Status: Superseded by ADR 0124
- Date: 2026-12-15
- Affects: the DKIM2 From check and its result strings
- Supersedes: [ADR 0091](0091-dkim2-from-fields-change-when-their-hash-form-changes-need-exactly-one-address-and-combine-their-checks-as-sig-all.md)

## Context

Draft-09 §11 requires each From field to be Authentic: its domain matches the `d=` of the relevant DKIM2-Signature by the relaxed domain match of §7. When the From field hasn't been modified since `i=1` was created, `i=1` is the relevant signature. "If another system modifies the From header field, which will be apparent by inspecting the header Recipes (see Section 5.1), then the lowest numbered (i=) DKIM2-Signature header field whose m= value is greater than or equal to the m= value of the Message-Instance header field with the Recipe will, along with the new From header field, be the relevant header fields for comparison." §14.8 asks the verifier to inspect "the currently present From header field and any previous From header fields that Recipes show have been present since the message was first signed". Its strings for a FAIL are `matching From is not authentic`, `From <value> forbids subdomain signing`, `From has more than one address` and `From uses a domain literal`, each after `DKIM2-Signature i=<x>`.

The draft leaves these things open:

- What counts as a modification. §5.1 requires a recipe for a header field that changed, and keeps every field of a name with no recipe. It doesn't forbid a recipe for a field that didn't change, such as a `c` step that copies the one From field. §12.1 adds a Message-Instance when the hashes of the header fields change, and §6.2 gives the form in which the hash takes each field.
- A version whose From fields give no domain that can be read: no From field, only empty groups, which RFC 6854 §2.1 allows, or a From field that doesn't parse. A field over the `comment_depth`, `mailbox_count` or `address_size` limit doesn't parse either. §14.1 can read this as FAIL, since verification completed and the message isn't Fully Verified, or as PERMERROR, "a required header field being absent or malformed". §14.8 has no string for it.
- A version with more than one From field, which RFC 5322 §3.6 forbids. §11 says that "A From header field with more than one email address ... can never be Authentic", and the draft doesn't say whether several fields count together.
- A From field with more than one address, one of them a domain literal. §11 names both faults and doesn't rank them.
- How the checks of several versions combine, and which one's string the result carries.

[assaytrum#246](https://github.com/photom/assaytrum/issues/246) describes the gaps in the draft.

## Options considered

For a modification by Message-Instance `m=k`:

- (a) The header recipes of `m=k` hold a recipe for `from`.
- (b) The From fields of version `k`, in the form of §6.2 and in order, differ from those of version `k-1`, including a From field that one version has and the other lacks.

For a version whose From fields give no domain that can be read:

- (c) FAIL with no string.
- (d) PERMERROR with no string.
- (e) FAIL `DKIM2-Signature i=<x> matching From is not authentic`.
- (f) Nothing to check, so the version passes.

For a version with more than one From field:

- (g) More than one From field counts as more than one address.
- (h) Each From field is checked on its own.

For a From field with more than one address and a domain literal:

- (i) The count of addresses decides first.
- (j) The domain literal decides first.

For the combination:

- (k) As `sig-all` in §14.6 step 6: FAIL when any check fails, TEMPERROR when every check that doesn't pass is TEMPERROR, otherwise PERMERROR. The string comes from the first check in ascending order of version whose result is the combined one.
- (l) The first check in ascending order of version that doesn't pass decides, with its result and string.

## Decision

Options (b), (e), (g), (i) and (k).

- The From fields of the version that `i=1` signed, the version its `m=` names, are checked against `i=1`. A later version `k` whose From fields differ from those of version `k-1` in number, in order or in the form of §6.2 is checked against the lowest `i=` whose `m=` is `k` or more. A change of the display name alone counts, and a refolding doesn't.
- A version with more than one From field gives FAIL `DKIM2-Signature i=<x> From has more than one address`, also when the fields hold the same address or one of them holds only empty groups, and before its fields are parsed.
- A version whose From fields give no domain that can be read gives FAIL `DKIM2-Signature i=<x> matching From is not authentic`: no From field, a From field with only empty groups, and a From field that doesn't parse, including one over a limit. So does a domain with no lookup form, since domains compare only in their lookup form (ADS-003).
- In one From field, the count of addresses decides first. A field with more than one address gives `From has more than one address`, and a domain literal gives `From uses a domain literal` only in a field with exactly one address.
- The checks combine as option (k) says.

§11 makes a modification the condition, and the recipes the way a verifier sees it. A recipe that rebuilds the same field modifies nothing, and §12.1 and §6.2 already define a change of the header fields by the form the hash takes, so no comparison rule of assaytrum's own is needed. A From field with no address that can be read has nothing that can be Authentic, which is what `matching From is not authentic` says, and verification completes, which is the FAIL of §14.1. A version with several From fields counts as a From field with more than one address, the case that §11 says can never be Authentic, and §11 names more than one address before domain literals. Every From version has to be Authentic, and `sig-all` is the combination of the draft in which every member has to pass. The string follows the pattern of [ADR 0090](0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md).

## Consequences

Positive:
- The check of a modification needs no rule beyond the header hash.
- A signer that writes a recipe for a From field it left alone isn't held to that field.
- Every From check that fails carries a string of §14.8, and the strings follow the same pattern as the signature strings.

Negative:
- A message with no From field, or with one that doesn't parse, fails, where another verifier may give PERMERROR.
- `matching From is not authentic` doesn't tell a missing or malformed From field from a domain that doesn't match. The trace records which it was.
- A From field over the `mailbox_count` limit gives `matching From is not authentic`, not `From has more than one address`.
- A version whose From fields name one author twice, or one author and an empty group, fails.
- With several versions, a TEMPERROR or PERMERROR names one check, though another version may have failed for another reason. The trace records every check.

## References

- [draft-ietf-dkim-dkim2-spec-09 §11](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-11), [§14.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.8), [§14.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.1), [§14.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.6), [§12.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-12.1), [§7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-7), [§6.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-6.2) and [§5.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-5.1)
- [RFC 5322 §3.6](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6) and [RFC 6854 §2.1](https://www.rfc-editor.org/rfc/rfc6854.html#section-2.1)
- [assaytrum#246](https://github.com/photom/assaytrum/issues/246)
- [ADR 0090](0090-a-dkim2-signature-string-names-the-set-that-decides-and-an-rsa-key-under-1024-bits-is-too-short.md), the signature strings
- [DKIM2 design: The From check](../reference/design/dkim2.md#the-from-check)
- [Limits](../reference/design/limits.md), for `comment_depth`, `mailbox_count` and `address_size`
