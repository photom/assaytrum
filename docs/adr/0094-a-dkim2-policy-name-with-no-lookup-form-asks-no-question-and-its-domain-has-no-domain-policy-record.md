# ADR 0094: A DKIM2 policy name with no lookup form asks no question, and its domain has no Domain Policy Record

- Status: Accepted
- Date: 2026-12-15
- Affects: the DKIM2 From check and its policy questions

## Context

The From check fetches the From domain's Domain Policy Record at `_domainkey.<From domain>` when the `d=` of a DKIM2 signature matches the From domain only as a subdomain of it (draft-09 §3.8, §11.1, dns-03 §5). DNS-008 makes assaytrum build every question name in lookup form, within the limits of ADS-004: labels of 1 to 63 octets, and at most 255 octets in all (RFC 1035 §2.3.4). Those 255 octets count the name on the wire, where each label has a length octet in front of it and the root adds one more, so a name written with dots holds at most 253 octets. The From domain has a lookup form at this point, since the check compares domains only in that form (ADS-003). `_domainkey.` adds 11 octets to the name, so a From domain whose lookup form has more than 242 octets gives a policy name over the limit. Such a name has no lookup form, and no DNS question can ask for it. A `d=` one label below the From domain stays within the limits up to a From domain of 251 octets, so the case can occur.

ADS-004 says that a check that meets a domain name outside these limits applies its own rule. dns-03 §5 says: "If the "strict" flag is absent, or there is no f= tag, or there is no Domain Policy Record, subdomains are authorized." Draft-09 §14.8 lists no string for this case. For a key name with no lookup form, ADR 0089 asks no question and gives the key `does not exist`.

## Options considered

- (a) Ask no question, and treat the From domain as one with no Domain Policy Record, so the subdomain match stands and the From field is Authentic.
- (b) Ask no question, and give PERMERROR with a string of assaytrum's own, such as `policy for <value> has no DNS name`.
- (c) Ask no question, and act as if the record held `strict`: FAIL `From <value> forbids subdomain signing`.

## Decision

Option (a).

- A policy name with no lookup form within ADS-004 asks no DNS question.
- The From domain then has no Domain Policy Record, so its subdomains are authorized (dns-03 §5), and the From field is Authentic against that signature.
- The trace step of the policy says that the name has no lookup form.

No name outside the limits of RFC 1035 §2.3.4 can exist in DNS, so DNS holds no record at it, and dns-03 §5 authorizes subdomains when there is no record. Option (a) gives the result that the question would get if it could be asked, as ADR 0089 does for keys. Option (b) would make an error of a From domain that breaks no rule, and would need a string that the draft doesn't have. Option (c) would give a string that claims a policy that no one published.

## Consequences

Positive:
- The result is the one that the question would get if it could be asked.
- A From domain that breaks no rule gets no error, and the result needs no string that the draft lacks.

Negative:
- The owner of such a From domain can't publish a Domain Policy Record, so its subdomains stay authorized to make a From field that uses it Authentic.
- The result doesn't say that no question went out. The trace does.

## References

- [draft-ietf-dkim-dkim2-spec-09 §3.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-3.8), [§11.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-11.1) and [§14.8](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.8)
- [draft-ietf-dkim-dkim2-dns-03 §5](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-dns-03#section-5)
- [RFC 1035 §2.3.4](https://www.rfc-editor.org/rfc/rfc1035#section-2.3.4)
- [ADR 0089](0089-a-dkim2-key-name-with-no-lookup-form-asks-no-question-and-its-key-does-not-exist.md)
- [DKIM2 design: Domain Policy Records](../reference/design/dkim2.md#domain-policy-records)
