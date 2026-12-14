# ADR 0088: A DKIM2 hash string names the hash-name, and only a single group names its first failing hash-set

- Status: Accepted
- Date: 2026-12-14
- Affects: the DKIM2 hash comparison and its result strings

## Context

Draft-09 §14.7 compares the hash-sets of a Message-Instance's `h=` with the hashes of its version, and combines them by `hash-all` and `hash-any`. It lists five strings:

- `FAIL: Message-Instance m=<x> header hash <value> mismatch`
- `FAIL: Message-Instance m=<x> body hash <value> mismatch`
- `FAIL: Message-Instance m=<x> no group of hashes passed`
- `PERMERROR: Message-Instance m=<x> algorithm <value> unknown`
- `PERMERROR: Message-Instance m=<x> algorithm <value> insecure`

Step 2 gives PERMERROR to "A hash algorithm which a Verifier has not implemented", and §9.3 says that for such an algorithm "the hash result is not a pass". Step 6 says that the string "SHOULD indicate which algorithm's result failed to match and possibly also a fragment of its value". The section also says that "there are many possible ways in which a complex combination of hash-sets can fail to give a PASS result and so this document does not try to provide text for all of them". So the draft leaves four things open: what `<value>` holds in the mismatch strings, which string a combination of hash-sets gives, which string a set gives when both of its hashes differ, and which hash-name the PERMERROR string names.

## Options considered

For `<value>` in the mismatch strings:

- (a) The hash-name as `h=` writes it, such as `sha256`.
- (b) The hash-name and the first characters of the hash as `h=` writes it.
- (c) The hash as `h=` writes it, without the hash-name.

For a combination of hash-sets:

- (d) By the count of groups: when `h=` has one group, the first hash-set in it that fails gives its header or body string. When `h=` has several groups, the string is `no group of hashes passed`.
- (e) Only a single hash-set is named. Any `h=` with two or more sets gives `no group of hashes passed`, even one group.
- (f) The first hash-set in `h=` that fails always gives its header or body string, and `no group of hashes passed` is never used.

## Decision

Options (a) and (d).

- `<value>` in the header and body strings is the hash-name of the set as written.
- When `h=` has one group, the first hash-set in it that fails gives `header hash <value> mismatch` if its header hash differs, with or without its body hash, and `body hash <value> mismatch` if only its body hash differs. Step 1 compares the header hash first.
- When `h=` has more than one group and none passes, the string is `no group of hashes passed`.
- The PERMERROR string `algorithm <value> unknown` names the first hash-name in `h=` that isn't `sha256` or `sha512`.
- assaytrum implements both hashes of §3.1 and treats neither as insecure, so `algorithm <value> insecure` doesn't arise.

Option (a) names the algorithm, which step 6 asks for, and keeps hash values out of the string, so the string stays short and the same for every message that fails the same way. With one group, the result is that group's, and the first set that fails is what made it fail, so the string names that set. With several groups, the result rests on every group: none passed, whether it failed or held an unknown algorithm. A FAIL needs only one group to fail, so naming that group's set would leave out why the others didn't pass, and the draft's string for that case says what holds for all of them. Option (e) would drop the set's name from a hybrid group such as `sha256,sha512`, where the result is still one group's. Option (f) would name one set of many groups as if it alone decided the result.

## Consequences

Positive:
- The string says which algorithm failed, as step 6 asks.
- With one group, the string names the hash-set that made the group fail, and whether the header or the body differs.
- The strings hold no hash values, so they don't depend on the message beyond its hash-names and `m=` digits.

Negative:
- With several groups, the string doesn't say which sets failed. The trace records the inputs of each step (DK2-004) for that.
- A verifier that adds a fragment of the hash to `<value>` gives another string for the same message.

## References

- [draft-ietf-dkim-dkim2-spec-09 §14.7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.7), [§9.3](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-9.3) and [§3.1](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-3.1)
- [ADR 0080](0080-a-dkim2-draft-string-names-a-field-only-by-the-number-the-field-holds.md), the `m=` digits in a string
- [DKIM2 design: The hash comparison](../reference/design/dkim2.md#the-hash-comparison)
