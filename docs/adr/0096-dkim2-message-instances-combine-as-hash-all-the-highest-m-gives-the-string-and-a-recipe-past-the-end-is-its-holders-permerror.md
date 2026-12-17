# ADR 0096: DKIM2 Message-Instances combine as hash-all, the highest m= gives the string, and a recipe past the end is its holder's PERMERROR

- Status: Accepted
- Date: 2026-12-17
- Affects: the DKIM2 hash check and its result strings

## Context

Draft-09 §13 says: "The hashes in each Message-Instance header field are compared with the message recreated by applying, in descending order, the Recipes in every Message-Instance header field numbered higher than it. [...] The message is a Fully Verified DKIM2 Message only when all of these give a PASS." §14.7 gives the result of one Message-Instance from its hash-sets, and [ADR 0088](0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md) picks its string.

The draft doesn't say which state the Message-Instances give together when two of them don't pass with different states, such as PERMERROR for `m=1`, whose `h=` names only an unknown algorithm, and FAIL for `m=2`. Nor does it say which instance's string the result carries. [ADR 0095](0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md) settled the same question for the signatures with the lowest `i=`.

The draft also doesn't say what a recipe gives when one of its `c` steps names a body line past the end of the version it reads, or a header field past the count of its name. §5.1 and §5.2 set the order of the `c` steps, but not their range. §14.2 lists the string `PERMERROR: Message-Instance m=<x> recipe <value> is invalid` among the errors of the fields, and asks that the text of invalid recipe steps go into error messages. When the recipe of `m=k` breaks this way, version `k-1` can't be rebuilt, and neither can any version below it, so the hashes of `m=1` to `m=k-1` can't be compared. [ADR 0082](0082-a-null-body-recipe-gives-permerror-only-above-the-first-message-instance.md) gives a null body recipe in `m=2` or above a PERMERROR of §14.2, which a field check finds before the body arrives. A body recipe goes past the end only once the body has ended.

## Options considered

For the instances together:

- (a) As `hash-all` in §14.7 step 4: FAIL when any instance fails, otherwise PERMERROR. The lowest `m=` with the combined state gives the string, as ADR 0095 picks the lowest `i=`.
- (b) As (a), but the highest `m=` with the combined state gives the string.
- (c) The lowest `m=` that doesn't pass gives its state and its string.

For a recipe past the end:

- (d) It decides first, as an error of §14.2, like the null body recipe of ADR 0082.
- (e) It is the result of the instance that holds the recipe in the hash check of §14.7, and combines with the other instances.

For the instances whose version can't be rebuilt:

- (f) Each gives PERMERROR with the string of the recipe that broke.
- (g) They give no result.

## Decision

Options (b), (e) and (g).

- The hashes pass when every Message-Instance that the check compares passes.
- Otherwise the result is FAIL when an instance fails, and PERMERROR otherwise. Hashes have no TEMPERROR: no DNS question takes part in them.
- The result carries the string that ADR 0088 gives the instance with the highest `m=` whose result is the combined one.
- When a `c` step in a recipe of `m=k` names a body line past the end of the version it reads, or a header field past the count of its name, `m=k` gives PERMERROR with `Message-Instance m=k recipe <value> is invalid`, where `<value>` is the step as compact JSON, as for the other recipe strings of §14.2. That PERMERROR is `m=k`'s result in the hash check of §14.7 and combines with the other instances by the rules above.
- `m=k` still compares its own hashes, since the recipes above it rebuild its version. It gives FAIL when they fail, because §14.7 ranks FAIL above PERMERROR within one instance. The recipe's PERMERROR stands only when its own hashes pass.
- `m=1` to `m=k-1` give no result. The check doesn't compare their hashes, and they take no part in the combination.

Each version is rebuilt from the one above it (§13). A change that no recipe undoes makes the instance just below it fail, and can make every instance below that fail too. The highest `m=` that fails is then the instance just below the latest such change, or the highest instance when the message changed after it was signed. The lowest `m=` that fails is often `m=1`, whichever hop made the change, so options (a) and (c) would point the sender at the wrong hop. The signatures and the From versions don't depend on each other this way, so the lowest `i=` of ADR 0095 doesn't carry over.

A broken recipe belongs to the instance that holds it, and the string of §14.2 names that instance and the step. Under option (e), the check meets it where it rebuilds the versions, and it ranks among the instances by the same rule as a hash that differs. Option (d) would rank a recipe that only breaks at the end of the body ahead of every check of §14, so no DKIM2 result with a body recipe could be known before the body ends. A FAIL of the holder's own hashes says more than the recipe below it, as §14.7 ranks FAIL above PERMERROR. Under option (f), every instance below the broken recipe would repeat its PERMERROR, and `m=1` would report on a version that was never built.

## Consequences

Positive:
- The string names the hop whose change no recipe undid, or whose recipe broke.
- The check can give a result without waiting for the body when an earlier check of §14 decides it.

Negative:
- A FAIL or a PERMERROR is known only once every version that can be rebuilt has been compared.
- With several instances that don't pass, the string names one of them. The trace records every instance.
- A verifier that reads the §14.2 list as the place of the recipe string may report the broken recipe ahead of other failures.

## References

- [draft-ietf-dkim-dkim2-spec-09 §5.1, §5.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-5.1), [§13](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-13), [§14.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.2) and [§14.7](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-14.7)
- [ADR 0082](0082-a-null-body-recipe-gives-permerror-only-above-the-first-message-instance.md), the null body recipe
- [ADR 0088](0088-a-dkim2-hash-string-names-the-hash-name-and-only-a-single-group-names-its-first-failing-hash-set.md), the string of one Message-Instance
- [ADR 0095](0095-dkim2-signatures-combine-as-sig-all-and-the-lowest-i-with-the-combined-state-gives-the-string.md), the signatures combined
- [DKIM2 design: The hash comparison](../reference/design/dkim2.md#the-hash-comparison)
