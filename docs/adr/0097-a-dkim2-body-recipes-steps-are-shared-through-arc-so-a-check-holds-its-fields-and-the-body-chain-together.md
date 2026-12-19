# ADR 0097: A DKIM2 body recipe's steps are shared through Arc, so a check holds its fields and the body chain together

- Status: Accepted
- Date: 2026-12-19
- Affects: the DKIM2 recipes, the body rebuild and the chain of earlier versions

## Context

The DKIM2 fields hold each Message-Instance's recipes once the header section is read. The body recipe of `m=k` rebuilds version `k-1` while the body arrives (draft-09 §5.2, DK2-006), so the chain of earlier versions keeps one rebuild stage for each body recipe until the body ends. Each stage borrows the steps of its recipe from the fields.

A check owns all its data and is `Send` and `Sync` ([Concurrency](../reference/design/concurrency.md#send-and-sync)). Each check serves one SMTP session, and one caller drives it one call at a time, so the concurrency design expected no atomics and listed them among what assaytrum never does. That was an expectation of what the code would need, not a requirement. The DKIM2 evaluation has to keep the fields after the body, for the hashes, the signatures and the From check, and keep the chain while the body arrives. One value can't hold both the fields and a chain that borrows from them. [ADR 0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md) rules out a copy of the steps made only to get past the borrow checker: code borrows, splits the borrow, or moves the value.

## Options considered

- (a) The body recipe holds its steps as `Arc<[Step]>`, and each stage keeps a handle to them.
- (b) The chain takes the fields on each call and finds each stage's steps by its place among the Message-Instances.
- (c) The chain takes the fields by value and lends them to the other checks.
- (d) Each stage keeps a copy of its steps.

## Decision

Option (a).

- `Body::Steps` holds `Arc<[Step]>`. The recipe reader moves the steps into it once, and nothing changes them after that.
- A rebuild stage and its end hold the `Arc` of their recipe, so neither borrows from the fields, and the chain of earlier versions has no lifetime.
- The evaluation keeps the fields and the chain side by side.
- An `Arc` may share data that never changes. The concurrency design no longer lists atomics among what assaytrum never does, and still lists locks and interior mutability in assaytrum's own types.

The steps never change once read, so sharing them gives each stage the recipe it reads, with no lookup and no copy after the reader's move. `Arc` keeps the check `Send` and `Sync`, and the check still owns everything it holds. Its count is the only atomic, which guards nothing a caller can see, and it can't block. With (b), every call would find its stage's steps by a place that the types can't tie to the fields the chain was built from, so a lookup that can't fail would still need a branch for failure. With (c), the chain would own the fields that every other check reads. (d) is the copy that ADR 0064 rules out.

## Consequences

Positive:
- The evaluation holds the fields and the chain without a lifetime between them.
- Each stage holds what it reads, so no call depends on being given the same fields again.

Negative:
- Each stage adds an atomic reference count, which changes on each new stage and on drop.
- `Arc` is a way of sharing data apart from borrowing, used here only for steps that outlive the call that reads the header section.

## References

- [draft-ietf-dkim-dkim2-spec-09 §5.2](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-09#section-5.2)
- [ADR 0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md), the procedural style and its rule on copies
- [Concurrency: Send and Sync](../reference/design/concurrency.md#send-and-sync)
