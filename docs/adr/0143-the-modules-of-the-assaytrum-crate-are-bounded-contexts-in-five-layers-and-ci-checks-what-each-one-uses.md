# ADR 0143: The modules of the assaytrum crate are bounded contexts in five layers, and CI checks what each one uses

- Status: Accepted
- Date: 2026-12-25
- Affects: the module layout of `crates/assaytrum`, [Modules](../reference/design/modules.md), the context map of the [domain model](../reference/design/domain-model.md), and the CI workflow
- Supersedes: [ADR 0059](0059-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers.md)

## Context

The domain model names assaytrum's bounded contexts: Check, Signing, Message, Addresses and domain names, Exchange, SPF, DKIM, DKIM2, DMARC, Authentication-Results and Trace. Each context owns its words, such as "selector" in DKIM and "alignment" in DMARC.

DKIM and DKIM2 build on body canonicalization, cryptography and tag lists, which are not protocols themselves. The public `Canonicalizer` streams the canonical body that a check hashes, and to stream an earlier DKIM2 version it reads the recipes of Message-Instance fields (STR-012, [ADR 0041](0041-the-trace-records-places-in-the-body-and-a-separate-api-streams-the-canonical-body.md)), which DKIM2 defines (draft-12 §5). Code that DKIM2 builds on can't hold the `Canonicalizer` without depending on DKIM2.

Each specification changes on its own schedule. DKIM2 follows drafts that can move to a new revision (DK2-002), DMARC has two RFCs (DMC-001), and SPF and DKIM have errata. assaytrum-milter depends on the one published `assaytrum` crate (REP-001), which follows semantic versioning (STB-001).

Some code takes types from code of the same kind. The Authentication-Results generator reads the `CheckResults` of a check. A signing tells its caller which input comes next, and how much of the trace it wrote, with the types that a check uses. A snapshot implements the traits of the driver that ask for DNS records and public suffixes, and the signer for keys in memory implements the driver's `Signer`.

## Options considered

For the modules:

- (a) One crate whose modules are grouped by bounded context into five layers, with the dependency rule checked outside the compiler.
- (b) The layers grouped by the kind of code: kernel, exchange values, syntax, protocols, application and adapters.
- (c) One crate per bounded context in the workspace, so the compiler enforces each boundary.

For the two upper layers, application and adapters:

- (d) A module uses only the layers below it.
- (e) A module also uses the other modules of its layer, as long as no two modules use each other.

## Decision

Options (a) and (e). From the innermost layer out:

| Layer | Modules, by context | A module may use |
|---|---|---|
| Kernel | `parse`, `base64`, `json`, `limits`, `time`, `write_once`, `trace` | The kernel |
| Supporting contexts | Message: `header`, `canonical`. Tag lists: `tags`. Addresses and domain names: `address`, `idna`, `ip`. Exchange: `dns`, `suffix`, `signing`. Cryptography: `crypto` | The kernel, and the modules of its own context |
| Protocol contexts | `spf`, `dkim`, `dkim2`, `dmarc` | The kernel and the supporting contexts. Never another protocol context |
| Application | `check`, `sign`, `authres`, `canonicalizer`, `event`, `render` | The application layer and every layer below |
| Adapters | `driver`, `io`, `snapshot`, `keys` | The adapters and every layer below |

- No two modules use each other, directly or through other modules, in any layer.
- `canonical` keeps the body state machine, the `l=` cut, the places in the body, the `simple` and `relaxed` forms of a header field, and a rebuild that applies copy and insert steps to the body as it streams. `dkim2` turns the recipes of Message-Instance fields into those steps.
- The public `Canonicalizer` sits in the application module `canonicalizer`, which joins `canonical` with the recipe reading of `dkim2`.
- A hash input that selects header fields belongs to the protocol whose specification defines it. HCN-003 and HCN-004 go in `dkim`, and HCN-005 to HCN-007 in `dkim2`. Both take the field forms from `canonical`.
- The options of a signing belong to the protocol that signs. `dkim` holds those of DKIM signing and `dkim2` those of DKIM2 signing, and `sign` puts them together. The error that stops a DKIM or a DKIM2 signing sits in `signing`, which both use.
- `uri`, which only DMARC uses (REC-033), is a submodule of `dmarc`. `ip` belongs to Addresses and domain names, because the envelope parser reads IPv4 and IPv6 address literals (RFC 5321 §4.1.3), and SPF (REC-012) and pasted records (DNS-010) read the same text forms.
- `crypto` wraps the cryptography crates of [ADR 0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md), and no trait stands between it and the protocols. Hashing and signature verification do no I/O and give the same output for the same input, and assaytrum has no second implementation to swap in.
- Each public type sits in the module of its context, and `lib.rs` re-exports it at the crate root, so the module never shows in a public path. The modules `io`, which is public, and `fuzz` ([ADR 0069](0069-fuzz-targets-run-with-cargo-fuzz-and-reach-the-internal-parsers-through-a-hidden-fuzzing-feature.md)) are the exceptions. Every other item is `pub(crate)` at most, and the inner modules of a context are private to its module tree.
- [Modules](../reference/design/modules.md#modules-of-the-assaytrum-crate) lists each module with its layer and its context. A CI job reads that table and the sources, and fails for a module that the table doesn't list and for a use that the rules forbid. Tests and imports for doc comments may use any module.

Option (b) puts parsers in one layer and protocols and canonicalization in another. That splits the Message context, with `header` in one layer and `canonical` in the other, and needs an exception so that `dkim` and `dkim2` can use `canonical` and `crypto`, which sit in the protocol layer without being protocols.

Option (c) lets the compiler enforce each boundary. But assaytrum-milter depends on the published crate, so each context crate would have to be published too, with its own versions under STB-001, and the `unstable-dkim2` feature would have to reach every crate that DKIM2 touches.

With option (d), `CheckResults` would have to move below the application layer. It holds the results of every protocol, and no layer below may join them. The driver's traits would move below the adapters, away from the driver, which alone calls them.

## Consequences

Positive:

- Each context's words stay inside its module tree, and a change to one specification, such as a new DKIM2 draft, touches one protocol context.
- The dependency graph has no cycle.
- A caller sees every public type at the crate root, whatever module holds it.
- A pull request that breaks a boundary fails in CI, with the file and the line of the use.

Negative:

- The compiler doesn't check the layers, so a wrong use compiles on the author's machine until the script runs.
- The script reads the names that the sources write. A module that gets a value of a type from an upper layer without naming the type passes, and review has to catch it.
- A supporting context can't use another one, so a value that two of them need has to move to the kernel.

## References

- [ADR 0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md), the procedural style
- [ADR 0065](0065-the-public-api-follows-one-set-of-conventions-and-each-api-checks-the-limits-it-takes.md), the public API conventions
- [ADR 0041](0041-the-trace-records-places-in-the-body-and-a-separate-api-streams-the-canonical-body.md), the canonicalizer
- [ADR 0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md), the outside crates
- [draft-ietf-dkim-dkim2-spec-12 §5](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12#section-5), recipes
- [RFC 5321 §4.1.3](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.3), address literals
- [Modules](../reference/design/modules.md)
