# ADR 0077: The caller answers public suffix questions in RFC 7489 mode, and relaxed alignment asks only about identifiers that can align

- Status: Accepted
- Date: 2026-12-07
- Supersedes: [ADR 0038](0038-in-rfc-7489-mode-the-caller-answers-public-suffix-questions.md)
- Affects: DMARC alignment in both modes, the check's questions and answers, the trace, snapshots, the driver, the demo and assaytrum-milter

## Context

In RFC 7489 mode, DMARC finds the organizational domain of a domain with a public suffix list (RFC 7489 §3.2). Step 1 says to "Acquire a 'public suffix' list" and names none. Step 3 finds the list entry that matches the most labels of the domain and calls that number x, and step 4 puts the next label in front of the entry. §3.2 adds that "No list is guaranteed to be accurate or current". Appendix A.6.1 says that a list "can be obtained from various sources", that the Mozilla list is the most common, and that receivers who use different lists may not interoperate. Policy discovery queries the organizational domain when the author domain has no record (§6.6.3), and relaxed alignment compares organizational domains (§3.1.1 and §3.1.2). ADR 0019 left open where the list comes from.

The Mozilla list is published under the Mozilla Public License 2.0. publicsuffix.org updates its copy daily, says the list usually changes a few times a week, and asks apps that download it to do so no more than once a day. The list format, with its wildcards, exceptions and sections, comes from publicsuffix.org, not from an RFC.

Two Rust crates serve the list. `psl` builds the list into 2.6 MB of generated code, and its metadata says MIT or Apache-2.0 although it embeds the MPL-2.0 list. `publicsuffix` parses a list that its caller supplies. assaytrum-milter runs for years, so it needs to update the list while it runs. Every crate it depends on adds to its supply chain.

In RFC 9989 mode, relaxed alignment finds organizational domains with the DNS tree walk instead (§4.10.2). Each walk asks for TXT records at `_dmarc.` followed by its starting domain and that domain's parents (§4.10).

In both modes, an organizational domain is the domain itself or one of its parents. RFC 9989 §4.10.2 picks it from the domains where the walk found records, which are the starting domain and its parents, and otherwise takes the starting domain. RFC 7489 §3.2 step 4 takes the last x + 1 labels of the domain. An identifier aligns in relaxed mode when its organizational domain and the author domain's are the same (RFC 9989 §4.10.2, RFC 7489 §3.1). So once the author domain's organizational domain is known, an identifier can align only if its domain is that organizational domain or below it. An identifier whose domain ends in a different label from the author domain can't align at all, because no domain is the parent of both, and organizational domains have at least one label.

The sender chooses the identifiers. A DKIM `d=` domain needs only a key that the sender publishes, and an SPF identifier needs only a record that the sender publishes. When assaytrum asks about the organizational domain of every identifier, a sender who signs with `d=x.attacker.test` and makes `_dmarc.x.attacker.test` fail leaves an organizational domain unknown. The result is then `temperror` where it would be `fail`, and a message that spoofs a `p=reject` author domain escapes the policy. In RFC 7489 mode, a domain the caller's list can't answer has the same effect.

## Options considered

- (a) Ask about the organizational domain of every identifier compared in relaxed mode, as soon as its domain is known.
- (b) Find the author domain's organizational domain first, and ask about an identifier's only when the identifier is at or below it. An identifier whose domain ends in a different label doesn't align, and assaytrum asks nothing about it. When the author domain's organizational domain is unknown, an identifier's status is unknown too, and assaytrum asks nothing about it.
- (c) Ask about every identifier with the author domain, and set aside the answers that can't change the result once the author domain's organizational domain is known.

For the public suffix list:

- (d) The crate bundles a list.
- (e) The caller passes the list text, and assaytrum parses it.
- (f) The check asks the caller for the public suffix of each domain, as it asks DNS questions ([ADR 0017](0017-the-core-does-no-io-and-the-caller-drives-it.md)).

## Decision

Options (b) and (f).

Relaxed alignment, in both modes, for an identifier whose domain differs from the author domain:

- When the two domains end in different labels, the identifier doesn't align. assaytrum asks nothing about either domain for it.
- Otherwise assaytrum finds the author domain's organizational domain first. When the identifier's domain is that organizational domain or below it, assaytrum finds the identifier's organizational domain and compares the two. When it isn't, the identifier doesn't align, and assaytrum asks nothing about it.
- When the author domain's organizational domain is unknown, the identifier's status is unknown, and assaytrum asks nothing about it.
- The trace's `dmarc.identifier` step says which of these rules decided without the identifier's organizational domain, and then has no `dmarc.org_domain` child.

Public suffix questions in RFC 7489 mode:

- The check asks a public suffix question for the author domain as soon as the domain is known, for policy discovery and alignment. It asks one for the MAIL FROM domain or a DKIM `d=` domain only when relaxed alignment needs it under the rules above, after the author domain's answer. RFC 9989 mode asks none.
- The caller answers from the list of its choice. The answer gives the public suffix by its number of labels, the x of §3.2 step 3, from 1 to the number of labels in the domain. It can carry a name for the list, such as its date or a hash. The caller can instead answer that no suffix is available.
- assaytrum applies step 4: the organizational domain is the domain's last x + 1 labels. If x equals the number of labels, the domain is its own organizational domain, and policy discovery makes no second query, since §6.6.3 step 3 queries the organizational domain only "if different".
- An answer outside that range gives an error to the caller, never a protocol result. An answer that no suffix is available gives `temperror` if the result depends on that organizational domain, as a temporary DNS failure does.
- The trace records each question, its answer, the list's name and the organizational domain. A snapshot keeps the answers next to the DNS answers, so a check replays without the list.
- assaytrum ships no list, parses no list format, and depends on no list crate.

Option (a) lets a sender turn `fail` into `temperror` with an identifier that can't align, and sends assaytrum's questions to servers that the sender chose although their answers can't change the result. Option (c) asks the same questions. It saves one round of questions for an identifier below the author domain's organizational domain, but the trace would then hold answers that the result doesn't use.

Option (d) has assaytrum choose the list, which RFC 7489 leaves to the receiver. A list built into a release goes stale, and a milter could update it only with a new assaytrum release and a rebuild. It also adds the list's size to the core and to the WebAssembly build, and brings MPL-2.0 data into an MIT crate. Option (e) has assaytrum implement a list format that no RFC defines, against TST-001, and a replay would need the whole list.

## Consequences

Positive:
- An identifier that can't align can't turn `fail` into `temperror`, and assaytrum asks nothing about its domain.
- A message whose author domain's organizational domain is unknown gets `fail` rather than `temperror` when every identifier ends in a different label, because no answer could make one align.
- The trace says why an identifier's organizational domain wasn't looked up.
- The caller chooses the list and updates it when it likes, a running milter included.
- The core holds no list and no third-party list code, which keeps its size and its supply chain small.
- The trace shows which list answered each question, and a snapshot replays the check without the list.

Negative:
- An identifier below the author domain's organizational domain waits for the author domain's walk or suffix answer. In RFC 9989 mode the two walks share the names from that organizational domain up, and the check answers a name it has asked once from the same answer (DNS-007), so the identifier's walk adds one round for each name below it. In RFC 7489 mode the caller answers in two rounds.
- A caller that uses RFC 7489 mode has to keep a list and answer the questions. assaytrum-milter parses the list with its own code, and the demo uses a copy that its build bundles.
- Callers with different lists can get different results, as RFC 7489 Appendix A.6.1 warns. The list's name in the trace shows which list each used.
- Checks, traces and snapshots carry one more kind of question and answer.

## References

- [RFC 9989 §4.10](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10) and [§4.10.2](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10.2)
- [RFC 7489 §3.1.1](https://www.rfc-editor.org/rfc/rfc7489.html#section-3.1.1), [§3.1.2](https://www.rfc-editor.org/rfc/rfc7489.html#section-3.1.2), [§3.2](https://www.rfc-editor.org/rfc/rfc7489.html#section-3.2), [§6.6.3](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.6.3) and [Appendix A.6.1](https://www.rfc-editor.org/rfc/rfc7489.html#appendix-A.6.1)
- [requirements.md: DMARC](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#dmarc)
- [Public Suffix List: use of the list](https://publicsuffix.org/list/)
- [ADR 0017](0017-the-core-does-no-io-and-the-caller-drives-it.md), [ADR 0019](0019-dmarc-supports-rfc-7489-and-dmarcbis-with-dmarcbis-the-default.md), [ADR 0035](0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md)
