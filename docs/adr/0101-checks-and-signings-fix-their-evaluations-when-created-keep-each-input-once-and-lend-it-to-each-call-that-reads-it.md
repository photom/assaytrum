# ADR 0101: Checks and signings fix their evaluations when created, keep each input once, and lend it to each call that reads it

- Status: Accepted
- Date: 2026-12-19
- Supersedes: ADR 0063
- Affects: the `check` and `sign` modules, the kernel module `write_once`, the evaluations of SPF, DKIM, DKIM2 and DMARC, INV-003, INV-016 and INV-017, the [domain model](../reference/design/domain-model.md#the-check), [Lifecycle](../reference/design/lifecycle.md) and [Modules](../reference/design/modules.md)

## Context

A check and a signing each take their input over many calls (CHK-001, CHK-006). A check runs only the kinds of check that its options list (GEN-001), and a signing runs only the kinds of signing that its options name ([ADR 0062](0062-verification-and-signing-have-separate-entry-types.md)). Neither changes its options after it is created (INV-015).

If a check or a signing keeps its inputs and its evaluations in fields that any of its methods can assign, the type says nothing about when a field gets its value or whether it can change later. A reader has to go through every method to find out. An `Option` field there means two things at once: the caller didn't ask for this kind, or its input hasn't arrived yet.

Two rules already ask for values that are set once. A second envelope, or a second end of the header fields, gives the caller an error and the value stays as it was (CHK-004). A second answer to a request gives an error, and the first answer stays (INV-003).

Each protocol takes different input, and reads it in its own way. SPF reads the envelope (DNS-005): the HELO name as a host, and a MAIL FROM that doesn't parse as written (ADS-020, ADS-023). DKIM reads the header section and body hashes. DKIM2 reads the header section and body hashes too, and MAIL FROM and each RCPT TO as paths, or the rule that each broke ([ADR 0100](0100-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature.md)). DMARC reads the From field, the authenticated identifiers and public suffix answers (DMC-005, DMC-010). DKIM and DKIM2 signing read the header section and body hashes, and take signatures back.

An evaluation runs over many calls, and several of them read the same input again: the header hash of DKIM, and the hashes, the From check and the trace steps of DKIM2, all read the header section after it ended. The check holds its inputs and its evaluations in separate fields, so any call can lend an input to an evaluation while it drives that evaluation. [ADR 0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md) asks code to borrow, split the borrow or move a value before it clones one.

## Options considered

- (a) Separate values with private fields. The set of evaluations or signings is fixed when the value is created, each input sits in a slot that can be set only once, and each call lends the inputs it needs to the evaluations, which keep only the values they build.
- (b) As (a), but each evaluation keeps its own copy of the inputs that its later calls read, such as the header section.
- (c) As (a), with a parsed envelope in a write-once slot of its own, which every protocol that reads the envelope reads.
- (d) Fields of `Check` and `Signing` that their methods assign as input arrives, with `Option` for what hasn't arrived or doesn't run.
- (e) A crate-private trait that every protocol implements, and a list of trait objects in each value.

## Decision

Option (a).

| Value | Held by | Holds | Rules |
|---|---|---|---|
| `Evaluations` | `Check` | One field for each kind of check: SPF for HELO, SPF for MAIL FROM, DKIM, DKIM2 and DMARC | Private fields. `new`, from the options, is the only place a field becomes `Some` or `None`, and `None` means the caller didn't ask for that kind. Accessors give `Option<&T>`. Input methods pass each input to the evaluations that exist and give back what they now need. No method gives `&mut Option<T>` |
| `Signings` | `Signing` | One field for DKIM signing and one for DKIM2 signing | The same rules as `Evaluations` |
| `WriteOnce<T>`, in the kernel module `write_once` | Both | One value or none | `set` stores the value if the slot is empty, and otherwise gives an error and keeps the first value. `get` gives `Option<&T>`. The type has no other method, so nothing can take, replace or change a value once set |
| Inputs of a check | `Check` | A write-once slot for the envelope as the verifying caller passed it, and one for the header section | The check sets each slot when that input is complete. Header fields that arrive one at a time (STR-008) collect until the end of the header fields, and only the finished header section goes into its slot. A second envelope or a second end of the header fields is the slot's error, which the check gives as the error of CHK-004 |
| Inputs of a signing | `Signing` | A write-once slot for the header section | As for a check. A second end of the header fields is the slot's error |
| An entry of a request table | `Check` for questions and public suffix questions, `Signing` for signing requests | A write-once slot for its answer | A second answer is the slot's error, and the first answer stays (INV-003) |

- An evaluation or a signing that the caller asked for exists from the start. If it still waits for input, such as DKIM before the end of the header fields, it is in the first state of its own state machine. It is never `None` for that reason.
- An input value that assaytrum builds, such as the header section, has private fields, a constructor that checks it, and only methods that take `&self`. It has no method that takes `&mut self`, not even inside its own module. A value that the caller built, such as `Envelope`, is reached only through the `&` that its slot gives.
- A protocol reads inputs through shared references, such as `&HeaderSection` and `&Answer`, and never changes one. It keeps no copy of a whole input: the header section, the envelope or an answer. Each call from the check or the signing lends the inputs that the call reads, and a later call that reads the same input gets it lent again.
- A protocol keeps the values that it builds from its inputs. Such a value may hold the bytes of the part it came from, where its rules read that part as written.
- A body chunk is borrowed for one call and never stored (STR-007, INV-004).
- A protocol asks for a DNS record by its question type and lookup name, and never sees a `QuestionId`. The question table turns those needs into requests and numbers them (INV-001, INV-002), and passes each answer to the evaluations that asked for it.
- The caller-built public types, such as `Envelope`, `CheckOptions`, `SigningOptions` and `DkimSigning`, keep the public fields that [ADR 0054](0054-the-public-api-follows-one-set-of-conventions.md) gives them. The rules above start when the check or the signing takes the value.

Each evaluation keeps these values, and reads the rest from what each call lends it:

| Evaluation | Keeps | Is lent, on each call that reads it |
|---|---|---|
| SPF, for each identity | The arguments of `check_host()` that it builds from the envelope: the client address, the local part as written or `postmaster`, the `<domain>` or why it can't be looked up, and the HELO name for `%{h}` (RFC 7208 §4.1, §7.3). The receiving host for `%{r}`, the verification time and `spf_void_lookup_count`, from the options. Each SPF record that it parsed, with the record's text | Each answer that it asked for |
| DKIM | Each DKIM-Signature field that it parsed, with the field's text, its key questions, and the body hashes | The header section, for each header hash (RFC 6376 §3.7). Each answer that it asked for |
| DKIM2 | The DKIM2 fields that it read, `header.d`, the parsed envelope: MAIL FROM and each RCPT TO with the octets that the caller gave and the path or the rule that it broke. Also the chain of custody, its questions, the body of each version and the check of each version's From fields | The header section, for the hashes, the From check, the texts and the trace steps. The answers, which the check hands over from its question table (DNS-007) |
| DMARC | The author domain, the record that applies with its text, the authenticated identifiers, and what the answer about the author domain gave | The From field values at the end of the header section. Each answer that it asked for |

DKIM and DKIM2 signing follow the same rule. Each keeps the values that it builds, such as its body hash, and the signing lends it the header section on each call that reads it.

Option (b) copies an input that the check already keeps. The check could lend it instead, so the copy only gets past the borrow checker, which ADR 0064 rules out. Each copy also adds up to `header_section_size` to every evaluation that keeps one.

Option (c) gives every protocol the same parsed envelope, though each reads it in its own way. SPF needs a MAIL FROM that doesn't parse as written, DKIM2 needs the rule that each path broke, and only SPF reads the HELO name. Each protocol would still build its own values from the shared one. A parsed envelope that a protocol builds is a value of its own, which holds only the parts that the protocol reads.

Option (d) leaves every field open to any method of `Check` or `Signing`, and its `Option` fields mean two things.

Option (e) makes every protocol take the same input calls, whether it reads that input or not, and calls each one through dynamic dispatch. A new protocol would bring inputs of its own, so the shared trait would grow with each one, and every protocol would take the new calls.

## Consequences

Positive:
- The types show the lifecycle. The states of a check or a signing follow the input order. Which evaluations or signings exist is fixed when the value is created. Each evaluation's states live in its protocol context.
- The errors of CHK-004 and INV-003 come from the write-once slots, not from checks spread over the methods of `Check` and `Signing`.
- An evaluation can't read an input that another one changed, because no one can change an input.
- Each whole input sits in a check once, however many kinds read it.

Negative:
- A new protocol means a new field in `Evaluations` or `Signings`, a line in `new`, an accessor and a case in each input method that it reads. The compiler doesn't point at the input methods, because each one names only the fields it calls.
- `WriteOnce` is a type of assaytrum's own. `std::cell::OnceCell` is close, but its `take` and `get_mut` change a value that is already set.
- Every input method that reaches an evaluation which reads the header section in a later call takes the header section as well, and so do the evaluation's own methods and tests.
- When SPF for MAIL FROM and DKIM2 run in one check, each parses MAIL FROM for itself.

## References

- [ADR 0054](0054-the-public-api-follows-one-set-of-conventions.md), the public API conventions
- [ADR 0059](0059-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers.md), the layers and contexts
- [ADR 0062](0062-verification-and-signing-have-separate-entry-types.md), the two entry types
- [ADR 0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md), the procedural style and its rule on copies
- [ADR 0100](0100-a-mail-from-or-rcpt-to-that-doesnt-parse-matches-no-path-of-a-dkim2-signature.md), the DKIM2 envelope
- [requirements.md: Running a check](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#running-a-check)
