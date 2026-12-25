# ADR 0131: A demo case holds the options that decide its result, and goes from user to user as a file

- Status: Accepted
- Date: 2026-12-24
- Affects: the demo cases in [Trace format](../reference/trace-format.md#demo-cases), `DemoCase` in `crates/assaytrum`, `demo/`, and DEM-004

## Context

A demo case is a document in the rules of the trace format. It holds the message, its line endings, the envelope, the time, the options of the call and a snapshot, so that anyone can run the check again offline (DEM-004, [ADR 0035](0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md)). `CheckOptions` has about a dozen options. The page sets some of them and leaves the limits at their defaults.

A default can change between two versions of assaytrum. A later version can also add an option, and a case that it saved then reaches a page that doesn't know the option. A reader of the trace format ignores a member that it doesn't know (RFC 7493 §4.2).

## Options considered

What a case holds of the options:

- (a) Each option that differs from its default.
- (b) The options that decide the result of a check in the page, always.
- (c) Every option of `CheckOptions`, the limits included.

What a reader does with an option that it doesn't know:

- (d) It refuses the case.
- (e) It leaves the option out of the check, and tells the user its name.

How a user shares a case:

- (f) As a file that the page saves and opens.
- (g) Also as a link that holds the case after the `#`.

## Decision

Options (b), (e) and (f).

- The object `options` always has `kinds`, `time_checks` and `dmarc_mode`, which are the names of the fields of `CheckOptions`. `kinds` lists the kinds of check that ran, and `dmarc_mode` is `rfc9989` or `rfc7489`.
- When `kinds` has `dmarc` without `spf_mail_from`, DMARC gets no SPF identifier, and without `dkim` it gets no DKIM identifier. A case needs no option for that.
- A case holds no limits and no trace level. A reader takes the default limits and chooses the level itself.
- A reader skips an option that it doesn't know. `DemoCase` lists the names of those options, and the page shows them with a notice that the result can differ.
- A case with a kind or a DMARC mode that the reader doesn't know is an error. The reader can't run that check.
- The page saves a case as a file, and opens a case from a file. It makes no link that holds a case.

With option (a), an old case changes its meaning when a default changes. Option (c) puts settings into a case that the page never changes, and each limit that a later version adds would be one more unknown option. Option (d) breaks the rule that a minor version of the format can add members. With option (g), a whole message, often with names and addresses, would sit in chat logs and in the history of a browser.

## Consequences

Positive:

- A case says by itself which checks ran and by which DMARC specification.
- A page can open the case of a later version, as long as the kinds of check and the DMARC mode are ones that it knows.

Negative:

- The result can differ from that of the run that saved the case, when the reader skips an option or when a default limit changed. The notice covers only the first of the two.
- A user who wants to share a case has to send a file.

## References

- [RFC 7493 §4.2](https://www.rfc-editor.org/rfc/rfc7493.html#section-4.2)
- [ADR 0035](0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md)
- [Trace format: Demo cases](../reference/trace-format.md#demo-cases)
- [Requirements: Browser demo](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#browser-demo)
