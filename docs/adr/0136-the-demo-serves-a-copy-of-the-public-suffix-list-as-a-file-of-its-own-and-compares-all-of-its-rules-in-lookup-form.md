# ADR 0136: The demo serves a copy of the Public Suffix List as a file of its own, and compares all of its rules in lookup form

- Status: Accepted
- Date: 2026-12-25
- Affects: `demo/`, `crates/assaytrum-wasm`, DEM-009, and the results of the demo in RFC 7489 mode
- Supersedes: [ADR 0132](0132-the-demo-serves-a-copy-of-the-public-suffix-list-as-a-file-of-its-own-and-uses-all-of-its-rules.md)

## Context

In RFC 7489 mode, a check asks its caller for the public suffix of a domain, and the caller answers from the list of its choice ([ADR 0077](0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md)). The demo answers from a copy of the Public Suffix List (DEM-009). A check by RFC 9989, the default of the page, needs no list.

The copy of 23 December 2026 has 355,944 octets with 10,637 rules, and about 96,000 octets after compression. Its first lines hold the notice of the Mozilla Public License 2.0, a version with its date, and the commit it comes from. The list names `https://publicsuffix.org/list/public_suffix_list.dat` as the only address to pull it from. publicsuffix.org updates that file daily, and asks apps to download it no more than once a day.

The list has two sections. ICANN DOMAINS holds the suffixes of registries. PRIVATE DOMAINS holds suffixes that the owner of a domain added, such as a hosting provider under whose name each customer has a name. The [format](https://github.com/publicsuffix/list/wiki/Format) of the list says that browsers treat all rules the same for cookies, and that other applications may treat the two sections differently. RFC 7489 §3.2 speaks of "a list of DNS domain names reserved for registrations" and names no list.

The questions of a check hold a domain in lookup form, with an A-label such as `xn--fiqs8s` for each internationalized label. ASCII labels have the case that the sender wrote, as in `Mail.Void.Test`. The list writes internationalized labels in Unicode, and its ASCII labels in lowercase. `lookup_form` converts a domain name to its lookup form ([ADR 0135](0135-a-public-function-gives-the-lookup-form-of-a-domain-name-and-its-error-names-the-broken-rule.md)).

## Options considered

How the page gets the list:

- (a) The WebAssembly module holds it.
- (b) The site serves it as a file of its own, and the page loads it when it needs the list.
- (c) The page downloads it from publicsuffix.org for each visit.

Which rules count:

- (d) All rules.
- (e) Those of the section ICANN DOMAINS.

How the copy stays current:

- (f) A person runs a script that replaces the copy, and opens a pull request.
- (g) A CI job does so on a schedule.

How a rule compares with the domain of a question:

- (h) The binding converts each rule to its lookup form when it reads the list, and compares without regard to ASCII case.
- (i) The binding decodes the A-labels of the domain, and compares it with the rules as the list writes them.
- (j) The script that replaces the copy writes a second file with the rules in lookup form.

## Decision

Options (b), (d), (f) and (h).

- `demo/public-suffix-list/public_suffix_list.dat` is the copy, unchanged and with its license notice. The site serves this file, and the page links to it and shows its date.
- The page loads the file for the first check in RFC 7489 mode that needs it. A check with the answers of a case doesn't.
- `assaytrum-wasm` finds the public suffix with the algorithm that the format of the list describes. An exception rule comes before any other, and otherwise the rule with the most labels counts. For a domain without a matching rule, the suffix is the last label.
- The binding converts the rules with `lookup_form`, once for each load of the file. A rule without a lookup form is an error that names its line, and the page then has no list. A test reads the whole copy, so CI finds such a rule before the site serves it.
- Each answer names the list with its version, and the trace and a saved case then hold the name.
- The script takes the list only from the address that the list names, and stops if the copy is from the same day. It refuses a file without the license notice, the version or one of the two sections.

With option (a), each visitor would load the list, although most never need it, and the module would hold data under a license other than that of the library. Option (c) adds one more origin to the Content-Security-Policy, tells one more party about the visitor, and lets a check fail when that server doesn't answer.

With option (e), two customers of one hosting provider would share an organizational domain. A signature of the one would then align with the domain of the other. Option (g) would open a pull request on most days, because the version changes daily.

Option (i) needs a Punycode decoder in the binding, beside the one in the library. With option (j), the page would show and link to one file and answer from another.

## Consequences

Positive:

- A visitor who checks by RFC 9989 loads no list.
- The site gives each visitor the list in the form that its license calls source code, with the notice.
- The trace shows which copy answered.

Negative:

- The copy grows old between two runs of the script. The page shows its date for that reason.
- A receiver with another list, or with only the first section, can get another organizational domain (RFC 7489 Appendix A.6.1).
- The binding has its own reader for the list.
- One new rule with a code point that Unicode 12.0.0 leaves unassigned would keep the page from using the whole list ([ADR 0055](0055-the-idna-tables-use-unicode-12-0-0.md)). The copy stays at its version until the tables change.

## References

- [RFC 7489 §3.2](https://www.rfc-editor.org/rfc/rfc7489.html#section-3.2) and [Appendix A.6.1](https://www.rfc-editor.org/rfc/rfc7489.html#appendix-A.6.1)
- [RFC 5890 §2.3.2.1](https://www.rfc-editor.org/rfc/rfc5890.html#section-2.3.2.1) and [RFC 4343](https://www.rfc-editor.org/rfc/rfc4343.html)
- [Public Suffix List](https://publicsuffix.org/list/) and its [format](https://github.com/publicsuffix/list/wiki/Format)
- [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/)
- [ADR 0077](0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md), [ADR 0127](0127-the-demo-lives-in-the-library-workspace-and-uses-typescript-preact-and-vite.md), [ADR 0128](0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md) [ADR 0131](0131-a-demo-case-holds-the-options-that-decide-its-result-and-goes-from-user-to-user-as-a-file.md) and [ADR 0135](0135-a-public-function-gives-the-lookup-form-of-a-domain-name-and-its-error-names-the-broken-rule.md)
- [Requirements: Browser demo](https://github.com/photom/assaytrum/blob/79ffebc94d50d0ef5700e25e166422262d6f8d88/docs/reference/requirements.md#browser-demo)
