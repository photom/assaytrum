# Demo

The design of the browser demo: its screens, what each one shows, what leaves the browser, and the files that a user saves. A user checks a message or signs one, and assaytrum runs in the page through WebAssembly. [Build and test the demo](../../how-to/build-the-demo.md) shows how to run the page.

## Contents

- [Screens](#screens)
- [Rules for every screen](#rules-for-every-screen)
- [Check screen](#check-screen)
- [Line endings](#line-endings)
- [Examples](#examples)
- [DNS lookups](#dns-lookups)
- [Public suffixes](#public-suffixes)
- [Result screen](#result-screen)
- [Saved cases](#saved-cases)
- [Sign screen](#sign-screen)
- [Tools and tests](#tools-and-tests)

## Screens

```mermaid
flowchart LR
    check["Check screen"] -->|"start the check"| result["Result screen"]
    result -->|"edit and check again"| check
    sign["Sign screen"] -->|"check the signed message"| result
    result -->|"save"| case["Case file"]
    case -->|"open"| result
```

## Rules for every screen

| Rule | Requirements |
|---|---|
| The top of the screen links to the API reference and to the source on GitHub | DEM-020 |
| Each value of a trace, a snapshot or a case shows as text and never as markup, because senders and DNS publishers control those values. An SPF explanation shows as text from a third party (RFC 7208 §6.2) | DEM-010, TRC-013 |
| Everything works with the keyboard alone, and at a width of 390 CSS pixels without horizontal scrolling of the page. An outcome always has a word, so no result depends on color | DEM-014 |
| The site serves its scripts, styles and fonts itself, with the licenses of the fonts and of third-party code. Its Content-Security-Policy allows no other origin, apart from the DNS-over-HTTPS providers that the page offers | DEM-015, [ADR 0128](../../adr/0128-the-page-of-the-demo-carries-a-content-security-policy-that-allows-only-its-own-site-and-the-dns-providers.md) |

## Check screen

The user gives the message and its envelope. The page checks SPF, DKIM, DKIM2 and DMARC and shows the result with the trace as a tree (DEM-001).

| Input | Rule | Requirements |
|---|---|---|
| Message | Pasted, or an `.eml` file, as [Line endings](#line-endings) says | DEM-001, DEM-008 |
| Client IP address, HELO name, MAIL FROM and RCPT TO | Each can stay empty. SPF and DKIM2 don't run without the parts that they need | DEM-001 |
| DNS answers | From a DNS-over-HTTPS provider, or from records pasted into the page. After the user opens a case, the answers of the case are a third source | DEM-002, DNS-010, DEM-018 |
| Verification time | The current time, or that of an example or a case. The page shows the time that it checks with, and the user can go back to the current time. The page has no button that checks as of the time in `t=`: the signer writes `t=`, so it proves nothing about when the message was sent | DEM-011, TIM-001 |
| Time checks | On. The user can turn them off, so that the page can still explain an old message | DEM-005, TIM-002 |
| DMARC rules | RFC 9989 or RFC 7489 | DMC-001 |

## Line endings

The core takes CRLF line endings only (STR-011). A browser gives scripts the contents of a text area with every line break as LF. The page therefore converts some input before the check (DEM-008, [ADR 0037](../../adr/0037-the-core-takes-crlf-line-endings-only-and-a-bare-cr-or-lf-in-the-body-is-an-octet.md)):

| Input | What the page does |
|---|---|
| Pasted text | It converts each LF to CRLF. Before the check, it says that pasting doesn't keep the original line endings, so nobody can check for a bare CR or LF of the original |
| A file in which each LF has a CR before it | It passes the bytes unchanged |
| A file with an LF that has no CR before it | It warns before the check, and the user chooses: convert each such LF to CRLF, or check the bytes as they are |

## Examples

The check screen has a button for each example (DEM-011):

| Example | What it shows |
|---|---|
| A message that a mailing list changed | DKIM fails for the body, and so does DMARC |
| A message that passes every check | `pass` in SPF, DKIM, DKIM2 and DMARC |
| A message that a DKIM2 forwarder changed | DKIM and DMARC fail, and DKIM2 passes |

A button fills in the message, the envelope, pasted records and a verification time. An example therefore needs no network and gives the same result on any day.

When the user opens an `.eml` file, the records of an example go, and so does its envelope unless the user changed it. They say nothing about the message of the file.

## DNS lookups

```mermaid
sequenceDiagram
    participant User
    participant Page
    participant Binding as assaytrum-wasm
    participant Provider as DNS-over-HTTPS provider
    Binding->>Page: A question of the check, as a DNS message
    opt The name holds the part before the @ of MAIL FROM
        Page->>User: The name, the SPF term and the provider
        User->>Page: Send it, or skip it
    end
    Page->>Provider: HTTPS GET with the message
    Provider->>Page: Response
    Page->>Binding: Status, media type and body
    Note over Binding: Records, no records, no such name, or a temporary failure
```

| Rule | Requirements |
|---|---|
| Before any query goes out, the page names the provider and says that some of the names can hold the client IP address that the user entered. Only the queries leave the browser, never the message | DEM-003 |
| Each lookup is a DNS message in an HTTPS GET request (RFC 8484 §4.1). `assaytrum-wasm` makes the message and reads the response with its own code. Anything but a complete answer to the question is a temporary failure with its reason | DEM-016, DNS-009, [ADR 0130](../../adr/0130-the-demo-sends-dns-messages-in-https-get-requests-and-asks-before-a-name-holds-part-of-an-email-address.md) |
| The page shows the names that it is looking up, and the user can stop the check | DEM-016 |
| Before a name goes out that holds the part before the @ of MAIL FROM, the page shows the name, the term of the SPF record that asks for it, and the provider. The user sends the lookup or skips it, and can let the decision stand for the rest of the check. A skipped lookup is a temporary failure that says so | DEM-017, ADR 0130 |

The macros `%{l}` and `%{s}` put the part before the @ into a name, and `%{d}` repeats it in the records that the check reaches through such a name (RFC 7208 §7.2). The client IP address gets into a name through `%{i}`, and through the reverse lookup of `ptr` and `%{p}` (RFC 7208 §5.5, §7.2, §7.3).

## Public suffixes

In RFC 7489 mode, a check asks for public suffixes (DMC-010). The page answers from a copy of the Public Suffix List (DEM-009, [ADR 0136](../../adr/0136-the-demo-serves-a-copy-of-the-public-suffix-list-as-a-file-of-its-own-and-compares-all-of-its-rules-in-lookup-form.md)):

- The site serves the copy as a file of its own, and the page loads it only for a check that needs it.
- `assaytrum-wasm` reads the list with its own code, without a third-party crate. It uses every rule of the list, converts each one to its lookup form (ADS-009), and compares without regard to ASCII case. A list with a rule that has no lookup form, or with an exception of one label, is an error.
- The page shows the date of the copy and the MPL-2.0 notice of the list, and each answer names the version.
- A case that the user opens answers from its own snapshot.

## Result screen

The screen explains a result in this order (DEM-012):

| Part | Content |
|---|---|
| One sentence | The outcome of DMARC. A pass, a failure, a temporary error, a permanent error, a missing DMARC record and a From field that DMARC can't use each have a sentence of their own |
| The paths | One from SPF and one from each DKIM signature to the domain in the From field, each up to the step that decided |
| DKIM2 | The result with the chain of signers, which stops where the check found the fault. LOCALPASS never shows as a pass, and the screen names the signing domain of each null recipe behind it (DK2-013) |
| The steps | The trace as a tree, beside the message and the envelope |

The page makes the sentence and the paths from the results of the check and from the codes and parameters of the trace, never from the English text of a step (DEM-012, TRC-011).

In the list of steps (DEM-013):

| Action or value | What the page does |
|---|---|
| The switch between deciding steps and all steps | It shows the steps of the summary level or those of the full level (TRC-004) |
| The user chooses a step | It highlights the part of the message or the envelope that the step read. If the trace doesn't name such a part, the page highlights nothing and says so. The step then links to the text of each section that it cites (TRC-002) |
| A hint | It shows as a possible cause, inside the step that it belongs to (TRC-003) |

## Saved cases

A case holds the message, the envelope, the DNS answers, the time and the options that decide the result. It is a document in the rules of [Trace format](../trace-format.md#demo-cases), and the user saves it as a file and opens it from one (DEM-004, [ADR 0131](../../adr/0131-a-demo-case-holds-the-options-that-decide-its-result-and-goes-from-user-to-user-as-a-file.md)).

| Rule | Requirements |
|---|---|
| Anyone can check a shared case again without a network | DEM-004 |
| A case holds no private key, also after the user signed with a key in the page | DEM-004, SEC-002 |
| When a case has an option that the page doesn't know, the page names it and says that the result can differ | DEM-004 |
| When the user opens a case, the page checks its message again with the DNS answers of the case and shows the result. It sends nothing | DEM-018 |
| The form of the check screen then holds the message, the envelope, the time and the options of the case, and the user can change them and check again. A question that the case has no answer for gets a temporary failure (DNS-004) | DEM-018 |
| When the user opens a message file or chooses an example, the case goes | DEM-018 |
| When the page can't open a file as a case, it says why and leaves the form as it was | DEM-018 |

## Sign screen

The user signs a message with a test key and can check the result at once.

| Rule | Requirements |
|---|---|
| The page adds one DKIM or DKIM2 signature, with the domain and the selector that the user gives, at the current time. For DKIM2 the user also gives MAIL FROM and RCPT TO, which go into the signature (draft-12 §10.5, §10.6) | DEM-019 |
| The page makes a key for any algorithm that the signature allows, or reads a pasted key in one of the forms of ADR 0133. The library's signer for keys in memory signs with it (SGN-005) | DEM-006, [ADR 0133](../../adr/0133-the-page-makes-a-test-key-or-reads-a-pasted-one-and-keeps-it-in-memory.md) |
| The key never leaves the browser, and the page tells users not to paste a key that signs real mail | DEM-006 |
| The page shows the signed message with the new fields marked. The user can save it as an `.eml` file with CRLF line endings | DEM-019 |
| The page shows the DNS record of the key, with the `v=` tag that RFC 6376 §3.6.1 recommends, and the user can copy it | DEM-019 |
| One button checks the signed message with that record as its only DNS record, so the user doesn't have to publish it | DEM-019 |
| When signing stops, the page gives the reason of the library | DEM-019 |

## Tools and tests

| Rule | Requirements |
|---|---|
| The page is written in TypeScript with Preact, and Vite builds it. Preact is the only library that the page loads for its interface. If the page grows into a large application with contributors of its own, it moves to its own repository | REP-003, [ADR 0127](../../adr/0127-the-demo-lives-in-the-library-workspace-and-uses-typescript-preact-and-vite.md) |
| A GitHub Actions workflow builds the page from `main` and publishes it at the root of the GitHub Pages site, without a `gh-pages` branch | REP-002 |
| CI runs browser tests in Chromium and Firefox against the built page on every change, so a change of the library that breaks the page fails its own pull request | DEM-007 |
