# Test scenarios

The test scenarios for assaytrum, written before the code as the Canon TDD test list. Like the [architecture decision records](../adr/README.md), these documents sit outside the Diátaxis structure of the rest of `docs/`. Each scenario links to a [requirement](../reference/design/README.md#requirements) and, where one applies, to the section of the RFC or draft it checks (TST-001).

## Contents

- [Files](#files)
- [Format](#format)
- [Rules](#rules)
- [Requirements checked outside tests](#requirements-checked-outside-tests)
- [Third-party test data](#third-party-test-data)

## Files

Ordered as the components will be built:

| File | Area | ID prefix |
|------|------|-----------|
| [parsers.md](parsers.md) | Rules that every parser shares: errors, byte ranges, numbers, limits and nesting | `PRS` |
| [trace.md](trace.md) | Trace levels and limits, step codes, the order of steps, marked values, cautions and hints, events and their positions, the format's bytes, and the body in the trace | `STEP` |
| [canonicalization.md](canonicalization.md) | Body and header canonicalization for DKIM, DKIM2's body hash, header hash and signing input, line endings, chunk boundaries, `l=`, and the body canonicalizer | `CAN` |
| [header-fields.md](header-fields.md) | Splitting the header section into fields, unfolding, obsolete forms, and fields from a milter | `FLD` |
| [tag-lists.md](tag-lists.md) | Tag=value lists in DKIM and DKIM2, and the decoders of their values | `TAG` |
| [authentication-results.md](authentication-results.md) | Parsing and generating Authentication-Results | `ARH` |
| [addresses.md](addresses.md) | Header addresses, envelope paths and HELO names, the text forms of IP addresses, the lookup form of domain names, and the checks that read addresses | `ADDR`, `PATH`, `IP`, `DOM` |
| [checks.md](checks.md) | Driving a check: input order, questions and answers, errors from the verifying caller's side, the driver, and the programs of the tutorials and the guides | `RUN` |
| [dns.md](dns.md) | Answer shapes, question names, temporary failures, snapshots and demo cases, pasted records, and public suffix answers | `RES` |
| [spf-records.md](spf-records.md) | The SPF record parser: selection, terms, addresses, macros, target names, explanations, and the address answers SPF reads | `SPR` |
| [dmarc-records.md](dmarc-records.md) | The DMARC record parser: selection, tag syntax, invalid values, the test of whether the author domain exists, reporting URIs, and RFC 7489 mode | `DMR` |
| [key-records.md](key-records.md) | DKIM key records, DKIM2 key records and Domain Policy Records | `KEY` |
| [dkim-verification.md](dkim-verification.md) | The checks on a DKIM-Signature field before its key is looked up | `VER` |
| [dkim2-verification.md](dkim2-verification.md) | The checks on the DKIM2 fields of a message as a whole: count limits, fault order, numbering, unsigned instances, the timestamps, the chain of custody across signatures, the signatures and the hash comparison | `DV2` |
| [test-modes.md](test-modes.md) | Test modes and the published policy in DKIM and DMARC results | `POL` |
| [signing.md](signing.md) | Signers, the verification of the signatures they return, the library's signer for keys in memory, DKIM2 signing, and the changes a DKIM2 Reviser describes | `SIGN` |
| [demo.md](demo.md) | The browser demo: line endings of pasted text and loaded files, values shown as text, keys left out of saved cases, the bindings, the examples, the result screen and the DNS lookups | `DEMO` |
| [api.md](api.md) | The validation rules of the API reference: input order, envelope parts, answers, options, limits, keys, trace and snapshot documents, the canonicalizer, Authentication-Results and the driver | `API` |

Each new area gets its file before its first test.

## Format

Scenarios use the terms of [Glossary](../reference/glossary.md).

Each file groups its scenarios into tables with these columns:

| Column | Content |
|--------|---------|
| ID | `<PREFIX>-<NNN>`, unique and never reused. Gaps between numbers leave room for related scenarios |
| Level | `unit`, `property` (property-based test), `fuzz`, `doctest` (code compiled from a document), or `browser` (the demo in a browser) |
| Given | The starting state |
| When | The single action under test |
| Then | The observable result to check |
| Spec | Links to the requirement and to the RFC or draft section that the scenario checks |

Byte strings in the tables use `\r`, `\n`, and `\t` for CR, LF, and HTAB. Hashes are SHA-256, written in base64 as they appear in a `bh=` tag.

## Rules

1. Every [requirement](../reference/design/README.md#requirements) has at least one scenario before its code is written, except those in [Requirements checked outside tests](#requirements-checked-outside-tests).
2. A test's function name starts with its scenario ID in lowercase, such as `can_001_simple_empty_body_is_one_crlf`, so each scenario can be traced to its test and selected with `cargo test can_001`. The tests of the demo's page are in `demo/test/`, and their names start with the ID as written, such as `DEMO-031: a file takes the envelope and the records of an example away`.
3. A test is written from its scenario before the code that makes it pass.
4. A case found during implementation is added here first, with a new ID, then tested.
5. When a requirement changes, the scenarios that link to it are updated in the same change. When a requirement moves to another section, so do the links to it, and the link check in CI finds each link that still leads to the old one.
6. A scenario whose expected result depends on an open decision is marked "open" in its Then column and links to the question.
7. A scenario that turns out to be impossible is withdrawn, not deleted: it keeps its row and ID, its Then column starts with "Withdrawn:" and gives the reason, and it has no test.
8. Tests make no network calls. assaytrum's own test domains are under `.test` ([ADR 0058](../adr/0058-test-names-are-under-test.md)), and their DNS answers come from snapshots. A test that runs third-party test data keeps the data's names and answers DNS from the data's records (TST-004).
9. A test that gives the library's signer a `RandomSource` uses one whose output varies, such as a counter or a generator started from a fixed seed, never a constant value. RSA blinding draws until a value works, so a constant source can keep a signature from finishing ([ADR 0071](../adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md)).
10. Each scenario and each test comes from the text of an RFC or a draft, and cites the section it checks (TST-001).
11. The test vectors of the RFCs, in RFC 6376 and RFC 8463, are part of the test suite (TST-003).
12. The fuzz targets run in CI for a bounded time on every change, and for longer on a schedule (TST-005).
13. CI runs the tests on Rocky Linux 9 and Debian 13, in containers on GitHub-hosted runners. The other CI jobs check tools and the code, and run on the runner itself (TST-007, [ADR 0053](../adr/0053-the-tests-run-on-rocky-linux-9-and-debian-13.md)).
14. Code that reads every octet a sender writes, such as body canonicalization and the header section splitter, has a benchmark and a test that counts its allocations. CI runs the benchmarks on every change, and fails when the time per octet grows with the size of the input (TST-008, [ADR 0144](../adr/0144-the-benchmarks-are-a-program-on-the-standard-library-and-ci-fails-when-the-time-per-octet-grows-with-the-input.md)).
14. A test can check the path that a check took through the trace, as well as its result. It compares step codes and positions in the sorted trace, so a change of wording breaks no test (TRC-009).

## Requirements checked outside tests

These requirements govern the repository, CI, the dependencies or how the code is written, so no test of the library can check them. The table names what checks each one.

| Requirement | Checked by |
|------|------|
| [REP-001](../reference/design/crates.md#crates-of-the-workspace) | The layout: `demo/` sits outside `crates/assaytrum`, the directory that the package is built from |
| [REP-002](../reference/design/demo.md#tools-and-tests) | The Pages workflow |
| [REP-003](../reference/design/demo.md#tools-and-tests) | Review of the demo's `package.json` and `package-lock.json` |
| [REP-004](../reference/design/crates.md#public-interface) | The Pages workflow, and the link check in it and in the Rustdoc job |
| [REP-005](../reference/design/crates.md#crates-of-the-workspace) | The Package job, and the link check in the Rustdoc job |
| [REP-006](../reference/design/crates.md#crates-of-the-workspace) | The Release workflow, which stops before it creates anything when a check fails |
| [STB-001](../reference/design/crates.md#public-interface) | Review of the changes before each release |
| [STB-002](../reference/design/crates.md#crates-of-the-workspace) | Review of the workspace manifest, and the cargo-deny job for the licenses of the crates. DEMO-098 tests the licenses of the npm packages of the demo |
| [STB-003](../reference/design/crates.md#targets-and-rust-versions) | The MSRV job |
| [TST-001](#rules) | Review of each scenario and each test |
| [TST-002](#third-party-test-data) | Review, and the table in [Third-party test data](#third-party-test-data) |
| [TST-004](#rules) | Review of each test |
| [TST-005](#rules) | The Fuzz workflow, which runs every target in `fuzz/` on each change and for longer every week ([ADR 0069](../adr/0069-fuzz-targets-run-with-cargo-fuzz-and-reach-the-internal-parsers-through-a-hidden-fuzzing-feature.md)) |
| [TST-006](../reference/design/parsers.md#rules-of-every-parser) | Review of the code |
| [TST-007](#rules) | The test job, whose matrix holds both systems |
| [TST-008](#rules) | The Benchmarks job, and review of each change that adds such code. CAN-306 and FLD-082 count the allocations |
| [WSM-001](../reference/design/crates.md#targets-and-rust-versions) | The WebAssembly build job |
| [WSM-002](../reference/design/crates.md#targets-and-rust-versions) | Review of the manifest of `assaytrum` |
| [WSM-003](../reference/design/crates.md#targets-and-rust-versions) | The WebAssembly build job |
| [TIM-006](../reference/design/input-and-output.md#the-verification-time) | The WebAssembly build job, which builds the same `CheckOptions` and `SigningOptions` that the native tests use |
| [IO-002](../reference/design/input-and-output.md#all-io-goes-through-the-caller) | Review of the API reference |
| [SEC-001](../reference/design/signers.md#private-keys), for the zeroed memory | Review of the code that holds a private key. SIGN-012, SIGN-031, SIGN-034, SIGN-040 and SIGN-115 test what the key types print. SIGN-069 tests that the zeroed part of the stack covers what the cryptography crates use |
| [SEC-003](../reference/design/signers.md#private-keys) | The cargo-deny jobs, which report advisories, and an ADR for each timing advisory. API-413 and SIGN-032 test the RSA blinding of the memory signer |
| [TRC-001](../reference/trace-format.md#events) | Review of the code: the code that decides writes the step ([ADR 0031](../adr/0031-the-code-that-decides-writes-the-trace-as-events-with-tree-positions.md)) |

## Third-party test data

Published conformance data may be used after a license check, and it's copied unchanged (TST-002, [ADR 0039](../adr/0039-the-openspf-test-suite-is-copied-unchanged-into-a-test-crate-that-is-never-published.md)). The specification and its errata win over a test case that disagrees with them. Each copy matches the listed version byte for byte and sits next to its license file in a crate that is never published: the conformance suites in `crates/assaytrum-conformance`, and the Unicode files in `crates/assaytrum-tables`. The test data of the Public Suffix List sits next to the list in `demo/public-suffix-list`, and its first lines are its license notice.

| Data | Source | Version | Files | License |
|------|--------|---------|-------|---------|
| The openspf test suite for RFC 7208: 203 cases | The [copy](https://github.com/sdgathman/pyspf/tree/4bf96ea63af4999663809bae9b5530bce25e6f16/test) that the suite's main author keeps in the pyspf repository | Commit `4bf96ea`, 2019-08-31 | `rfc7208-tests.yml`, `rfc7208-tests.LICENSE` | BSD-3-Clause, copyright Stuart D Gathman, Julian Mehnle and Scott Kitterman |
| The IDNA derived property values of Unicode 12.0.0: 2,869 ranges that cover every code point | The IANA registry [IDNA Rules and Derived Property Values](https://www.iana.org/assignments/idna-tables-12.0.0/idna-tables-12.0.0.xhtml) (RFC 5892 §5.1) | Registry updated 2024-04-26 | `idna-tables-12.0.0/idna-tables-properties.csv`, `idna-tables-12.0.0/idna-tables-properties.LICENSE` | CC0-1.0, by the [joint statement of IANA and the IETF Trust](https://www.iana.org/help/licensing-terms) of 2021-11-10 |
| The test data of the Public Suffix List: 78 checks, each a domain with its registrable domain | [The repository of the list](https://github.com/publicsuffix/list/blob/fb7b2f6c14cfb03225337305b59adbc9a0fadc1e/tests/test_psl.txt) | Commit `fb7b2f6`, the one of the copy of the list | `test_psl.txt` | CC0-1.0, by its first lines |

SPR-112 in [spf-records.md](spf-records.md#the-openspf-test-suite) runs the openspf suite, SPR-113 records the one case whose expected result differs from RFC 7208, and SPR-114 runs each case again from its trace.

The table generator in `crates/assaytrum-tables` reads the Unicode files of Unicode 12.0.0 ([ADR 0045](../adr/0045-the-assaytrum-package-is-licensed-mit-and-unicode-3-0-and-its-source-data-stays-outside-it.md), [ADR 0055](../adr/0055-the-idna-tables-use-unicode-12-0-0.md)), and its tests run the normalization tests of that release. All of them sit in `ucd/12.0.0` with the Unicode License v3 in `LICENSE`.

| Data | Source | Version | Files | License |
|------|--------|---------|-------|---------|
| Combining classes and decomposition mappings | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0 | `UnicodeData.txt` | Unicode-3.0, copyright Unicode, Inc. |
| The Full_Composition_Exclusion property | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2019-01-22 | `DerivedNormalizationProps.txt` | Unicode-3.0, copyright Unicode, Inc. |
| The normalization tests: 18,819 test lines | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2019-01-22 | `NormalizationTest.txt` | Unicode-3.0, copyright Unicode, Inc. |
| Full case foldings | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2019-01-22 | `CaseFolding.txt` | Unicode-3.0, copyright Unicode, Inc. |
| White_Space, Noncharacter_Code_Point and Join_Control | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2019-01-22 | `PropList.txt` | Unicode-3.0, copyright Unicode, Inc. |
| Default_Ignorable_Code_Point | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2019-01-22 | `DerivedCoreProperties.txt` | Unicode-3.0, copyright Unicode, Inc. |
| The blocks | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2018-07-30 | `Blocks.txt` | Unicode-3.0, copyright Unicode, Inc. |
| Hangul_Syllable_Type | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2019-01-22 | `HangulSyllableType.txt` | Unicode-3.0, copyright Unicode, Inc. |
| Joining_Type, from the extracted data | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/extracted/) | Unicode 12.0.0, file dated 2019-01-22 | `DerivedJoiningType.txt` | Unicode-3.0, copyright Unicode, Inc. |
| Bidi_Class, from the extracted data | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/extracted/) | Unicode 12.0.0, file dated 2019-01-22 | `DerivedBidiClass.txt` | Unicode-3.0, copyright Unicode, Inc. |
| The Script values | [The Unicode Character Database](https://www.unicode.org/Public/12.0.0/ucd/) | Unicode 12.0.0, file dated 2019-01-28 | `Scripts.txt` | Unicode-3.0, copyright Unicode, Inc. |
