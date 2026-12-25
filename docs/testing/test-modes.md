# Test scenarios: Test modes and published policy

Scenarios for how DKIM and DMARC results report test modes and the published policy, which the verifying caller then applies ([ADR 0020](../adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md)). Conventions are in [README.md](README.md).

Unless a row says otherwise, the message fails DMARC, the author domain is `void.test`, and the record is published at `_dmarc.void.test`.

## Contents

- [DMARC policy and test mode](#dmarc-policy-and-test-mode)
- [Testing-mode DKIM keys](#testing-mode-dkim-keys)

## DMARC policy and test mode

| ID | Level | Given | When | Then | Spec |
|----|-------|-------|------|------|------|
| POL-001 | unit | RFC 9989 mode, and the record `v=DMARC1; p=reject; t=y` | DMARC runs | `fail`, the tag `p` with the published value `reject`, and test mode on, set by `t`. The result holds no other policy | [DMC-006](../reference/design/dmarc.md#policy-tag-and-test-mode), [DMC-007](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7) |
| POL-002 | unit | RFC 9989 mode, and the record `v=DMARC1; p=reject` | DMARC runs | `fail`, `p` with `reject`, and test mode off | [DMC-006](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7) |
| POL-003 | unit | RFC 9989 mode, and the record `v=DMARC1; p=none; t=y` | DMARC runs | `fail`, `p` with `none`, and test mode on. The result reports `t=y` as published, though it has no effect on `none` | [DMC-006](../reference/design/dmarc.md#policy-tag-and-test-mode), [DMC-007](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7) |
| POL-004 | unit | RFC 9989 mode, the author domain `sub.void.test` with no record of its own, and the record `v=DMARC1; p=reject; sp=quarantine; t=y` at `_dmarc.void.test` | DMARC runs | `fail`, the tag `sp` with `quarantine`, and test mode on | [DMC-006](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7), [RFC 9989 §4.10.1](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10.1) |
| POL-005 | unit | RFC 7489 mode, and the record `v=DMARC1; p=reject; pct=0` | DMARC runs | `fail`, `p` with `reject`, and test mode on, set by `pct` | [DMC-007](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 9989 Appendix A.6](https://www.rfc-editor.org/rfc/rfc9989.html#appendix-A.6) |
| POL-006 | unit | RFC 7489 mode, and the record `v=DMARC1; p=reject; pct=50` | DMARC runs | `fail`, `p` with `reject`, and test mode off. The trace records `pct=50` as published, says that assaytrum supports only 0 and 100, and says that it read the record as if `pct` were absent | [DMC-007](../reference/design/dmarc.md#policy-tag-and-test-mode), [ADR 0020](../adr/0020-test-modes-are-reported-and-the-caller-decides-what-they-mean.md), [RFC 9989 Appendix A.6](https://www.rfc-editor.org/rfc/rfc9989.html#appendix-A.6) |
| POL-007 | unit | RFC 7489 mode, and the record `v=DMARC1; p=reject; pct=100` | DMARC runs | `fail`, `p` with `reject`, test mode off, and no ignored value in the trace | [DMC-007](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 7489 §6.3](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.3) |
| POL-008 | unit | RFC 9989 mode, and the record `v=DMARC1; p=reject; pct=0` | DMARC runs | `fail`, `p` with `reject`, and test mode off: RFC 9989 has no `pct` tag | [DMC-004](../reference/design/dmarc.md#modes), [DMC-007](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7) |
| POL-009 | unit | RFC 7489 mode, and the record `v=DMARC1; p=reject; t=y` | DMARC runs | `fail`, `p` with `reject`, and test mode off: RFC 7489 has no `t` tag | [DMC-004](../reference/design/dmarc.md#modes), [DMC-007](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 7489 §6.3](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.3) |
| POL-010 | unit | DMARC run with SPF and DKIM results that the verifying caller got from separate calls | DMARC runs | each alignment step names the SPF result or the DKIM signature that it used by its position, and the step at that position in the trace of its check has the `d=` and `s=` of the signature | [DMC-005](../reference/design/dmarc.md#alignment), [GEN-001](../reference/design/input-and-output.md#kinds-of-check) |
| POL-011 | unit | RFC 9989 mode, and the record `v=DMARC1; p=reject` | DMARC runs and the verifying caller reads the result | the result holds the published value and no verdict: no field tells the verifying caller to reject or quarantine, and assaytrum changes nothing in the message | [GEN-006](../reference/design/input-and-output.md#output), [DMC-006](../reference/design/dmarc.md#policy-tag-and-test-mode), [RFC 9989 §5.4](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.4) |
| POL-012 | unit | RFC 9989 mode, a verifying caller that chooses to evaluate several author domains, `From: a@one.test, b@two.test`, the record `v=DMARC1; p=reject` at `_dmarc.one.test`, the record `v=DMARC1; p=quarantine` at `_dmarc.two.test`, and no aligned pass | DMARC runs | Withdrawn: DMARC evaluates no message with several author domains, which gets the outcome `threat` ([ADR 0075](../adr/0075-from-fields-that-dmarc-cant-read-as-one-domain-are-a-threat-result.md)) | [DMC-002](../reference/design/dmarc.md#author-domain), [GEN-006](../reference/design/input-and-output.md#output), [RFC 9989 §11.5](https://www.rfc-editor.org/rfc/rfc9989.html#section-11.5) |

## Testing-mode DKIM keys

In these rows the message passes DMARC unless a row says otherwise.

| ID | Level | Given | When | Then | Spec |
|----|-------|-------|------|------|------|
| POL-020 | unit | A valid signature whose key record holds `t=y` | the signature is verified | `pass`, with the testing flag set | [DKV-009](../reference/design/dkim.md#results), [RFC 6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.6.1) |
| POL-021 | unit | A signature that doesn't verify, whose key record holds `t=y` | the signature is verified | `fail`, with the testing flag set | [DKV-009](../reference/design/dkim.md#results), [RFC 6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.6.1) |
| POL-022 | unit | A valid signature with `i=@void.test`, whose key record holds `t=y:s` | the signature is verified | `pass`, with the testing flag set: the `i=` domain is the same as `d=`, as the `s` flag requires. KEY-012 covers a signature that breaks the flag | [DKV-005](../reference/design/dkim.md#key-checks), [DKV-009](../reference/design/dkim.md#results), [RFC 6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-3.6.1) |
| POL-023 | unit | An SPF result that doesn't align, and one aligned DKIM pass from a key with `t=y` | DMARC runs | `pass`, and the result says that the pass rests only on testing-mode keys | [DMC-008](../reference/design/dmarc.md#authenticated-identifiers), [RFC 9989 §4.4.1](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.4.1) |
| POL-024 | unit | An SPF result that doesn't align, an aligned DKIM pass from a key with `t=y`, and another from a key without it | DMARC runs | `pass`, and the result doesn't say that the pass rests only on testing-mode keys | [DMC-008](../reference/design/dmarc.md#authenticated-identifiers) |
| POL-025 | unit | An aligned SPF pass, and an aligned DKIM pass from a key with `t=y` | DMARC runs | `pass`, and the result doesn't say that the pass rests only on testing-mode keys | [DMC-008](../reference/design/dmarc.md#authenticated-identifiers) |
| POL-026 | unit | An SPF result that doesn't align, an aligned DKIM pass from a key with `t=y`, and a DKIM pass with `d=other.test`, which doesn't align, from a key without it | DMARC runs | `pass`, and the result says that the pass rests only on testing-mode keys: only aligned passes count | [DMC-008](../reference/design/dmarc.md#authenticated-identifiers), [RFC 9989 §4.4.1](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.4.1) |
