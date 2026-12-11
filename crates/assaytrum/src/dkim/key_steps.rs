//! The trace step of one DKIM key record, `dkim.key_record` (TRC-008, REC-050 to REC-052): the
//! record, its flags, the form and size of its key, and its own outcome and reason.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use super::codes::{DkimCode, sender_data};
use super::field::Field;
use super::key::{Dropped, KeyFault, KeyRecord, KeyRule};
use super::key_check::{KeyFailure, RsaFacts, VerifyingKey};
use super::steps::{count, keyword, list_rule, step};
use crate::crypto::rsa::KeyForm;
use crate::dns::codes::dns_data;
use crate::trace::recorder::Recorder;
use crate::{DkimKeyCheck, Value};

/// The parameters of a step.
type Params = Vec<(&'static str, Value)>;

/// Why a key that passed its key checks didn't verify the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unverified {
    /// The body hash didn't match `bh=`.
    BodyHash,
    /// The signature didn't verify over the header hash.
    Signature,
}

/// What one key record gave.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RecordOutcome<'a> {
    /// assaytrum dropped the record.
    Dropped(Dropped),
    /// The record is malformed.
    Malformed(KeyFault),
    /// A key check failed.
    Permfail(&'a KeyRecord, KeyFailure),
    /// The key verified the signature.
    Verified(&'a KeyRecord, &'a VerifyingKey),
    /// The key passed its checks and didn't verify the signature.
    Failed(&'a KeyRecord, &'a VerifyingKey, Unverified),
}

/// Records `dkim.key_record` at `position` for the record `text`, which the signature `field`
/// named, with its `outcome`. `decided` says whether its reason became the signature's (REC-052).
pub(crate) fn record_key_record(
    recorder: &mut Recorder,
    position: &[u64],
    (text, field): (&[u8], &Field),
    outcome: RecordOutcome<'_>,
    decided: bool,
) {
    if !recorder.records() {
        return;
    }
    let mut params = vec![("record", dns_data(text))];
    let mut cite = vec!["RFC 6376 §3.6.1", "RFC 6376 §6.1.2"];
    let outcome = match outcome {
        RecordOutcome::Dropped(why) => {
            let why = match why {
                Dropped::Version => "version",
                Dropped::Service => "service",
            };
            params.push(("reason", keyword(why)));
            "dropped"
        }
        RecordOutcome::Malformed(fault) => {
            params.push(("reason", keyword("syntax")));
            params.push(("rule", keyword(key_rule(fault.rule))));
            params.push(("offset", count(fault.offset)));
            "permfail"
        }
        RecordOutcome::Permfail(key, failure) => {
            push_flags(&mut params, key);
            push_failure(&mut params, &mut cite, field, failure);
            "permfail"
        }
        RecordOutcome::Verified(key, verifying) => {
            push_flags(&mut params, key);
            push_key(&mut params, verifying);
            "verified"
        }
        RecordOutcome::Failed(key, verifying, why) => {
            push_flags(&mut params, key);
            push_key(&mut params, verifying);
            let why = match why {
                Unverified::BodyHash => "body_hash",
                Unverified::Signature => "signature",
            };
            params.push(("reason", keyword(why)));
            "failed"
        }
    };
    let code = &DkimCode::KeyRecord;
    recorder.record(&step(
        position,
        code,
        Some(outcome),
        &params,
        &cite,
        decided,
    ));
}

/// Appends the `t=` flags of `key` that assaytrum knows, `y` then `s`, when it has any.
fn push_flags(params: &mut Params, key: &KeyRecord) {
    let mut flags = Vec::new();
    if key.testing {
        flags.push(keyword("y"));
    }
    if key.strict {
        flags.push(keyword("s"));
    }
    if !flags.is_empty() {
        params.push(("flags", Value::List(flags)));
    }
}

/// Appends the form of the key, and the bits of an RSA modulus.
fn push_key(params: &mut Params, verifying: &VerifyingKey) {
    match verifying {
        VerifyingKey::Rsa(_, facts) => push_rsa(params, *facts),
        VerifyingKey::Ed25519(_) => params.push(("form", keyword("ed25519"))),
    }
}

/// Appends the form and the modulus bits of RSA key data (ADR 0026).
fn push_rsa(params: &mut Params, facts: RsaFacts) {
    let form = match facts.form {
        KeyForm::RsaPublicKey => "rsa_public_key",
        KeyForm::SubjectPublicKeyInfo => "subject_public_key_info",
    };
    params.push(("form", keyword(form)));
    params.push(("bits", Value::Count(facts.bits)));
}

/// Appends what the failed key check `failure` gives the step, and its cites: the RSA facts,
/// the reason, the limit, and both domains for the `s` flag.
fn push_failure(params: &mut Params, cite: &mut Vec<&str>, field: &Field, failure: KeyFailure) {
    let reason = keyword(check_keyword(failure.check()));
    match failure {
        KeyFailure::KeyTooSmall(facts) => {
            push_rsa(params, facts);
            params.push(("reason", reason));
            cite.push("RFC 8301 §3.2");
        }
        KeyFailure::KeyTooLarge(facts) => {
            push_rsa(params, facts);
            params.push(("reason", reason));
            params.push(("limit", keyword("rsa_key_bits")));
            cite.push("RFC 8301 §3.2");
        }
        KeyFailure::ExponentTooLarge(facts) => {
            push_rsa(params, facts);
            params.push(("reason", reason));
            params.push(("limit", keyword("rsa_exponent_bits")));
            cite.push("RFC 6376 §8.13");
        }
        KeyFailure::DomainMismatch => {
            params.push(("reason", reason));
            if let Some(auid) = &field.identity {
                params.push(("identity", sender_data(&auid.address.domain.value)));
            }
            params.push(("domain", sender_data(&field.domain.value)));
        }
        KeyFailure::Revoked
        | KeyFailure::KeyAlgorithm
        | KeyFailure::HashAlgorithm
        | KeyFailure::Syntax => params.push(("reason", reason)),
    }
}

/// The keyword of a key check, as `dkim.key_record` and `DkimKeyCheck` name it.
fn check_keyword(check: DkimKeyCheck) -> &'static str {
    match check {
        DkimKeyCheck::NoKey => "no_key",
        DkimKeyCheck::Syntax => "syntax",
        DkimKeyCheck::Revoked => "revoked",
        DkimKeyCheck::KeyAlgorithm => "key_algorithm",
        DkimKeyCheck::HashAlgorithm => "hash_algorithm",
        DkimKeyCheck::DomainMismatch => "domain_mismatch",
        DkimKeyCheck::KeySize => "key_size",
        DkimKeyCheck::ExponentSize => "exponent_size",
    }
}

/// The keyword of a rule that a malformed record broke, by its name in RFC 6376 §3.2 and
/// §3.6.1.
fn key_rule(rule: KeyRule) -> &'static str {
    match rule {
        KeyRule::List(rule) => list_rule(rule),
        KeyRule::Duplicate => "duplicate",
        KeyRule::VersionPlace => "key-v-tag",
        KeyRule::HashList => "key-h-tag",
        KeyRule::KeyType => "key-k-tag",
        KeyRule::Notes => "key-n-tag",
        KeyRule::KeyData => "key-p-tag",
        KeyRule::ServiceList => "key-s-tag",
        KeyRule::FlagList => "key-t-tag",
    }
}

#[cfg(test)]
mod tests {
    use super::{RecordOutcome, Unverified, record_key_record};
    use crate::crypto::rsa::tests::{RFC_6376, key};
    use crate::dkim::field::{Field, check_field};
    use crate::dkim::key::{KeyRead, read_key};
    use crate::dkim::key_check::check_key;
    use crate::dkim::values::decode_values;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, Limits, base64};

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The position of the second record of `[3,1]`.
    const AT: [u64; 4] = [3, 1, 5, 2];

    /// The signature `text`, checked.
    fn field(text: &str) -> Field {
        let list = TagList::parse(text.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(text.as_bytes(), &list, Grammar::Dkim).unwrap();
        check_field(text.as_bytes(), values).unwrap()
    }

    /// A key record with `tags` and the key data `data`.
    fn text(tags: &str, data: &[u8]) -> String {
        let mut encoded = Vec::new();
        base64::encode(data, &mut encoded);
        format!("v=DKIM1; {tags}p={}", String::from_utf8(encoded).unwrap())
    }

    /// An RSAPublicKey with a modulus of `bits` bits and the exponent `exponent`.
    fn rsa_key(bits: usize, exponent: &[u8]) -> Vec<u8> {
        let mut modulus = vec![0xff_u8; bits / 8];
        if let Some(last) = modulus.last_mut() {
            *last |= 1;
        }
        key(&modulus, exponent)
    }

    /// The event that the record `record` of the signature `signature` gives, as the evaluation
    /// will record it: read, checked, and verified when `verified` says how.
    fn event(record: &str, signature: &str, verified: Option<Unverified>) -> String {
        let checked = field(signature);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let raw = (record.as_bytes(), &checked);
        match read_key(record.as_bytes()) {
            KeyRead::Dropped(why) => {
                record_key_record(&mut recorder, &AT, raw, RecordOutcome::Dropped(why), false);
            }
            KeyRead::Malformed(fault) => {
                let outcome = RecordOutcome::Malformed(fault);
                record_key_record(&mut recorder, &AT, raw, outcome, true);
            }
            KeyRead::Key(key) => match check_key(&key, &checked, &Limits::default()) {
                Err(failure) => {
                    let outcome = RecordOutcome::Permfail(&key, failure);
                    record_key_record(&mut recorder, &AT, raw, outcome, true);
                }
                Ok(verifying) => {
                    let outcome = match verified {
                        None => RecordOutcome::Verified(&key, &verifying),
                        Some(why) => RecordOutcome::Failed(&key, &verifying, why),
                    };
                    record_key_record(&mut recorder, &AT, raw, outcome, true);
                }
            },
        }
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        for (offset, record) in split_records(&buffer[..length]).unwrap() {
            if event_position(record, offset, 16).unwrap().path == AT {
                return String::from_utf8(record.to_vec()).unwrap();
            }
        }
        panic!("no event at {AT:?}");
    }

    /// Checks that `event` holds each of `parts`.
    fn holds(event: &str, parts: &[&str]) {
        for part in parts {
            assert!(event.contains(part), "lacks {part}: {event}");
        }
    }

    /// REC-050, PAR-001, RFC 6376 §3.6.1: a dropped record gives its reason, and a malformed one
    /// the rule and the offset in the record (KEY-002, KEY-008, KEY-017).
    #[test]
    fn key_002_008_017_dropped_and_malformed() {
        let dropped = event("v=DKIM2; p=YWJj", RSA, None);
        let parts = [
            r#""code":"dkim.key_record","outcome":"dropped""#,
            r#""params":{"record":{"text":"v=DKIM2; p=YWJj","from":["dns"]},"reason":"version"}"#,
            r#""cite":["RFC 6376 §3.6.1","RFC 6376 §6.1.2"]"#,
        ];
        holds(&dropped, &parts);
        holds(
            &event("v=DKIM1; s=other; p=YWJj", RSA, None),
            &[r#""reason":"service""#],
        );
        let hash = event("v=DKIM1; h=sha256:; p=YWJj", RSA, None);
        let rule = r#""outcome":"permfail","params":{"record":{"text":"v=DKIM1; h=sha256:; p=YWJj","from":["dns"]},"reason":"syntax","rule":"key-h-tag","offset":18}"#;
        holds(&hash, &[rule]);
        let place = event("k=rsa; v=DKIM1; p=YWJj", RSA, None);
        holds(&place, &[r#""rule":"key-v-tag","offset":7"#]);
    }

    /// REC-050, REC-051, DKV-003, RFC 8301 §3.2, RFC 6376 §8.13, ADR 0044: a failed key check
    /// gives its reason with the flags, the form and bits of RSA key data that decoded, the limit,
    /// the size cites, and both domains for the `s` flag (KEY-012, KEY-028, KEY-040, KEY-043,
    /// KEY-045).
    #[test]
    fn key_012_028_040_043_045_failed_checks() {
        let strict = text("t=s; ", &rsa_key(2048, &[1, 0, 1]));
        let signature = format!("{RSA}; i=user@mail.void.test");
        let found = event(&strict, &signature, None);
        let parts = [
            r#""flags":["s"],"reason":"domain_mismatch""#,
            r#""identity":{"text":"mail.void.test","from":["sender"]},"domain":{"text":"void.test","from":["sender"]}"#,
        ];
        holds(&found, &parts);
        holds(&event("v=DKIM1; p=", RSA, None), &[r#""reason":"revoked""#]);
        let small = event(&text("", &rsa_key(512, &[1, 0, 1])), RSA, None);
        let parts = [
            r#""form":"rsa_public_key","bits":512,"reason":"key_size"}"#,
            r#""cite":["RFC 6376 §3.6.1","RFC 6376 §6.1.2","RFC 8301 §3.2"]"#,
        ];
        holds(&small, &parts);
        let large = event(&text("", &rsa_key(8192, &[1, 0, 1])), RSA, None);
        holds(
            &large,
            &[r#""bits":8192,"reason":"key_size","limit":"rsa_key_bits""#],
        );
        let wide = event(
            &text("", &rsa_key(2048, &[3, 0xff, 0xff, 0xff, 0xff])),
            RSA,
            None,
        );
        let parts = [
            r#""reason":"exponent_size","limit":"rsa_exponent_bits""#,
            r#""cite":["RFC 6376 §3.6.1","RFC 6376 §6.1.2","RFC 6376 §8.13"]"#,
        ];
        holds(&wide, &parts);
    }

    /// REC-051, ADR 0026, RFC 8463: a key that verified gives its flags in the order `y`, `s`,
    /// and its form, with the bits of an RSA modulus, and one that failed gives why (KEY-020,
    /// KEY-021, STEP-100).
    #[test]
    fn key_020_021_verified_and_failed() {
        let spki = base64::decode(RFC_6376.as_bytes()).unwrap();
        let found = event(&text("t=s:y; ", &spki), RSA, None);
        let part = r#""outcome":"verified","params":{"record":"#;
        holds(
            &found,
            &[
                part,
                r#""flags":["y","s"],"form":"subject_public_key_info","bits":1024}"#,
            ],
        );
        let plain = text("", &rsa_key(2048, &[1, 0, 1]));
        let failed = event(&plain, RSA, Some(Unverified::Signature));
        holds(
            &failed,
            &[
                r#""outcome":"failed""#,
                r#""form":"rsa_public_key","bits":2048,"reason":"signature"}"#,
            ],
        );
        let body = event(&plain, RSA, Some(Unverified::BodyHash));
        holds(&body, &[r#""reason":"body_hash"}"#]);
        let ed25519 = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        let signature = RSA.replace("a=rsa-sha256", "a=ed25519-sha256");
        let found = event(ed25519, &signature, None);
        holds(&found, &[r#""from":["dns"]},"form":"ed25519"}"#]);
    }
}
