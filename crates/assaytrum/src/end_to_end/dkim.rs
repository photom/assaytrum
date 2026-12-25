//! The scenarios of DKIM.

use super::{Fixed, below, check, encoded, events, sign, txt};
use crate::{
    Answer, DkimOutcome, DkimReason, DkimResult, DkimSigning, Kind, MemorySigner, Record,
    SigningOptions, VerificationTime, base64,
};

/// The key name of the signatures of [`signed`].
pub(super) const KEY_NAME: &str = "sel._domainkey.void.test";

/// `message` below the DKIM-Signature field of a signing for `void.test` with the selector `sel`,
/// and the record of its Ed25519 key, which has `tags` before `p=`.
pub(super) fn signed(message: &str, tags: &str) -> (String, Answer) {
    let mut keys = MemorySigner::with_random(Box::new(Fixed));
    let statement = keys.add_ed25519_key(&[1; 32]).unwrap();
    let key = encoded(&statement.public_key);
    let record = txt(&[&format!("v=DKIM1; k=ed25519; {tags}p={key}")]);
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(1_000).unwrap());
    options.dkim = vec![DkimSigning::new(
        "void.test".to_owned(),
        b"sel".to_vec(),
        statement,
    )];
    let results = sign(&keys, options, message);
    let message = below(&results.dkim.unwrap(), message);
    (String::from_utf8(message).unwrap(), record)
}

/// The result of the one signature of `message`, with `answer` for the key name `name`, and the
/// trace.
fn verified(message: &str, (name, answer): (&str, Answer)) -> (DkimResult, String) {
    let (results, trace) = check(vec![Kind::Dkim], message.as_bytes(), &[(name, answer)]);
    let mut signatures = results.dkim.unwrap().signatures;
    assert_eq!(signatures.len(), 1);
    (signatures.remove(0), trace)
}

/// DKV-009, RFC 6376 §3.6.1: the testing flag of a key record is in the result, and changes
/// nothing about it.
#[test]
fn pol_020_021_the_testing_flag() {
    let (message, record) = signed("From: a@void.test\r\n\r\nHi\r\n", "t=y; ");
    let (result, _) = verified(&message, (KEY_NAME, record.clone()));
    assert_eq!(
        (result.outcome, result.testing),
        (DkimOutcome::Success, true)
    );
    let changed = message.replace("From: a@", "From: b@");
    let (result, _) = verified(&changed, (KEY_NAME, record));
    assert_eq!(
        (result.outcome, result.testing),
        (DkimOutcome::Permfail, true)
    );
}

/// DNS-009, RFC 6376 §6.1.2: the description of a temporary failure, in the result and in the
/// trace.
#[test]
fn res_020_a_temporary_failure_of_the_key_question() {
    let description = "SERVFAIL from 192.0.2.53";
    let failure = Answer::TemporaryFailure(Some(description.as_bytes().to_vec()));
    let (message, _) = signed("From: a@void.test\r\n\r\nHi\r\n", "");
    let (result, trace) = verified(&message, (KEY_NAME, failure));
    assert_eq!(result.outcome, DkimOutcome::Tempfail);
    let reason = DkimReason::KeyTemporaryFailure {
        description: Some(description.as_bytes().to_vec()),
        limit: None,
    };
    assert_eq!(result.reason, reason);
    let member = format!("\"description\":{{\"text\":\"{description}\",\"from\":[\"dns\"]}}");
    assert!(events(&trace, "dns.txt")[0].contains(&member), "{trace}");
}

/// DNS-006, TRC-008, RFC 6376 §3.6.2.2, RFC 8463 Appendix A.2: the strings of a TXT record join
/// with nothing between them, and the answer in the trace keeps them apart.
#[test]
fn res_001_004_the_strings_of_a_key_record() {
    let strings = [
        "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR",
        "iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC",
        "DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3",
        "Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
    ];
    let (mut record, mut listed) = (Vec::new(), Vec::new());
    for string in strings {
        record.push(string.as_bytes().to_vec());
        listed.push(format!("{{\"text\":\"{string}\",\"from\":[\"dns\"]}}"));
    }
    let answer = Answer::Records(vec![Record::Txt(record)]);
    let (message, _) = signed("From: a@void.test\r\n\r\nHi\r\n", "");
    let message = message.replace("s=sel;", "s=test;");
    let (result, trace) = verified(&message, ("test._domainkey.void.test", answer));
    let joined = strings.concat();
    assert_eq!(result.key_records.len(), 1);
    assert_eq!(result.key_records[0].record.bytes, joined.as_bytes());
    let answered = format!("\"records\":[[{}]]", listed.join(","));
    assert!(events(&trace, "dns.txt")[0].contains(&answered), "{trace}");
    let read = format!("\"record\":{{\"text\":\"{joined}\"");
    assert!(
        events(&trace, "dkim.key_record")[0].contains(&read),
        "{trace}"
    );
}

/// DKV-015, RFC 6376 §3.5: a query method that the RFC doesn't define is ignored, so the check asks
/// the TXT question for the key. The signature fails only because `q=` came after the signing.
#[test]
fn ver_026_an_unknown_query_method() {
    let (message, record) = signed("From: a@void.test\r\n\r\nHi\r\n", "");
    for methods in ["x-new/a", "x-new/a:dns/txt"] {
        let message = message.replace("v=1; ", &format!("v=1; q={methods}; "));
        let (result, trace) = verified(&message, (KEY_NAME, record.clone()));
        let question = events(&trace, "dns.txt");
        assert_eq!(question.len(), 1);
        assert!(question[0].contains(KEY_NAME), "{trace}");
        assert!(events(&trace, "dkim.fields")[0].contains(r#""outcome":"passed""#));
        assert!(matches!(result.reason, DkimReason::Signature { .. }));
    }
}

/// HCN-009, TRC-004, RFC 6376 §3.7: the full trace lists the header fields that the signature
/// signs, in canonical form, then the signature with an empty `b=`.
#[test]
fn can_187_the_fields_of_the_header_hash() {
    let message = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed; d=void.test; s=s;\r\n \
                   h=From:Subject; bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=;\r\n \
                   b=AAAA\r\nFrom: a@void.test\r\nTo: b@void.test\r\nSubject: Hi\r\n\r\n";
    let (_, record) = signed("From: a@void.test\r\n\r\n", "");
    let (_, trace) = verified(message, ("s._domainkey.void.test", record));
    let names = events(&trace, "dkim.h_name");
    assert_eq!(names.len(), 2);
    assert!(
        names[0].contains(r#""text":"from:a@void.test\r\n""#),
        "{trace}"
    );
    assert!(names[1].contains(r#""text":"subject:Hi\r\n""#), "{trace}");
    let field = events(&trace, "dkim.signature_field")[0];
    assert!(
        field.contains(r#""text":"dkim-signature:v=1; a=ed25519"#),
        "{field}"
    );
    assert!(field.contains(r#"XKdLCPjaYaY=; b=","from""#), "{field}");
}

/// PAR-002, HDR-001, TRC-007, HDR-013, RFC 7493 §2.2: a tag has its value as written, digits past
/// 2^53 included, and the byte range of the value in the raw field as integers.
#[test]
fn prs_003_step_054_the_values_of_tags() {
    let digits = "123456789012345678901234567890";
    let message = format!(
        "DKIM-Signature:  v=1; a=ed25519-sha256; d=void.test; s=s; h=From; l={digits}; bh=YWJj; \
         b=YWJj\r\nFrom: a@void.test\r\n\r\n"
    );
    assert_eq!(message.get(42..51), Some("void.test"));
    let (_, trace) = verified(&message, (KEY_NAME, Answer::NameNotFound));
    let tags = events(&trace, "dkim.tag");
    let domain = r#""value":{"text":"void.test","from":["sender"]},"start":42,"end":51}"#;
    assert!(tags[2].contains(domain), "{}", tags[2]);
    let length = format!("\"value\":{{\"text\":\"{digits}\",\"from\":[\"sender\"]}},\"start\":68");
    assert!(tags[5].contains(&length), "{}", tags[5]);
}

/// TRC-006, TRC-010: no event of a full trace holds the octets of a body line, as text or in
/// base64url.
#[test]
fn step_060_no_body_in_the_trace() {
    let line = "secret 4711";
    let message = format!("From: a@void.test\r\n\r\nHi\r\n{line}\r\n");
    let (message, record) = signed(&message, "");
    let (result, trace) = verified(&message, (KEY_NAME, record));
    assert_eq!(result.outcome, DkimOutcome::Success);
    assert!(!trace.contains(line));
    // The base64url of octets that hold the line has one of these, by where the line starts.
    for start in 0..3 {
        let mut part = Vec::new();
        base64::encode_url_unpadded(&line.as_bytes()[start..start + 9], &mut part);
        let part = String::from_utf8(part).unwrap();
        assert!(!trace.contains(&part), "{part}");
    }
}

/// DKV-014, RFC 6376 §3.4.2: `relaxed` unfolds a field that was refolded after signing, so the
/// signature passes and no hint explains anything.
#[test]
fn step_073_a_refolded_field_under_relaxed() {
    let (message, record) = signed(
        "From: a@void.test\r\nSubject: Hello world\r\n\r\nHi\r\n",
        "",
    );
    assert!(message.contains("c=relaxed/relaxed"), "{message}");
    let refolded = message.replace("Hello world", "Hello\r\n world");
    assert_ne!(message, refolded);
    let (result, trace) = verified(&refolded, (KEY_NAME, record));
    assert_eq!(result.outcome, DkimOutcome::Success);
    assert!(!trace.contains(r#""kind":"hint""#), "{trace}");
}
