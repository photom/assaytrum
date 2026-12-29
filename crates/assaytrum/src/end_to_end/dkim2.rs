//! The scenarios of DKIM2.

use super::{Fixed, answer, below, check, encoded, events, options, sign, started, txt};
use crate::crypto::nistp384::tests::secret_key;
use crate::crypto::rsa::secret::tests::generate;
use crate::crypto::rsa::tests::key as rsa_key;
use crate::{
    Answer, Dkim2Signer, Dkim2Signing, Dkim2State, DmarcOutcome, Kind, MemorySigner, Record,
    RsaPrimeWidth, SignerStatement, SigningOptions, SpfOutcome, VerificationTime,
};

/// `message` below the DKIM2 fields of a signing for `void.test` with the selector `sel` and
/// the key of `statement`.
pub(super) fn signed(keys: &MemorySigner, statement: &SignerStatement, message: &str) -> Vec<u8> {
    let signer = Dkim2Signer::new(b"sel".to_vec(), statement.clone());
    let mut dkim2 = Dkim2Signing::new("void.test".to_owned(), vec![vec![signer]]);
    dkim2.mail_from = Some(b"<a@void.test>".to_vec());
    dkim2.rcpt_to = vec![b"<b@next.test>".to_vec()];
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(1_000).unwrap());
    options.dkim2 = Some(dkim2);
    let results = sign(keys, options, message);
    below(&results.dkim2.unwrap(), message)
}

/// The keys of the tests, and their statements: Ed25519, ML-DSA-44 and RSA of 2,048 bits.
fn keys() -> (MemorySigner, [SignerStatement; 3]) {
    let mut keys = MemorySigner::with_random(Box::new(Fixed));
    let ed25519 = keys.add_ed25519_key(&[1; 32]).unwrap();
    let mldsa44 = keys.add_mldsa44_key(&[2; 32]).unwrap();
    let rsa = keys.add_rsa_key(&generate(2_048, 1), RsaPrimeWidth::Half);
    (keys, [ed25519, mldsa44, rsa.unwrap()])
}

/// The outcome of a message that the key of `statement` signs, whose key question gets
/// `answer`: `PASS`, or the string of the draft up to the selector `sel`, then the trace.
fn verified(
    (keys, statement): (&MemorySigner, &SignerStatement),
    answer: Answer,
) -> (String, String) {
    let message = signed(keys, statement, "From: a@void.test\r\n\r\nHi\r\n");
    let answers = [("sel._domainkey.void.test", answer)];
    let (results, trace) = check(vec![Kind::Dkim2], &message, &answers);
    let result = results.dkim2.unwrap();
    let text = match (result.state, result.draft_text) {
        (Dkim2State::Pass, None) => "PASS".to_owned(),
        (Dkim2State::Temperror | Dkim2State::Permerror, Some(text)) => text,
        other => panic!("{other:?}"),
    };
    (text, trace)
}

/// The string of draft-12 §14.5 for the key of the selector `sel`, which starts with `state`
/// and ends with `problem`.
fn key_text(state: &str, problem: &str) -> String {
    format!("{state}: DKIM2-Signature i=1 public key sel {problem}")
}

/// REC-053, draft-12 §14.5, dns-04 §3, §4.1, §4.3: answers with no key for the signature.
#[test]
fn key_050_to_055_answers_with_no_key() {
    let (keys, [ed25519, mldsa44, _]) = keys();
    let key = encoded(&ed25519.public_key);
    let valid = format!("v=DKIM1; k=ed25519; p={key}");
    let timeout = Answer::TemporaryFailure(Some(b"timeout".to_vec()));
    let (found, _) = verified((&keys, &ed25519), timeout);
    assert_eq!(found, key_text("TEMPERROR", "could not be fetched"));
    let other_version = txt(&[&format!("v=DKIM2; p={key}")]);
    let version_place = txt(&[&format!("k=ed25519; v=DKIM1; p={key}")]);
    let short = txt(&[&format!("k=mldsa44; p={}", encoded(&[1; 1_311]))]);
    for (statement, answer, problem) in [
        (&ed25519, txt(&[&valid, &valid]), "has multiple records"),
        (&ed25519, Answer::NameNotFound, "does not exist"),
        (&ed25519, other_version, "does not exist"),
        (&ed25519, version_place, "has a syntax error"),
        (
            &ed25519,
            txt(&["v=DKIM1; k=ed25519; p="]),
            "has been revoked",
        ),
        (&mldsa44, short, "is malformed"),
    ] {
        let (found, _) = verified((&keys, statement), answer);
        assert_eq!(found, key_text("PERMERROR", problem));
    }
}

/// REC-053, DK2-011, ADR 0026, ADR 0043, draft-12 §3.2, §14.5, dns-04 §4: the tags and the key
/// type of a record that holds a key.
#[test]
fn key_056_to_059_the_key_of_a_record() {
    let (keys, [ed25519, mldsa44, rsa]) = keys();
    let key = encoded(&ed25519.public_key);
    let tags = txt(&[&format!(
        "v=DKIM1; k=ed25519; h=sha1; s=other; t=y; p={key}"
    )]);
    assert_eq!(verified((&keys, &ed25519), tags).0, "PASS");
    // The public key of an RSA statement is a SubjectPublicKeyInfo.
    let info = txt(&[&format!("p={}", encoded(&rsa.public_key))]);
    assert_eq!(verified((&keys, &rsa), info).0, "PASS");
    let other_type = txt(&[&format!("k=ed25519; p={key}")]);
    let three = txt(&[&format!("p={}", encoded(&rsa_key(&[0xc5; 256], &[3])))]);
    for (statement, answer, problem, cites) in [
        (&mldsa44, other_type, "key_type", false),
        (&rsa, three, "exponent", true),
    ] {
        let (found, trace) = verified((&keys, statement), answer);
        assert_eq!(found, key_text("PERMERROR", "algorithm mismatch"));
        let steps = events(&trace, "dkim2.key_record");
        assert_eq!(steps.len(), 1);
        let step = steps[0];
        assert!(
            step.contains(&format!("\"problem\":\"{problem}\"")),
            "{step}"
        );
        let exponent = "\"draft-ietf-dkim-dkim2-spec-12 §3.2\"";
        assert_eq!(step.contains(exponent), cites, "{step}");
    }
}

/// REC-053, DK2-009, DK2-011, SGN-005, draft-12 §3.4, dns-04 §4.2: the memory signer signs with a
/// P-384 key, and a record publishes the public key that it states.
#[test]
fn key_099_a_p_384_key_of_the_memory_signer() {
    let mut keys = MemorySigner::new();
    let nistp384 = keys.add_nistp384_key(&secret_key()).unwrap();
    let key = encoded(&nistp384.public_key);
    let record = txt(&[&format!("v=DKIM1; k=nistp384; p={key}")]);
    assert_eq!(verified((&keys, &nistp384), record).0, "PASS");
}

/// HCN-009, draft-12 §4.1, §6.2: the full trace of a message lists the fields that the header
/// hash took, in canonical form, then the ones it left out.
#[test]
fn can_227_the_fields_of_the_header_hash() {
    let (keys, [ed25519, ..]) = keys();
    let header = "Received: from mx.void.test\r\nSubject: Hi\r\nFrom: a@void.test\r\n\
                  To: b@void.test\r\n\r\nHi\r\n";
    let message = signed(&keys, &ed25519, header);
    let record = format!("k=ed25519; p={}", encoded(&ed25519.public_key));
    let answers = [("sel._domainkey.void.test", txt(&[&record]))];
    let (results, trace) = check(vec![Kind::Dkim2], &message, &answers);
    assert_eq!(results.dkim2.unwrap().state, Dkim2State::Pass);
    let taken = events(&trace, "dkim2.taken_field");
    let left_out = events(&trace, "dkim2.left_out_line");
    assert_eq!((taken.len(), left_out.len()), (3, 3));
    for (step, part, section) in [
        (taken[0], r"from:a@void.test\r\n", "§6.2"),
        (taken[1], r"subject:Hi\r\n", "§6.2"),
        (taken[2], r"to:b@void.test\r\n", "§6.2"),
        (left_out[0], "DKIM2-Signature", "§6.2"),
        (left_out[1], "Message-Instance", "§6.2"),
        (left_out[2], "Received", "§4.1"),
    ] {
        assert!(step.contains(&format!("\"text\":\"{part}\"")), "{step}");
        assert!(step.contains(section), "{section}: {step}");
    }
}

/// TRC-011, DK2-013, draft-12 §14.2: the step of a field that doesn't read holds the string of
/// the draft.
#[test]
fn step_012_the_string_of_a_syntax_error() {
    let message = b"DKIM2-Signature: i=1; m=1; t=now; d=void.test; s=sel:ed25519-sha256:AAAA; \
                    mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\nMessage-Instance: m=1; \
                    h=sha256:AAAA:BBBB\r\nFrom: a@void.test\r\n\r\nHi\r\n";
    let (_, trace) = check(vec![Kind::Dkim2], message, &[]);
    let text = "PERMERROR: DKIM2-Signature i=1 syntax error";
    let member = format!("\"draft_text\":{{\"text\":\"{text}\"");
    let mut found = 0;
    for step in events(&trace, "dkim2.field") {
        if step.contains(&member) {
            assert!(step.contains("\"outcome\":\"permerror\""), "{step}");
            found += 1;
        }
    }
    assert_eq!(found, 1, "{trace}");
}

/// A message from `author` with a DKIM2-Signature that names `count` selectors, each with a
/// signature that doesn't verify, below the fields `above`.
fn forged(above: &str, author: &str, count: usize) -> String {
    let mut sets = Vec::new();
    for number in 0..count {
        sets.push(format!("s{number}:ed25519-sha256:AAAA"));
    }
    let (from, to) = (encoded(b"<a@void.test>"), encoded(b"<b@next.test>"));
    let envelope = format!("mf={from}; rt={to}");
    let sets = sets.join(",");
    format!(
        "{above}DKIM2-Signature: i=1; m=1; t=1000; d=void.test; {envelope}; s={sets}\r\n\
         Message-Instance: m=1; h=sha256:AAAA:BBBB\r\nFrom: {author}\r\n\r\nHi\r\n"
    )
}

/// SAF-002, THR-033, ADR 0147: a DKIM2-Signature with more signatures than `dkim2_sig_set_count`
/// asks for no key, so SPF and DMARC still get every answer.
#[test]
fn run_053_many_signatures_leave_spf_and_dmarc_their_questions() {
    let kinds = vec![Kind::SpfMailFrom, Kind::Dkim, Kind::Dkim2, Kind::Dmarc];
    // SPF asks for the address of `mx.void.test` once the header section has ended.
    let answers = [
        ("void.test", txt(&["v=spf1 a:mx.void.test -all"])),
        ("_dmarc.void.test", txt(&["v=DMARC1; p=reject"])),
    ];
    let absent = "PERMERROR: DKIM2-Signature i=1 public key s0 does not exist";
    let over = "PERMERROR: more than 64 signatures in the DKIM2-Signature fields";
    for (count, expected) in [(64, absent), (65, over), (520, over)] {
        let message = forged("", "a@void.test", count);
        let (results, _) = check(kinds.clone(), message.as_bytes(), &answers);
        assert_eq!(results.spf_mail_from.unwrap().outcome, SpfOutcome::Fail);
        assert_eq!(results.dmarc.unwrap().outcome, DmarcOutcome::Fail);
        assert_eq!(results.dkim2.unwrap().text.as_deref(), Some(expected));
    }
}

/// SAF-002, ADR 0147: SPF, DKIM and DKIM2 keys at their limits ask as many questions as
/// `limits.md` counts, and DMARC still gets its answers.
#[test]
fn run_054_each_kind_at_its_limit_gets_its_questions() {
    let mut names = Vec::new();
    for identity in ["void.test", "mx.void.test"] {
        let mut record = String::from("v=spf1");
        for term in 0..10 {
            record.push_str(&format!(" mx:m{term}.{identity}"));
            let mut exchanges = Vec::new();
            for number in 0..10 {
                let exchange = format!("e{number}.m{term}.{identity}").into_bytes();
                let preference = 10;
                exchanges.push(Record::Mx {
                    preference,
                    exchange,
                });
            }
            names.push((format!("m{term}.{identity}"), Answer::Records(exchanges)));
        }
        record.push_str(" -all exp=%{p}.%{d}");
        names.push((identity.to_owned(), txt(&[&record])));
    }
    let mut clients = Vec::new();
    for number in 0..10 {
        clients.push(Record::Ptr(format!("c{number}.test").into_bytes()));
    }
    names.push((
        "1.2.0.192.in-addr.arpa".to_owned(),
        Answer::Records(clients),
    ));
    names.push((
        "_dmarc.void.test".to_owned(),
        txt(&["v=DMARC1; p=reject; np=reject"]),
    ));
    let mut answers = Vec::new();
    for (name, answer) in &names {
        answers.push((name.as_str(), answer.clone()));
    }
    let mut above = String::new();
    for number in 0..16 {
        above.push_str(&format!(
            "DKIM-Signature: v=1; a=rsa-sha256; d=void.test; s=k{number}; h=from; bh=YWJj; b=YWJj\r\n"
        ));
    }
    let message = forged(&above, "a@1.2.3.4.5.6.void.test", 64);
    let kinds = vec![
        Kind::SpfHelo,
        Kind::SpfMailFrom,
        Kind::Dkim,
        Kind::Dkim2,
        Kind::Dmarc,
    ];
    let mut check = started(options(kinds), message.as_bytes());
    let asked = answer(&mut check, &answers, false);
    let results = check.take_results().unwrap();
    assert_eq!(results.spf_helo.unwrap().outcome, SpfOutcome::Fail);
    assert_eq!(results.spf_mail_from.unwrap().outcome, SpfOutcome::Fail);
    assert_eq!(results.dmarc.unwrap().outcome, DmarcOutcome::Fail);
    // 235 for SPF, 16 keys of DKIM, 64 keys of DKIM2, and 9 for DMARC.
    assert_eq!(asked.len(), 324);
}
