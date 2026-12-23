//! DKIM2 signing through the public API: assaytrum verifies the messages that it signed.

#![cfg(feature = "unstable-dkim2")]
#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a step that goes wrong in a helper fails the test"
)]

use assaytrum::{
    Algorithm, Answer, BodyRevision, Check, CheckOptions, Dkim2Signer, Dkim2Signing, Dkim2State,
    EarlierLines, Envelope, FieldRevision, Kind, MemorySigner, Record, Request, Revision, Signing,
    SigningOptions, SigningOutcome, VerificationTime,
};

/// The key records by name, each in strings of at most 255 octets (RFC 1035 §3.3).
type Records = Vec<(String, Vec<Vec<u8>>)>;

/// `octets` in base64 (RFC 4648 §4).
fn base64(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in octets.chunks(3) {
        let mut bits = 0;
        for place in 0..3 {
            bits <<= 8;
            if let Some(octet) = group.get(place) {
                bits |= usize::from(*octet);
            }
        }
        for place in 0..4 {
            text.push(match place <= group.len() {
                true => char::from(ALPHABET[bits >> (18 - 6 * place) & 63]),
                false => '=',
            });
        }
    }
    text
}

/// The key record of `signer` for `domain`, with the `k=` value `name` (dns-04 §4).
fn record(signer: &Dkim2Signer, domain: &str, name: &str) -> (String, Vec<Vec<u8>>) {
    let selector = String::from_utf8(signer.selector.clone()).unwrap();
    let key = base64(&signer.statement.public_key);
    let mut strings = Vec::new();
    for part in format!("v=DKIM1; k={name}; p={key}").as_bytes().chunks(255) {
        strings.push(part.to_vec());
    }
    (format!("{selector}._domainkey.{domain}"), strings)
}

/// `message` below the fields that `signing` adds with the keys of `signer`.
fn signed(signing: Dkim2Signing, signer: &MemorySigner, message: &[u8]) -> Vec<u8> {
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(1_000).unwrap());
    options.dkim2 = Some(signing);
    let mut signing = Signing::new(options).unwrap();
    signing.whole_message(message).unwrap();
    for request in signing.take_requests() {
        let random = match request.statement.algorithm {
            Algorithm::Mldsa44 => Some(&[1; 32]),
            _ => None,
        };
        let answer = signer.sign_now(&request, random);
        signing.answer(request.id, answer).unwrap();
    }
    let results = signing.take_results().unwrap();
    let Some(SigningOutcome::Written(fields)) = results.dkim2 else {
        panic!("{results:?}");
    };
    let mut signed = Vec::new();
    for field in &fields {
        signed.extend_from_slice(field.name().as_bytes());
        signed.push(b':');
        signed.extend_from_slice(field.value());
        signed.extend_from_slice(b"\r\n");
    }
    signed.extend_from_slice(message);
    signed
}

/// The state that DKIM2 verification gives `message`, sent with the envelope `mail_from` and
/// `rcpt_to`, when `records` hold the keys.
fn state(message: &[u8], (mail_from, rcpt_to): (&str, &str), records: &Records) -> Dkim2State {
    let time = VerificationTime::from_unix_seconds(1_000).unwrap();
    let mut check = Check::new(CheckOptions::new(vec![Kind::Dkim2], time)).unwrap();
    let mut envelope = Envelope::default();
    envelope.mail_from = Some(mail_from.as_bytes().to_vec());
    envelope.rcpt_to = vec![rcpt_to.as_bytes().to_vec()];
    check.envelope(envelope).unwrap();
    check.whole_message(message).unwrap();
    for request in check.take_requests() {
        let Request::Question(question) = request else {
            panic!("only DNS questions");
        };
        let mut answer = Answer::NameNotFound;
        for (name, strings) in records {
            if question.name == name.as_bytes() {
                answer = Answer::Records(vec![Record::Txt(strings.clone())]);
            }
        }
        check.answer(question.id, answer).unwrap();
    }
    check.take_results().unwrap().dkim2.unwrap().state
}

/// DKIM2 signing for `domain` with `groups` and the envelope `mail_from` and `rcpt_to`.
fn signing(
    domain: &str,
    groups: Vec<Vec<Dkim2Signer>>,
    (mail_from, rcpt_to): (&str, &str),
) -> Dkim2Signing {
    let mut signing = Dkim2Signing::new(domain.to_owned(), groups);
    signing.mail_from = Some(mail_from.as_bytes().to_vec());
    signing.rcpt_to = vec![rcpt_to.as_bytes().to_vec()];
    signing
}

/// SIGN-106, DK2-003, DK2-014, DK2-016 and draft-09 §12, §14: a check passes the message of a
/// first signer, and that of a Reviser that changed a field and the body.
#[test]
fn sign_106_a_check_verifies_what_two_signers_signed() {
    let mut keys = MemorySigner::new();
    let first = Dkim2Signer::new(b"sel".to_vec(), keys.add_ed25519_key(&[1; 32]).unwrap());
    let second = Dkim2Signer::new(b"pq".to_vec(), keys.add_mldsa44_key(&[2; 32]).unwrap());
    let list = Dkim2Signer::new(b"sel".to_vec(), keys.add_ed25519_key(&[3; 32]).unwrap());
    let records = vec![
        record(&first, "void.test", "ed25519"),
        record(&second, "void.test", "mldsa44"),
        record(&list, "lists.test", "ed25519"),
    ];

    let hop = ("<a@void.test>", "<list@lists.test>");
    let message = b"From: a@void.test\r\nSubject: Hi\r\n\r\nHello\r\n\r\n";
    let groups = vec![vec![first], vec![second]];
    let sent = signed(signing("void.test", groups, hop), &keys, message);
    assert_eq!(state(&sent, hop, &records), Dkim2State::Pass);

    let hop = ("<bounce@lists.test>", "<b@next.test>");
    let mut revision = Revision::default();
    let subject = FieldRevision::new("Subject".to_owned(), vec![b" Hi".to_vec()]);
    revision.header_fields = vec![subject];
    let unchanged = EarlierLines::Unchanged { first: 1, last: 2 };
    revision.body = Some(BodyRevision::Earlier(vec![unchanged]));
    let mut reviser = signing("lists.test", vec![vec![list]], hop);
    reviser.revision = Some(revision);
    let text = String::from_utf8(sent).unwrap();
    let edited = text.replace("Subject: Hi", "Subject: [list] Hi") + "-- \r\nlist";
    let sent = signed(reviser, &keys, edited.as_bytes());
    assert_eq!(state(&sent, hop, &records), Dkim2State::Pass);
    let changed = [sent.as_slice(), b"\r\nmore"].concat();
    assert_eq!(state(&changed, hop, &records), Dkim2State::Fail);
}
