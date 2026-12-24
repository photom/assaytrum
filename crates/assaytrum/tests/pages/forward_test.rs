//! The test of `forward.rs`: what the guide's code signs, and what it refuses.

use assaytrum::{
    BodyRevision, Check, CheckOptions, Dkim2Reason, Dkim2Result, Dkim2Signer, Dkim2Signing,
    Dkim2State, DocumentLimits, Envelope, Kind, MemorySigner, NoSuffixSource, PastedRecords,
    SignatureError, SnapshotResolver, VerificationTime, drive_check,
};

use super::forward::{Message, describe, edit, outgoing, raw, sign};
use super::{PRIVATE_KEY, blocks, ready};

/// The public key of RFC 8463 Appendix A.2 for the selector `s` of each domain.
const RECORDS: &str = r#"
s._domainkey.void.test.   TXT  "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
s._domainkey.lists.test.  TXT  "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
s._domainkey.mail.test.   TXT  "k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
"#;

/// The subscribers of the list.
const SUBSCRIBERS: [&str; 2] = ["<b@next.test>", "<c@next.test>"];

/// The signer of each domain, and the key in memory that it names.
fn signer() -> (Dkim2Signer, MemorySigner) {
    let mut keys = MemorySigner::new();
    let statement = keys.add_ed25519_key(&PRIVATE_KEY).unwrap();
    (Dkim2Signer::new(b"s".into(), statement), keys)
}

/// `paths` as octets.
fn octets(paths: &[&str]) -> Vec<Vec<u8>> {
    let mut octets = Vec::new();
    for path in paths {
        octets.push(path.as_bytes().to_vec());
    }
    octets
}

/// Adds the fields of `dkim2` to `message` with the guide's `sign`.
fn signed(message: &mut Message, dkim2: Dkim2Signing) -> Result<(), SignatureError> {
    let (_, keys) = signer();
    let time = VerificationTime::from_unix_seconds(1_800_000_000).unwrap();
    match ready(sign(message, dkim2, &keys, time)).unwrap() {
        Ok(()) => Ok(()),
        Err(error) => Err(*error.downcast::<SignatureError>().unwrap()),
    }
}

/// A message from `a@void.test` to the list with these fields below From, signed by `void.test`.
fn arrived(fields: &[(&str, &str)], body: &str) -> Message {
    let mut message = Message {
        fields: vec![("From".into(), b" a@void.test".into())],
        body: body.into(),
    };
    for (name, value) in fields {
        message.fields.push(((*name).into(), (*value).into()));
    }
    let mut dkim2 = Dkim2Signing::new("void.test".into(), vec![vec![signer().0]]);
    dkim2.mail_from = Some(b"<a@void.test>".into());
    dkim2.rcpt_to = octets(&["<news@lists.test>"]);
    signed(&mut message, dkim2).unwrap();
    message
}

/// The state and the reason that DKIM2 verification gives `message` with this envelope.
fn state(message: &Message, mail_from: &str, rcpt_to: &[&str]) -> (Dkim2State, Dkim2Reason) {
    let result = checked(message, mail_from, rcpt_to);
    (result.state, result.reason)
}

/// What DKIM2 verification gives `message` with this envelope.
fn checked(message: &Message, mail_from: &str, rcpt_to: &[&str]) -> Dkim2Result {
    let time = VerificationTime::from_unix_seconds(1_800_000_000).unwrap();
    let mut check = Check::new(CheckOptions::new(vec![Kind::Dkim2], time)).unwrap();
    let mut envelope = Envelope::default();
    envelope.mail_from = Some(mail_from.into());
    envelope.rcpt_to = octets(rcpt_to);
    check.envelope(envelope).unwrap();
    for (name, value) in &message.fields {
        check.header_field(name.as_bytes(), value).unwrap();
    }
    check.end_of_header_fields().unwrap();
    check.body_chunk(&message.body).unwrap();
    check.end_of_message().unwrap();
    let records = PastedRecords::parse(RECORDS, &DocumentLimits::default()).unwrap();
    let resolver = SnapshotResolver::new(records);
    let driver = drive_check(&mut check, &resolver, None::<&NoSuffixSource>, 1);
    assert_eq!(ready(driver), Some(Ok(())));
    check.take_results().unwrap().dkim2.unwrap()
}

/// The messages of RUN-044, as they arrive.
fn arrivals() -> [Message; 3] {
    [
        arrived(&[("Subject", " Hi")], "Hello\r\n"),
        arrived(&[("SUBJECT", "\r\n Hi"), ("Subject", "")], "Hello"),
        arrived(&[], ""),
    ]
}

/// DK2-003, DK2-014, draft-12 §10.10, §12.1 to §12.4 and §13.1: the guide shows the code of
/// `pages/forward.rs`, and a check passes each message that it changes and signs.
#[test]
fn run_044_the_guide_to_a_changed_message() {
    let page = include_str!("../../../../docs/how-to/forward-a-changed-message.md");
    let code = include_str!("forward.rs");
    let shown = blocks(page, "rust");
    assert_eq!(shown.len(), 4);
    for block in shown {
        assert!(code.contains(&block), "{block}");
    }
    let passed = (Dkim2State::Pass, Dkim2Reason::Verified);
    for mut message in arrivals() {
        assert_eq!(
            state(&message, "<a@void.test>", &["<news@lists.test>"]),
            passed
        );
        let mut dkim2 = outgoing("lists.test", signer().0, octets(&SUBSCRIBERS));
        dkim2.revision = Some(edit(&mut message));
        signed(&mut message, dkim2).unwrap();
        for subscriber in SUBSCRIBERS {
            let sent = state(&message, "<news-bounces@lists.test>", &[subscriber]);
            assert_eq!(sent, passed);
        }
    }
}

/// The guide's step for a list that sends from another domain (draft-12 §12.3).
#[test]
fn run_045_the_guide_to_a_changed_message_with_another_domain() {
    let mut message = arrived(&[("Subject", " Hi")], "Hello\r\n");
    let revision = edit(&mut message);
    let mut dkim2 = outgoing("mail.test", signer().0, octets(&SUBSCRIBERS));
    dkim2.revision = Some(revision.clone());
    let error = signed(&mut message, dkim2.clone()).unwrap_err();
    assert_eq!(error.code(), "signature.custody_broken");

    let mut handover = Dkim2Signing::new("lists.test".into(), vec![vec![signer().0]]);
    handover.next_domain = Some("mail.test".into());
    handover.revision = Some(revision);
    signed(&mut message, handover).unwrap();
    dkim2.revision = None;
    signed(&mut message, dkim2).unwrap();
    assert_eq!(
        state(&message, "<news-bounces@mail.test>", &SUBSCRIBERS),
        (Dkim2State::Pass, Dkim2Reason::Verified)
    );
}

/// The guide's tables: what a check gives for a message as it arrived, and why signing stops.
#[test]
fn run_046_the_guide_to_a_changed_message_that_stops() {
    let mut altered = arrived(&[], "Hello\r\n");
    altered.body = b"Bye\r\n".into();
    let mut incomplete = arrived(&[], "Hello\r\n");
    incomplete.fields.remove(0);
    let messages = [
        (altered, Dkim2State::Fail, "signature.revision_mismatch"),
        (
            incomplete,
            Dkim2State::Permerror,
            "signature.dkim2_fields_invalid",
        ),
    ];
    for (mut message, expected, code) in messages {
        let (state, _) = state(&message, "<a@void.test>", &["<news@lists.test>"]);
        assert_eq!(state, expected);
        let mut dkim2 = outgoing("lists.test", signer().0, octets(&SUBSCRIBERS));
        dkim2.revision = Some(edit(&mut message));
        assert_eq!(signed(&mut message, dkim2).unwrap_err().code(), code);
    }

    // A change that the revision leaves out.
    let mut message = arrived(&[], "Hello\r\n");
    let mut revision = edit(&mut message);
    revision.header_fields.pop();
    let mut dkim2 = outgoing("lists.test", signer().0, octets(&SUBSCRIBERS));
    dkim2.revision = Some(revision);
    let error = signed(&mut message, dkim2).unwrap_err();
    assert_eq!(error, SignatureError::RevisionMismatch);
}

/// The guide's way to sign a message without DKIM2 fields: the first signature has no `exploded`
/// flag, and its Message-Instance describes the list's changes (draft-12 §12.1, §12.5).
#[test]
fn run_047_the_guide_to_a_changed_message_without_dkim2_fields() {
    let mut message = arrived(&[("Subject", " Hi")], "Hello\r\n");
    message.fields.drain(..2);
    let (arrival, _) = state(&message, "<a@void.test>", &["<news@lists.test>"]);
    assert_eq!(arrival, Dkim2State::None);
    let mut dkim2 = outgoing("lists.test", signer().0, octets(&SUBSCRIBERS));
    dkim2.revision = Some(edit(&mut message));
    let error = signed(&mut message, dkim2.clone()).unwrap_err();
    assert_eq!(error, SignatureError::ExplodedFirstSignature);
    dkim2.flags.exploded = false;
    signed(&mut message, dkim2).unwrap();
    let sent = state(&message, "<news-bounces@lists.test>", &SUBSCRIBERS);
    assert_eq!(sent, (Dkim2State::Pass, Dkim2Reason::Verified));
}

/// The guide's rule for the address in the From field: it belongs to the signing domain
/// (draft-12 §11, §12.4).
#[test]
fn run_048_the_guide_to_a_changed_from_field_of_another_domain() {
    let mut message = arrived(&[], "Hello\r\n");
    let revision = edit(&mut message);
    for (name, value) in &mut message.fields {
        if name == "From" {
            *value = b" News <news@other.test>".into();
        }
    }
    let mut dkim2 = outgoing("lists.test", signer().0, octets(&SUBSCRIBERS));
    dkim2.revision = Some(revision);
    let error = signed(&mut message, dkim2).unwrap_err();
    assert_eq!(error.code(), "signature.from_not_authentic");
}

/// The guide's note on a body that can't be described: a check gives such a message LOCALPASS and
/// names the list (draft-12 §11.2, §14.1, ADR 0120).
#[test]
fn run_049_the_guide_to_a_null_body_recipe() {
    let mut message = arrived(&[], "Hello\r\n");
    let mut revision = edit(&mut message);
    revision.body = Some(BodyRevision::NullRecipe);
    let mut dkim2 = outgoing("lists.test", signer().0, octets(&SUBSCRIBERS));
    dkim2.revision = Some(revision);
    signed(&mut message, dkim2).unwrap();
    let result = checked(&message, "<news-bounces@lists.test>", &SUBSCRIBERS);
    assert_eq!(result.state, Dkim2State::Localpass);
    let [recipe] = result.null_recipes.as_slice() else {
        panic!("{:?}", result.null_recipes);
    };
    assert_eq!((recipe.instance, recipe.signature), (2, 2));
    assert_eq!(recipe.domain.lookup.as_deref(), Some("lists.test"));
}

/// DK2-014, ADR 0126, draft-12 §12.1: the guide compares a message as it arrived with the one that
/// goes out, and a copy of another message stops the signing.
#[test]
fn run_050_the_guide_to_a_comparison() {
    let mut links = arrived(
        &[],
        "Hello\r\nhttp://a.test\r\n\r\nhttp://b.test\r\nBye\r\n",
    );
    let original = raw(&links);
    edit(&mut links);
    let body = String::from_utf8(links.body).unwrap();
    links.body = body.replace("http:", "https:").into();
    let mut edited = vec![(original, links)];
    for mut message in arrivals() {
        let original = raw(&message);
        edit(&mut message);
        edited.push((original, message));
    }
    for (original, mut message) in edited {
        let mut dkim2 = outgoing("lists.test", signer().0, octets(&SUBSCRIBERS));
        let other = raw(&arrived(&[], "Other\r\n"));
        dkim2.revision = Some(describe(&other, &message).unwrap());
        let error = signed(&mut message, dkim2.clone()).unwrap_err();
        assert_eq!(error, SignatureError::RevisionMismatch);
        dkim2.revision = Some(describe(&original, &message).unwrap());
        signed(&mut message, dkim2).unwrap();
        for subscriber in SUBSCRIBERS {
            let sent = state(&message, "<news-bounces@lists.test>", &[subscriber]);
            assert_eq!(sent, (Dkim2State::Pass, Dkim2Reason::Verified));
        }
    }
}
