//! The trace steps of DKIM2 signing: `dkim2.sign` at `[7]`, and the places of the steps below it
//! (TRC-002, ADR 0118,
//! [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-signing)).

use super::codes::{Dkim2Code, count, keyword, step};
use crate::SignatureError;
use crate::trace::recorder::Recorder;

/// The trace slot of DKIM2 signing.
const SLOT: u64 = 7;

/// `dkim2.fields` of the message to sign, `dkim2.custody` and `dkim2.from` with the new signature, and
/// `dkim2.instance` of the highest Message-Instance of the message
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-signing-tree)).
pub(crate) const FIELDS: [u64; 2] = [SLOT, 1];
pub(crate) const CUSTODY: [u64; 2] = [SLOT, 2];
pub(crate) const FROM: [u64; 2] = [SLOT, 3];
pub(crate) const INSTANCE: [u64; 2] = [SLOT, 4];

/// Records `dkim2.sign` for DKIM2 signing with `signers` signers, which `stopped` stopped if it
/// is given. It names the limit of an error that comes from one.
pub(crate) fn record_sign(
    recorder: &mut Recorder,
    signers: usize,
    stopped: Option<&SignatureError>,
) {
    if !recorder.records() {
        return;
    }
    let mut params = vec![("signers", count(signers))];
    let outcome = match stopped {
        None => "written",
        Some(error) => {
            params.push(("error", keyword(error.code())));
            match error {
                SignatureError::HeaderLimit(limit) => params.push(("limit", keyword(limit.name()))),
                SignatureError::Limit(limit) => params.push(("limit", keyword(limit.name()))),
                SignatureError::SignerFailed { .. }
                | SignatureError::WrongSize { .. }
                | SignatureError::NotVerified { .. }
                | SignatureError::FromCount { .. }
                | SignatureError::FirstLineFolded
                | SignatureError::ExplodedFirstSignature
                | SignatureError::RevisionMismatch
                | SignatureError::Dkim2FieldsInvalid { .. }
                | SignatureError::CustodyBroken { .. }
                | SignatureError::FromNotAuthentic { .. } => {}
            }
            "stopped"
        }
    };
    let (code, cites) = (&Dkim2Code::Sign, ["draft-ietf-dkim-dkim2-spec-09 §12"]);
    let sign = step(&[SLOT], code, Some(outcome), &params, &cites, true);
    recorder.record(&sign);
}

#[cfg(test)]
mod tests {
    use crate::dkim2::field_steps::tests::{Events, at, has, holds};
    use crate::dkim2::fields::set::tests::{instance, null_instance, section, signature};
    use crate::dkim2::from_check::tests::{PAST, two_versions};
    use crate::sign::dkim2_signing::{
        BodyRevision, Dkim2Signer, Dkim2Signing, EarlierLines, FieldRevision, Revision,
    };
    use crate::trace::{event_position, split_records};
    use crate::{
        Algorithm, Level, Limits, Signature, SignerFailure, SignerStatement, Signing,
        SigningOptions, SigningOutcome, VerificationTime,
    };

    /// What a test signer answers.
    type Answer = Result<Signature, SignerFailure>;

    /// The From field of a message to sign.
    const FROM: &str = "From: a@void.test\r\n";

    /// DKIM2 signing for `domain` with one Ed25519 signer and an envelope from `mail_from` to
    /// `rcpt_to`.
    fn signing(domain: &str, mail_from: &str, rcpt_to: &str) -> Dkim2Signing {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let signer = Dkim2Signer::new(b"sel".to_vec(), statement);
        let mut signing = Dkim2Signing::new(domain.to_owned(), vec![vec![signer]]);
        signing.mail_from = Some(mail_from.as_bytes().to_vec());
        signing.rcpt_to = vec![rcpt_to.as_bytes().to_vec()];
        signing
    }

    /// A signature of 64 octets, the size that an Ed25519 key gives.
    fn answered() -> Answer {
        Ok(Signature { bytes: vec![0; 64] })
    }

    /// The outcome of DKIM2 signing with `signing` under `limits` of the message with the header
    /// section `raw` and no body, and its steps at `level`. Its signer gives `answer`.
    fn signed(
        signing: Dkim2Signing,
        raw: &str,
        (limits, level): (&Limits, Level),
        answer: &Answer,
    ) -> (SigningOutcome, Events) {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = SigningOptions::new(time);
        options.dkim2 = Some(signing);
        options.limits = limits.clone();
        options.trace_level = level;
        let mut signing = Signing::new(options).unwrap();
        let message = [raw, "\r\n"].concat();
        signing.whole_message(message.as_bytes()).unwrap();
        for request in signing.take_requests() {
            signing.answer(request.id, answer.clone()).unwrap();
        }
        let mut buffer = vec![0_u8; 1 << 16];
        let read = signing.read_trace(&mut buffer).unwrap();
        assert!(read.complete);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..read.written]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        let outcome = signing.take_results().unwrap().dkim2.unwrap();
        (outcome, events)
    }

    /// The header section `raw` with the fields on top that `outcome` holds.
    fn with_fields(outcome: &SigningOutcome, raw: &str) -> String {
        let SigningOutcome::Written(fields) = outcome else {
            panic!("DKIM2 signing stopped: {outcome:?}");
        };
        let mut section = String::new();
        for field in fields {
            let value = String::from_utf8(field.value().to_vec()).unwrap();
            section.push_str(&format!("{}:{value}\r\n", field.name()));
        }
        section.push_str(raw);
        section
    }

    /// DKIM2 signing for `lists.test`, which got the message of `first`.
    fn later() -> Dkim2Signing {
        signing("lists.test", "<b@lists.test>", "<c@next.test>")
    }

    /// The header section of a message that DKIM2 signing for `void.test` signed for
    /// `<list@lists.test>`.
    fn first() -> String {
        let signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let mode = (&Limits::default(), Level::Off);
        let (outcome, _) = signed(signing, FROM, mode, &answered());
        with_fields(&outcome, FROM)
    }

    /// STEP-269, TRC-002, DK2-003, draft-09 §12, §14.2: a first signature, and a later one with
    /// the steps of the fields that the message has.
    #[test]
    fn step_269_dkim2_signing() {
        let mut signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let mut group = Vec::new();
        for selector in ["two", "three"] {
            let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
            group.push(Dkim2Signer::new(selector.into(), statement));
        }
        signing.groups.push(group);
        let limits = Limits::default();
        let (full, summary) = ((&limits, Level::Full), (&limits, Level::Summary));
        let (outcome, events) = signed(signing, FROM, full, &answered());
        has(&events, &[7], ("dkim2.sign", "written"), r#"{"signers":3}"#);
        assert!(at(&events, &[7, 1]).is_none());
        let raw = with_fields(&outcome, FROM);
        let (outcome, events) = signed(later(), &raw, full, &answered());
        assert!(matches!(outcome, SigningOutcome::Written(_)));
        has(&events, &[7, 1], ("dkim2.fields", "valid"), "{}");
        let signature = r#""kind":"signature","number":"1""#;
        holds(&events, &[7, 1, 1], &[signature], &[]);
        let instance = r#""kind":"message_instance","number":"1""#;
        holds(&events, &[7, 1, 2], &[instance], &[]);
        assert!(at(&events, &[7, 1, 2, 1]).is_some());
        let (_, events) = signed(later(), &raw, summary, &answered());
        assert!(at(&events, &[7]).is_some());
        assert!(at(&events, &[7, 1]).is_none());
    }

    /// STEP-270, DK2-015, draft-09 §14.2: fields that break a rule stop signing, and an earlier
    /// null body recipe breaks none.
    #[test]
    fn step_270_the_fields_of_the_message() {
        let limits = Limits::default();
        let signing = signing("void.test", "<a@void.test>", "<c@next.test>");
        let raw = section(&[signature("2", "1"), instance("1")]);
        let summary = (&limits, Level::Summary);
        let (_, events) = signed(signing.clone(), &raw, summary, &answered());
        let error = r#"{"signers":1,"error":"signature.dkim2_fields_invalid"}"#;
        has(&events, &[7], ("dkim2.sign", "stopped"), error);
        let rule = r#""params":{"rule":"signature_missing","number":"1","draft_text""#;
        holds(&events, &[7, 1], &["dkim2.fields", "permerror", rule], &[]);
        let signatures = [signature("2", "2"), signature("1", "1")];
        let raw = section(&[signatures.concat(), null_instance("2"), instance("1")]);
        let (_, events) = signed(signing, &raw, (&limits, Level::Full), &answered());
        has(&events, &[7, 1], ("dkim2.fields", "valid"), "{}");
    }

    /// STEP-271, SAF-002, DK2-016, SEC-002: `dkim2.sign` names the limit of an error that has one,
    /// and leaves out the description of the signer.
    #[test]
    fn step_271_the_limit_of_an_error() {
        let first_signature = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let failure = Err(SignerFailure {
            description: "HSM offline".to_owned(),
        });
        let one_field = Limits {
            header_field_count: 1,
            ..Limits::default()
        };
        let one_signature = Limits {
            dkim2_signature_count: 1,
            ..Limits::default()
        };
        let two = [FROM, "Subject: Hi\r\n"].concat();
        for (signing, raw, limits, answer, expected) in [
            (
                first_signature.clone(),
                two,
                one_field,
                answered(),
                r#""signature.header_limit","limit":"header_field_count""#,
            ),
            (
                later(),
                first(),
                one_signature,
                answered(),
                r#""signature.limit","limit":"dkim2_signature_count""#,
            ),
            (
                first_signature,
                FROM.to_owned(),
                Limits::default(),
                failure,
                r#""signature.signer_failed""#,
            ),
        ] {
            let mode = (&limits, Level::Full);
            let (_, events) = signed(signing, &raw, mode, &answer);
            let expected = format!(r#"{{"signers":1,"error":{expected}}}"#);
            has(&events, &[7], ("dkim2.sign", "stopped"), &expected);
            for (_, event) in &events {
                assert!(!event.contains("HSM offline"), "{event}");
            }
        }
    }

    /// STEP-272, TRC-002, DK2-015, draft-09 §7.1, §14.4: the chain of custody of a first and of a
    /// later signature, and one that the new signature breaks.
    #[test]
    fn step_272_the_chain_of_custody() {
        let limits = Limits::default();
        let signing_first = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let (_, events) = signed(signing_first, FROM, (&limits, Level::Full), &answered());
        has(&events, &[7, 2], ("dkim2.custody", "holds"), "{}");
        let domains = r#"{"number":"1","mail_from":{"text":"<a@void.test>","from":["caller"]},"domain":{"text":"void.test","from":["caller"]}}"#;
        has(
            &events,
            &[7, 2, 2],
            ("dkim2.domain_match", "matched"),
            domains,
        );
        for position in [&[7, 2, 1][..], &[7, 2, 3]] {
            assert!(at(&events, position).is_none(), "{position:?}");
        }
        let raw = first();
        let (_, events) = signed(later(), &raw, (&limits, Level::Full), &answered());
        has(&events, &[7, 2], ("dkim2.custody", "holds"), "{}");
        let (one, two) = (r#""number":"1""#, r#""number":"2""#);
        holds(&events, &[7, 2, 2], &[one, "sender"], &["caller"]);
        holds(&events, &[7, 2, 3], &[two, "caller"], &["sender"]);
        let link = r#"{"number":"2","below":"1","compared":"mail_from"}"#;
        has(&events, &[7, 2, 4], ("dkim2.link", "matched"), link);
        let other = signing("other.test", "<a@other.test>", "<c@next.test>");
        let (_, events) = signed(other, &raw, (&limits, Level::Summary), &answered());
        let error = r#"{"signers":1,"error":"signature.custody_broken"}"#;
        has(&events, &[7], ("dkim2.sign", "stopped"), error);
        has(
            &events,
            &[7, 2],
            ("dkim2.custody", "fail"),
            r#"{"check":4}"#,
        );
        let text = "FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1";
        holds(&events, &[7, 2, 4], &["dkim2.link", text], &[]);
        assert!(at(&events, &[7, 2, 3]).is_none());
    }

    /// STEP-273, TRC-002, DK2-015, draft-09 §11, §12.4, ADR 0110: the From fields that the new
    /// signature covers, and a `d=` below the From domain.
    #[test]
    fn step_273_the_from_check() {
        let limits = Limits::default();
        let mode = (&limits, Level::Full);
        let (from, version) = ("dkim2.from", "dkim2.from_version");
        for (domain, outcomes, matched) in [
            (
                "void.test",
                ("passed", "authentic"),
                r#""match":"from_domain","removed":0"#,
            ),
            (
                "mail.void.test",
                ("undecided", "undecided"),
                r#""match":"subdomain","removed":1"#,
            ),
        ] {
            let signing = signing(domain, &format!("<a@{domain}>"), "<list@lists.test>");
            let (outcome, events) = signed(signing, FROM, mode, &answered());
            assert!(matches!(outcome, SigningOutcome::Written(_)));
            has(&events, &[7, 3], (from, outcomes.0), "{}");
            let sender = r#"{"text":"void.test","from":["sender"]}"#;
            let params = format!(
                r#"{{"number":"1","signing_domain":{{"text":"{domain}","from":["caller"]}},"domain":{sender},{matched}}}"#
            );
            has(&events, &[7, 3, 1], (version, outcomes.1), &params);
        }
        let raw = first();
        let (_, events) = signed(later(), &raw, mode, &answered());
        assert!(at(&events, &[7, 3]).is_none());
        let mut revised = later();
        revised.revision = Some(Revision {
            body: Some(BodyRevision::NullRecipe),
            ..Revision::default()
        });
        let (outcome, events) = signed(revised, &raw, mode, &answered());
        assert!(matches!(outcome, SigningOutcome::Written(_)));
        has(&events, &[7, 3], (from, "passed"), "{}");
        assert!(at(&events, &[7, 3, 1]).is_none());
        has(&events, &[7, 3, 2], (version, "unchanged"), "{}");
    }

    /// STEP-274, TRC-004, DK2-015, draft-09 §5.1, §14.2, §14.8, ADR 0096: a From domain that `d=`
    /// doesn't match, and a header recipe past the end.
    #[test]
    fn step_274_a_from_check_that_stops_signing() {
        let limits = Limits::default();
        let mode = (&limits, Level::Summary);
        let other = signing("other.test", "<a@other.test>", "<list@lists.test>");
        let (_, events) = signed(other, FROM, mode, &answered());
        let error = r#"{"signers":1,"error":"signature.from_not_authentic"}"#;
        has(&events, &[7], ("dkim2.sign", "stopped"), error);
        has(&events, &[7, 3], ("dkim2.from", "fail"), r#"{"version":1}"#);
        let text = "FAIL: DKIM2-Signature i=1 matching From is not authentic";
        let problem = r#""problem":"no_match""#;
        let parts = ["dkim2.from_version", problem, "void.test", text];
        holds(&events, &[7, 3, 1], &parts, &[]);
        let raw = two_versions("void.test", PAST, ("void.test", "mail.void.test"));
        let third = signing("void.test", "<b@void.test>", "<c@next.test>");
        for level in [Level::Summary, Level::Full] {
            let (_, events) = signed(third.clone(), &raw, (&limits, level), &answered());
            let error = r#"{"signers":1,"error":"signature.dkim2_fields_invalid"}"#;
            has(&events, &[7], ("dkim2.sign", "stopped"), error);
            let text = r#"PERMERROR: Message-Instance m=2 recipe {\"c\":[2,2]} is invalid"#;
            holds(&events, &[7, 3], &["dkim2.from", "permerror", text], &[]);
            for version in 1..=2 {
                assert!(at(&events, &[7, 3, version]).is_none(), "{version}");
            }
        }
    }

    /// The message of [`first`] with the Subject `Old` and the body `Hi`, CRLF, CRLF.
    fn first_with_body() -> String {
        let raw = format!("{FROM}Subject: Old\r\n\r\nHi\r\n");
        let signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let mode = (&Limits::default(), Level::Off);
        let (outcome, _) = signed(signing, &raw, mode, &answered());
        with_fields(&outcome, &raw)
    }

    /// DKIM2 signing as [`later`] with a revision that describes the body as `body`.
    fn revised(body: BodyRevision) -> Dkim2Signing {
        let mut signing = later();
        signing.revision = Some(Revision {
            body: Some(body),
            ..Revision::default()
        });
        signing
    }

    /// STEP-275, TRC-002, TRC-010, DK2-014, draft-09 §12.1, §14.7: the hashes of the highest
    /// Message-Instance, with the body and below a null body recipe.
    #[test]
    fn step_275_the_highest_message_instance() {
        let limits = Limits::default();
        let mode = (&limits, Level::Full);
        let first_signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let (_, events) = signed(first_signing, FROM, mode, &answered());
        assert!(at(&events, &[7, 4]).is_none());
        let raw = first_with_body();
        let (_, events) = signed(later(), &raw, mode, &answered());
        let number = r#"{"number":"1"}"#;
        has(&events, &[7, 4], ("dkim2.instance", "passed"), number);
        holds(&events, &[7, 4, 1], &["dkim2.header_hash"], &[]);
        let octets = r#""octets":4}"#;
        holds(&events, &[7, 4, 2], &["dkim2.body_hash", octets], &[]);
        holds(&events, &[7, 4, 2, 2], &["body.empty_lines"], &[]);
        let set = r#""outcome":"passed""#;
        let both = r#""header":"match","body":"match""#;
        holds(&events, &[7, 4, 3], &["dkim2.hash_set", set, both], &[]);
        let (_, events) = signed(later(), &raw, (&limits, Level::Summary), &answered());
        assert!(at(&events, &[7, 4]).is_none());
        let mut null = revised(BodyRevision::NullRecipe);
        let subject = FieldRevision {
            name: "Subject".to_owned(),
            earlier_values: vec![b" Old".to_vec()],
        };
        null.revision.as_mut().unwrap().header_fields.push(subject);
        let changed = raw.replace("Subject: Old", "Subject: New");
        let (_, events) = signed(null, &changed, mode, &answered());
        has(&events, &[7, 4], ("dkim2.instance", "passed"), number);
        assert!(at(&events, &[7, 4, 2]).is_none());
        let taken = r#""source":"header","line":3,"field":{"text":"from:a@void.test\r\n","from":["sender"]}"#;
        holds(&events, &[7, 4, 1, 1], &[taken], &[]);
        let taken = r#""source":"recipe","field":{"text":"subject:Old\r\n","from":["caller"]}"#;
        holds(&events, &[7, 4, 1, 2], &[taken], &[]);
        let header = r#""header":"match""#;
        let parts = ["dkim2.hash_set", set, header];
        holds(&events, &[7, 4, 3], &parts, &[r#""body""#]);
        let copied = EarlierLines::Unchanged { first: 1, last: 2 };
        let copied = revised(BodyRevision::Earlier(vec![copied]));
        let (outcome, events) = signed(copied, &raw, mode, &answered());
        holds(&events, &[7, 4, 2], &["dkim2.body_hash", octets], &[]);
        assert!(at(&events, &[7, 4, 2, 2]).is_none());
        let raw = with_fields(&outcome, &raw);
        let third = signing("next.test", "<d@next.test>", "<e@other.test>");
        let (_, events) = signed(third, &raw, mode, &answered());
        let number = r#"{"number":"2"}"#;
        has(&events, &[7, 4], ("dkim2.instance", "passed"), number);
        assert!(at(&events, &[7, 4, 3]).is_some());
        assert!(at(&events, &[7, 4, 4]).is_none());
    }

    /// STEP-276, TRC-004, DK2-014, draft-09 §12.1, §14.7, ADR 0088, ADR 0096: hashes that differ,
    /// a version that the revision can't rebuild, and a hash that assaytrum doesn't know.
    #[test]
    fn step_276_a_message_instance_that_does_not_match() {
        let limits = Limits::default();
        let summary = (&limits, Level::Summary);
        let raw = first_with_body();
        let mismatch = r#"{"signers":1,"error":"signature.revision_mismatch"}"#;
        let null = revised(BodyRevision::NullRecipe);
        for (signing, new, hash, other, name) in [
            (later(), "Old\r\n\r\nHo\r\n", 2, 1, "body"),
            (null, "New\r\n\r\nHi\r\n", 1, 2, "header"),
        ] {
            let changed = raw.replace("Old\r\n\r\nHi\r\n", new);
            let (_, events) = signed(signing, &changed, summary, &answered());
            has(&events, &[7], ("dkim2.sign", "stopped"), mismatch);
            let text = format!("FAIL: Message-Instance m=1 {name} hash sha256 mismatch");
            let params = format!(
                r#"{{"number":"1","set":3,"draft_text":{{"text":"{text}","from":["sender"]}}}}"#
            );
            has(&events, &[7, 4], ("dkim2.instance", "fail"), &params);
            for position in [&[7, 4, hash][..], &[7, 4, 3]] {
                assert!(at(&events, position).is_some(), "{name} {position:?}");
            }
            assert!(at(&events, &[7, 4, other]).is_none(), "{name}");
        }
        let full = (&limits, Level::Full);
        let past = EarlierLines::Unchanged { first: 1, last: 3 };
        let past = revised(BodyRevision::Earlier(vec![past]));
        let (_, events) = signed(past, &raw, full, &answered());
        has(&events, &[7], ("dkim2.sign", "stopped"), mismatch);
        let number = r#"{"number":"1"}"#;
        has(&events, &[7, 4], ("dkim2.instance", "skipped"), number);
        assert!(at(&events, &[7, 4, 1]).is_none());
        let unknown = instance("1").replace("sha256:", "sha3:");
        let raw = section(&[signature("1", "1"), unknown]);
        let signing = signing("void.test", "<a@void.test>", "<c@next.test>");
        let (outcome, events) = signed(signing, &raw, full, &answered());
        assert!(matches!(outcome, SigningOutcome::Written(_)));
        let text = "PERMERROR: Message-Instance m=1 algorithm sha3 unknown";
        holds(
            &events,
            &[7, 4],
            &["dkim2.instance", "permerror", text],
            &[],
        );
    }
}
