//! The kinds of signing that a signing runs, fixed when it is created (INV-016,
//! [ADR 0101](https://github.com/photom/assaytrum/blob/main/docs/adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md)).

use super::requests::Requests;
use super::validation::Checked;
use crate::dkim::sign_steps::record_signing;
use crate::dkim::signing::{Signing, first_error};
#[cfg(feature = "unstable-dkim2")]
use crate::dkim2;
use crate::header::input::HeaderInput;
use crate::trace::recorder::Recorder;
use crate::{FieldForm, SigningKind, SigningOptions, SigningOutcome};

/// DKIM signing and DKIM2 signing. `new` alone decides which fields hold a
/// signing, and `None` means the signing caller didn't ask for that kind.
#[derive(Debug)]
pub(super) struct Signings {
    /// DKIM signing, when [`SigningOptions::dkim`] isn't empty.
    dkim: Option<Signing>,
    /// DKIM2 signing, when [`SigningOptions::dkim2`] is `Some`.
    #[cfg(feature = "unstable-dkim2")]
    dkim2: Option<dkim2::signing::Signing>,
}

impl Signings {
    /// The kinds of signing that the options ask for, with `checked`, what `Signing::new`
    /// checked for each, keeping `place_count` places of each kind of body change for the trace
    /// when it is given.
    pub(super) fn new(checked: Checked, place_count: Option<usize>) -> Signings {
        let dkim = match checked.dkim.is_empty() {
            true => None,
            false => Some(Signing::new(checked.dkim, place_count)),
        };
        #[cfg(feature = "unstable-dkim2")]
        let dkim2 = match checked.dkim2 {
            Some(checked) => Some(dkim2::signing::Signing::new(checked, place_count)),
            None => None,
        };
        Signings {
            dkim,
            #[cfg(feature = "unstable-dkim2")]
            dkim2,
        }
    }

    /// Ends the header section `header` for each kind of signing, with the entries of
    /// `options`, and records the steps of the checks that DKIM2 signing makes on it in
    /// `recorder`.
    pub(super) fn header(
        &mut self,
        header: &HeaderInput,
        options: &SigningOptions,
        #[cfg_attr(
            not(feature = "unstable-dkim2"),
            expect(unused_variables, reason = "only DKIM2 signing records steps here")
        )]
        recorder: &mut Recorder,
    ) {
        if let Some(dkim) = &mut self.dkim {
            let split = (header.raw(), header.section());
            dkim.end_header(split, header.limit(), &options.dkim);
        }
        #[cfg(feature = "unstable-dkim2")]
        if let Some(dkim2) = &mut self.dkim2 {
            let split = (header.raw(), header.section());
            dkim2.end_header(split, header.limit(), &options.limits, recorder);
        }
    }

    /// Passes the next chunk of the body to each kind of signing.
    pub(super) fn body(&mut self, chunk: &[u8]) {
        if let Some(dkim) = &mut self.dkim {
            dkim.body(chunk);
        }
        #[cfg(feature = "unstable-dkim2")]
        if let Some(dkim2) = &mut self.dkim2 {
            dkim2.body(chunk);
        }
    }

    /// Ends the body of each kind of signing.
    pub(super) fn end_body(&mut self) {
        if let Some(dkim) = &mut self.dkim {
            dkim.end_body();
        }
    }

    /// Ends the message `header` for each kind of signing, adds the
    /// signatures it asks for to `requests`, in the order of the entries of
    /// `options`, and records the steps of the hashes in `recorder`.
    pub(super) fn end_message(
        &mut self,
        header: &HeaderInput,
        options: &SigningOptions,
        (requests, recorder): (&mut Requests, &mut Recorder),
    ) {
        if let Some(dkim) = &mut self.dkim {
            let split = (header.raw(), header.section());
            let asks = dkim.end_message(split, recorder);
            // DKIM signing asks once for each entry, in order, or not at all.
            for (ask, entry) in asks.into_iter().zip(&options.dkim) {
                let names = (ask.domain, ask.selector);
                let data = ask.data.to_vec();
                requests.add(SigningKind::Dkim, entry.statement.clone(), names, data);
            }
        }
        #[cfg(feature = "unstable-dkim2")]
        if let (Some(dkim2), Some(asked)) = (&mut self.dkim2, &options.dkim2) {
            let section = (header.raw(), header.section().lines());
            let asks = dkim2.end_message(section, &options.limits, recorder);
            // DKIM2 signing asks each signer once, in the order of `s=`, or not at all.
            for (ask, signer) in asks.into_iter().zip(asked.groups.iter().flatten()) {
                let names = (ask.domain, ask.selector);
                requests.add(
                    SigningKind::Dkim2,
                    signer.statement.clone(),
                    names,
                    ask.data,
                );
            }
        }
    }

    /// The outcome of DKIM signing, when the signing caller asked for it, with
    /// the answers of its requests in `requests` and its fields in the form
    /// `form` (DKS-005, STR-009). It records `dkim.sign` and each signature in
    /// `recorder` (TRC-002).
    pub(super) fn dkim_outcome(
        &self,
        requests: &Requests,
        form: FieldForm,
        recorder: &mut Recorder,
    ) -> Option<SigningOutcome> {
        let dkim = self.dkim.as_ref()?;
        let answers = requests.answers(SigningKind::Dkim);
        let entries = dkim.entries(&answers, form);
        record_signing(recorder, dkim.tags(), &entries);
        match first_error(entries) {
            Ok(fields) => Some(SigningOutcome::Written(fields)),
            Err(error) => Some(SigningOutcome::Stopped(error)),
        }
    }

    /// The outcome of DKIM2 signing, when the signing caller asked for it, with the answers of its
    /// requests in `requests` and its fields in the form `form` (DK2-003, STR-009). It records
    /// `dkim2.sign` in `recorder` (TRC-002).
    #[cfg(feature = "unstable-dkim2")]
    pub(super) fn dkim2_outcome(
        &self,
        requests: &Requests,
        form: FieldForm,
        recorder: &mut Recorder,
    ) -> Option<SigningOutcome> {
        let dkim2 = self.dkim2.as_ref()?;
        let answers = requests.answers(SigningKind::Dkim2);
        match dkim2.outcome(&answers, form, recorder) {
            Ok(fields) => Some(SigningOutcome::Written(fields)),
            Err(error) => Some(SigningOutcome::Stopped(error)),
        }
    }

    /// DKIM signing, when the signing caller asked for it.
    #[cfg(test)]
    pub(super) fn dkim(&self) -> Option<&Signing> {
        self.dkim.as_ref()
    }

    /// DKIM2 signing, when the signing caller asked for it.
    #[cfg(all(test, feature = "unstable-dkim2"))]
    pub(super) fn dkim2(&self) -> Option<&dkim2::signing::Signing> {
        self.dkim2.as_ref()
    }
}

#[cfg(test)]
#[cfg(feature = "unstable-dkim2")]
mod tests {
    use crate::base64::encode;
    use crate::crypto::ed25519::tests::hex;
    use crate::crypto::rsa::secret::tests::{Counter, signer as rsa_signer};
    use crate::crypto::rsa::tests::key;
    use crate::crypto::{ed25519, mldsa, nistp384, sha384};
    use crate::dkim::signing::Header;
    use crate::dkim2;
    use crate::dkim2::custody::tests::{envelope, header};
    use crate::dkim2::fields::set::tests::{instance, limited, null_instance, section, signature};
    use crate::dkim2::fields::set::{INSTANCE, SIGNATURE, read};
    use crate::dkim2::from_check::tests::{PAST, two_versions};
    use crate::dkim2::key::Algorithm as Dkim2Algorithm;
    use crate::dkim2::recipe_writing::{described, json};
    use crate::dkim2::signing::fields::{
        InstanceTags, Numbers, SignatureSet, write_instance, write_signature,
    };
    use crate::dkim2::signing::options::{
        BodyRevision, Dkim2Signer, Dkim2Signing, EarlierLines, FieldRevision, Revision,
    };
    use crate::dkim2::signing::{Plan, State};
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{
        Algorithm, DkimSigning, FieldForm, HeaderFieldOut, HeaderLimit, LeadingSpace, Level, Limit,
        Limits, LineBreak, Signature, SignatureError, SignerFailure, SignerStatement, Signing,
        SigningKind, SigningOptions, SigningOutcome, SigningRequest, VerificationTime,
    };

    /// The fields that DKIM2 signing writes, or the error that stops it.
    type Planned = Result<Plan, SignatureError>;

    /// DKIM2 signing for `domain` with the MAIL FROM `mail_from`.
    fn signing(domain: &str, mail_from: &str) -> Dkim2Signing {
        let mut signing = next(domain, "next.test");
        signing.next_domain = None;
        signing.mail_from = Some(mail_from.as_bytes().to_vec());
        signing.rcpt_to = vec![b"<c@next.test>".to_vec()];
        signing
    }

    /// DKIM2 signing for `domain` with the next domain `next`.
    fn next(domain: &str, next: &str) -> Dkim2Signing {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let signer = Dkim2Signer::new(b"sel".to_vec(), statement);
        let mut signing = Dkim2Signing::new(domain.to_owned(), vec![vec![signer]]);
        signing.next_domain = Some(next.to_owned());
        signing
    }

    /// A signing with `signing` for DKIM2 and one signature for DKIM, after the header section
    /// `raw` under `limits`.
    fn read_header(signing: Dkim2Signing, raw: &str, limits: &Limits) -> Signing {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = SigningOptions::new(time);
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let dkim = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement);
        options.dkim.push(dkim);
        options.dkim2 = Some(signing);
        options.limits = limits.clone();
        let mut signing = Signing::new(options).unwrap();
        signing.header_section(raw.as_bytes()).unwrap();
        signing
    }

    /// What the header section `raw` gives DKIM2 signing with `signing` under `limits`. DKIM
    /// signing beside it goes on.
    fn ended(signing: Dkim2Signing, raw: &str, limits: &Limits) -> Planned {
        let signing = read_header(signing, raw, limits);
        let dkim = signing.signings.dkim().unwrap().header();
        assert!(matches!(dkim, Header::Named(..)));
        planned(&signing)
    }

    /// The plan that DKIM2 signing has in `signing`, or the error that stopped it.
    fn planned(signing: &Signing) -> Planned {
        match signing.signings.dkim2().unwrap().state() {
            State::Planned(plan, _) | State::Asked(plan, ..) => Ok(plan.clone()),
            State::Stopped(error) => Err(error.clone()),
            State::Open => panic!("the header section hasn't ended"),
        }
    }

    /// The plan of a signature `i=<sequence>; m=<instance>`, with a new Message-Instance when
    /// `adds_instance` says so.
    fn plan(sequence: u64, instance: u64, adds_instance: bool) -> Planned {
        Ok(Plan {
            numbers: Numbers { sequence, instance },
            adds_instance,
        })
    }

    /// A chain of custody that breaks with `text`.
    fn broken(text: &str) -> Planned {
        let text = text.to_owned();
        Err(SignatureError::CustodyBroken { text })
    }

    /// SIGN-026, SGN-004 and draft-12 §12.5: the `exploded` flag never stands on `i=1`.
    #[test]
    fn sign_026_exploded_on_the_first_signature_stops_signing() {
        let mut signing = signing("void.test", "<a@void.test>");
        signing.flags.exploded = true;
        let (limits, none) = (Limits::default(), section(&[]));
        let error = SignatureError::ExplodedFirstSignature;
        let stopped = Err(error.clone());
        assert_eq!(ended(signing.clone(), &none, &limits), stopped);
        let finished = message(signing.clone(), &none, &[]);
        assert_eq!(planned(&finished), stopped);
        assert_eq!(outcome(finished, vec![]), Err(error));
        let raw = section(&[signature("1", "1"), instance("1")]);
        assert_eq!(ended(signing, &raw, &limits), plan(2, 1, false));
    }

    /// SIGN-027 and SAF-002: a header section over `header_field_count` stops DKIM2 signing at its
    /// end, with that limit.
    #[test]
    fn sign_027_a_header_limit_stops_dkim2_signing() {
        let limits = Limits {
            header_field_count: 2,
            ..Limits::default()
        };
        let raw = section(&[signature("1", "1"), instance("1")]);
        let signing = read_header(signing("void.test", "<a@void.test>"), &raw, &limits);
        let error = SignatureError::HeaderLimit(HeaderLimit::HeaderFieldCount);
        assert_eq!(planned(&signing), Err(error));
    }

    /// SIGN-078, DK2-015 and draft-12 §12, §14.2: invalid DKIM2 fields stop DKIM2 signing, with
    /// the text that verification gives for them.
    #[test]
    fn sign_078_invalid_dkim2_fields_stop_signing() {
        let limits = Limits {
            dkim2_signature_count: 2,
            ..Limits::default()
        };
        let one = signature("1", "1");
        let hash = instance("1").replace("AAAA:BBBB", "AAAA");
        let signatures = [one.clone(), signature("2", "1"), signature("3", "1")].concat();
        let cases = [
            (
                vec![signature("3", "1"), one.clone(), instance("1")],
                "PERMERROR: DKIM2-Signature i=2 missing",
            ),
            (
                vec![one.clone(), hash],
                "PERMERROR: Message-Instance m=1 syntax error",
            ),
            (vec![one.clone()], "PERMERROR: Message-Instance m=1 missing"),
            (
                vec![one, instance("2"), instance("1")],
                "PERMERROR: Message-Instance m=2 is not signed",
            ),
            (
                vec![signatures, instance("1")],
                "PERMERROR: more than 2 DKIM2-Signature fields",
            ),
        ];
        for (fields, expected) in cases {
            let raw = section(&fields);
            let (bytes, lines) = (raw.as_bytes(), split(raw.as_bytes()));
            let invalid = read(bytes, &lines, &limits).unwrap_err();
            assert_eq!(invalid.text(bytes, &limits).as_deref(), Some(expected));
            let text = expected.to_owned();
            let stopped = Err(SignatureError::Dkim2FieldsInvalid { text });
            let signing = signing("void.test", "<a@void.test>");
            assert_eq!(ended(signing, &raw, &limits), stopped);
        }
    }

    /// SIGN-079, DK2-015 and draft-12 §5.2, §13: a null body recipe stops no signing.
    #[test]
    fn sign_079_signing_goes_on_above_a_null_body_recipe() {
        let signatures = [signature("2", "2"), signature("1", "1")];
        let raw = section(&[signatures.concat(), null_instance("2"), instance("1")]);
        let signing = signing("void.test", "<a@void.test>");
        let planned = ended(signing, &raw, &Limits::default());
        assert_eq!(planned, plan(3, 2, false));
    }

    /// SIGN-080, DK2-015 and draft-12 §7.1, §12.2: the new signature has to match `rt=` of the
    /// highest one.
    #[test]
    fn sign_080_the_new_signature_keeps_the_chain_of_custody() {
        let first = envelope("<a@void.test>", &["<list@lists.test>"]);
        let raw = header(&[("1", "void.test", first)]);
        let holds = plan(2, 1, false);
        let mail_from = "FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1";
        let domain = "FAIL: DKIM2-Signature i=2 d= does not match the rt= of i=1";
        let cases = [
            (signing("other.test", "<a@other.test>"), broken(mail_from)),
            (signing("other.test", "<>"), broken(domain)),
            (signing("lists.test", "<b@m.lists.test>"), holds.clone()),
            (signing("lists.test", "<>"), holds.clone()),
            (next("lists.test", "other.test"), holds),
        ];
        for (signing, expected) in cases {
            assert_eq!(ended(signing, &raw, &Limits::default()), expected);
        }
    }

    /// SIGN-081, DK2-015 and draft-12 §7.1, §12.3: `d=` is the domain of `nd=` below, and each
    /// link between earlier signatures holds.
    #[test]
    fn sign_081_every_link_of_the_chain_holds() {
        let first = envelope("<a@void.test>", &["<list@lists.test>"]);
        let one = ("1", "void.test", first);
        let two = ("2", "lists.test", "nd=other.test".to_owned());
        let raw = header(&[two, one.clone()]);
        let limits = Limits::default();
        let holds = ended(signing("other.test", "<a@other.test>"), &raw, &limits);
        assert_eq!(holds, plan(3, 1, false));
        let below = signing("m.other.test", "<a@m.other.test>");
        let text = "FAIL: DKIM2-Signature i=2 nd= does not match";
        assert_eq!(ended(below, &raw, &limits), broken(text));
        let two = envelope("<a@other.test>", &["<b@void.test>"]);
        let raw = header(&[("2", "other.test", two), one]);
        let text = "FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1";
        let above = signing("void.test", "<b@void.test>");
        assert_eq!(ended(above, &raw, &limits), broken(text));
    }

    /// The octets of the field `name` with `value`, as a verifier counts them: with the colon and
    /// the CRLF that ends the field.
    fn octets(name: &str, value: &[u8]) -> u32 {
        u32::try_from(name.len() + 1 + value.len() + 2).unwrap()
    }

    /// SIGN-087, DK2-016 and SAF-002: a new field at each limit of a verifier is written, and one
    /// over it stops signing with the limit.
    #[test]
    fn sign_087_a_new_field_over_a_limit_stops_signing() {
        // A recipe of two steps, `d` and `u`, in JSON that nests five deep.
        let mut revision = earlier("Subject", &"a".repeat(600)).unwrap();
        revision.header_fields[0].earlier_values.push(vec![0xff]);
        let recipes = json(&described(&revision, FieldForm::default()).unwrap());
        let tags = InstanceTags {
            number: 2,
            header_hash: &[0; 32],
            body_hash: &[0; 32],
            recipes: Some(&recipes),
        };
        let instance_octets = octets(INSTANCE, &write_instance(&tags, FieldForm::default()));
        let recipe_octets = u32::try_from(recipes.len()).unwrap();
        let raw = section(&[signature("1", "1"), instance("1")]);
        let mut revised = signing("void.test", "<a@void.test>");
        revised.revision = Some(revision);
        for (limit, fits) in [
            (Limit::RecipeStepCount, 2),
            (Limit::RecipeSize, recipe_octets),
            (Limit::RecipeDepth, 5),
            (Limit::HeaderFieldSize, instance_octets),
            (Limit::MessageInstanceCount, 2),
            (Limit::Dkim2SignatureCount, 2),
            (Limit::Dkim2SigSetCount, 2),
        ] {
            let stopped = Err(SignatureError::Limit(limit));
            for (value, expected) in [(fits, plan(2, 2, true)), (fits - 1, stopped)] {
                let limits = limited(limit, value);
                assert_eq!(ended(revised.clone(), &raw, &limits), expected, "{limit:?}");
            }
        }
    }

    /// SIGN-087, DK2-016 and draft-12 §10.6: a long `rt=` takes the DKIM2-Signature over
    /// `header_field_size`.
    #[test]
    fn sign_087_a_new_signature_over_the_field_size_stops_signing() {
        let raw = section(&[signature("1", "1"), instance("1")]);
        let mut signing = signing("void.test", "<a@void.test>");
        signing.rcpt_to = vec![b"<c@next.test>".to_vec(); 50];
        let read = read_header(signing.clone(), &raw, &Limits::default());
        let tags = &read.signings.dkim2().unwrap().checked().tags;
        let set = SignatureSet {
            selector: "sel",
            algorithm: Dkim2Algorithm::Ed25519Sha256,
            signature: vec![0; 64],
        };
        let numbers = Numbers {
            sequence: 2,
            instance: 1,
        };
        let value = write_signature(numbers, tags, &[vec![set]], FieldForm::default());
        let fits = octets(SIGNATURE, &value);
        let limit = Limit::HeaderFieldSize;
        let stopped = Err(SignatureError::Limit(limit));
        for (value, expected) in [(fits, plan(2, 1, false)), (fits - 1, stopped)] {
            let limits = limited(limit, value);
            assert_eq!(ended(signing.clone(), &raw, &limits), expected);
        }
    }

    /// SIGN-094, SGN-007, ADR 0129 and RFC 5322 §2.2.3: a first line that starts with a space or a
    /// tab would become part of the new field above it, so both kinds of signing stop. A header
    /// limit comes first.
    #[test]
    fn sign_094_a_folded_first_line_stops_signing() {
        let (all, mut one) = (Limits::default(), Limits::default());
        one.header_field_count = 1;
        let folded = SignatureError::FirstLineFolded;
        let limit = SignatureError::HeaderLimit(HeaderLimit::HeaderFieldCount);
        for (line, limits, error) in [
            (" folded", &all, &folded),
            (" ; x=1", &all, &folded),
            ("\tfolded", &all, &folded),
            (" ", &all, &folded),
            (" folded", &one, &limit),
        ] {
            let raw = format!("{line}\r\n{}", section(&[]));
            let signing = signing("void.test", "<a@void.test>");
            let mut signing = read_header(signing, &raw, limits);
            signing.end_of_message().unwrap();
            assert_eq!(signing.take_requests(), []);
            let results = signing.take_results().unwrap();
            let stopped = Some(SigningOutcome::Stopped(error.clone()));
            assert_eq!(results.dkim, stopped, "{raw:?}");
            assert_eq!(results.dkim2, stopped, "{raw:?}");
        }
    }

    /// SIGN-123, HDR-012, RFC 6376 §5.3 and draft-12 §17: the caution for a bare CR in the header
    /// section cites the rule of each kind of signing that runs.
    #[test]
    fn sign_123_a_bare_cr_cites_the_rule_of_each_kind_of_signing() {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let dkim = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement);
        for (dkim, cites) in [
            (
                vec![],
                r#"["RFC 5322 §2.2","RFC 5321 §2.3.8","draft-ietf-dkim-dkim2-spec-12 §17"]"#,
            ),
            (
                vec![dkim],
                r#"["RFC 5322 §2.2","RFC 5321 §2.3.8","RFC 6376 §5.3","draft-ietf-dkim-dkim2-spec-12 §17"]"#,
            ),
        ] {
            let time = VerificationTime::from_unix_seconds(0).unwrap();
            let mut options = SigningOptions::new(time);
            options.trace_level = Level::Full;
            options.dkim = dkim;
            options.dkim2 = Some(signing("void.test", "<a@void.test>"));
            let mut signing = Signing::new(options).unwrap();
            let raw = b"From: a@void.test\r\nSubject: a\rb\r\n";
            signing.header_section(raw).unwrap();
            let mut trace = vec![0; 16_384];
            let read = signing.read_trace(&mut trace).unwrap();
            let trace = String::from_utf8_lossy(&trace[..read.written]);
            let code = r#""code":"header.bare_cr_lf","params":{"cr":1,"lf":0,"#;
            let places = r#""places":[{"offset":29,"line":2}],"cut_short":false}"#;
            let caution = format!(r#"{code}{places},"cite":{cites}}}"#);
            assert!(trace.contains(&caution), "{trace}");
        }
    }

    /// SIGN-082, DK2-015 and draft-12 §11, §12.4: a first signature that can't make the From field
    /// Authentic isn't written, with the text of the verifier's From check.
    #[test]
    fn sign_082_a_from_field_that_cannot_be_authentic_stops_signing() {
        let no_match = "matching From is not authentic";
        let several = "From has more than one address";
        for (raw, text) in [
            ("From: a@other.test\r\n", no_match),
            ("From: a@void.test, b@void.test\r\n", several),
            ("From: a@[192.0.2.1]\r\n", "From uses a domain literal"),
            ("From: none:;\r\n", no_match),
            ("From: a@void..test\r\n", no_match),
            ("From: a@void.test\r\nFrom: a@void.test\r\n", several),
            ("Subject: Hi\r\n", no_match),
        ] {
            let signing = signing("void.test", "<a@void.test>");
            let signing = read_header(signing, raw, &Limits::default());
            let text = format!("FAIL: DKIM2-Signature i=1 {text}");
            let stopped = Err(SignatureError::FromNotAuthentic { text });
            assert_eq!(planned(&signing), stopped, "{raw}");
        }
    }

    /// SIGN-083, DK2-015 and draft-12 §11.1, §12.4: `d=` is the From domain, a parent of it, or a
    /// subdomain of it, for which the Domain Policy Record decides later.
    #[test]
    fn sign_083_a_from_domain_that_matches_in_either_direction() {
        for from in ["a@void.test", "a@b.void.test", "a@test"] {
            let signing = signing("void.test", "<a@void.test>");
            let raw = format!("From: {from}\r\n");
            let planned = ended(signing, &raw, &Limits::default());
            assert_eq!(planned, plan(1, 1, true), "{from}");
        }
    }

    /// SIGN-084, DK2-015 and draft-12 §12.4: a signature above `i=1` that comes with no revision
    /// doesn't have to make the From field Authentic.
    #[test]
    fn sign_084_an_unchanged_from_field_is_not_checked() {
        let first = envelope("<a@void.test>", &["<list@lists.test>"]);
        let raw = header(&[("1", "void.test", first)]);
        for from in ["a@void.test", "a@other.test"] {
            let raw = raw.replace("From: a@void.test", &format!("From: {from}"));
            let signing = signing("lists.test", "<list@lists.test>");
            let planned = ended(signing, &raw, &Limits::default());
            assert_eq!(planned, plan(2, 1, false), "{from}");
        }
    }

    /// The revision that gives the field `name` the earlier value `value`.
    fn earlier(name: &str, value: &str) -> Option<Revision> {
        let field = FieldRevision {
            name: name.to_owned(),
            earlier_values: vec![value.as_bytes().to_vec()],
        };
        let mut revision = Revision::default();
        revision.header_fields.push(field);
        Some(revision)
    }

    /// SIGN-084, DK2-015, draft-12 §12.4 and ADR 0124: the signature of a Reviser that changed the
    /// From field has to make it Authentic.
    #[test]
    fn sign_084_a_changed_from_field_has_to_be_authentic() {
        let first = envelope("<a@void.test>", &["<list@lists.test>"]);
        let raw = header(&[("1", "void.test", first)]);
        let text = "FAIL: DKIM2-Signature i=2 matching From is not authentic".to_owned();
        let stopped = Err(SignatureError::FromNotAuthentic { text });
        for (from, expected) in [
            ("list@lists.test", plan(2, 2, true)),
            ("a@other.test", stopped),
        ] {
            let raw = raw.replace("From: a@void.test", &format!("From: {from}"));
            let mut signing = signing("lists.test", "<list@lists.test>");
            signing.revision = earlier("From", " a@void.test");
            assert_eq!(ended(signing, &raw, &Limits::default()), expected, "{from}");
        }
    }

    /// SIGN-116, DK2-015, draft-12 §11.2, §12.1 and ADR 0125: a Reviser that changes the body has to
    /// change the From field too, unless `d=` matches it, the recipe is null, or it signs first.
    #[test]
    fn sign_116_a_changed_body_needs_a_new_from_field() {
        let first = envelope("<a@void.test>", &["<list@lists.test>", "<b@void.test>"]);
        let first = header(&[("1", "void.test", first)]);
        let copied = BodyRevision::Earlier(vec![EarlierLines::Unchanged { first: 1, last: 1 }]);
        let text = "PERMERROR: Message-Instance m=2 From header field is unchanged".to_owned();
        let unchanged = Err(SignatureError::FromUnchanged { text });
        let text = "FAIL: DKIM2-Signature i=2 matching From is not authentic".to_owned();
        let other = Err(SignatureError::FromNotAuthentic { text });
        let (list, void) = ("lists.test", "void.test");
        let (null, unsigned) = (BodyRevision::NullRecipe, section(&[]));
        let second = plan(2, 2, true);
        for (raw, from, domain, body, expected) in [
            (&first, "a@void.test", list, &copied, unchanged),
            (&first, "a@void.test", list, &null, second.clone()),
            (&first, "list@lists.test", list, &copied, second.clone()),
            (&first, "a@other.test", list, &copied, other),
            (&first, "a@void.test", void, &copied, second.clone()),
            (&first, "a@void.test", "mail.void.test", &copied, second),
            (&unsigned, "a@void.test", void, &copied, plan(1, 1, true)),
        ] {
            let mail_from = match domain == list {
                true => "<list@lists.test>".to_owned(),
                false => format!("<b@{domain}>"),
            };
            let mut signing = signing(domain, &mail_from);
            let mut revision = Revision::default();
            if from != "a@void.test" {
                revision = earlier("From", " a@void.test").unwrap();
            }
            revision.body = Some(body.clone());
            signing.revision = Some(revision);
            let raw = raw.replace("From: a@void.test", &format!("From: {from}"));
            let ended = ended(signing, &raw, &Limits::default());
            assert_eq!(ended, expected, "{from} {domain} {body:?}");
        }
    }

    /// SIGN-096, DK2-014 and draft-12 §9.1, §12.1: a revision gives the message a Message-Instance
    /// with the next number, which is `m=1` on a message that has none.
    #[test]
    fn sign_096_a_revision_adds_a_message_instance() {
        let earlier_fields = [signature("1", "1"), instance("1")];
        for (fields, expected) in [
            (section(&[]), plan(1, 1, true)),
            (section(&earlier_fields), plan(2, 2, true)),
        ] {
            let mut signing = signing("void.test", "<a@void.test>");
            signing.revision = earlier("Subject", " Old");
            assert_eq!(ended(signing, &fields, &Limits::default()), expected);
        }
    }

    /// SIGN-095, DK2-015 and draft-12 §5.1, §14.2: a header recipe that copies a field past the
    /// last one stops signing.
    #[test]
    fn sign_095_a_header_recipe_past_the_end_stops_signing() {
        let raw = two_versions("void.test", PAST, ("void.test", "mail.void.test"));
        let text = r#"PERMERROR: Message-Instance m=2 recipe {"c":[2,2]} is invalid"#;
        let text = text.to_owned();
        let stopped = Err(SignatureError::Dkim2FieldsInvalid { text });
        let signing = signing("void.test", "<b@void.test>");
        assert_eq!(ended(signing, &raw, &Limits::default()), stopped);
    }

    /// SIGN-085 and draft-12 §12.1: a message with no DKIM2 field gets `i=1` and `m=1`.
    #[test]
    fn sign_085_the_first_signature_comes_with_a_message_instance() {
        let signing = signing("void.test", "<a@void.test>");
        let planned = ended(signing, &section(&[]), &Limits::default());
        assert_eq!(planned, plan(1, 1, true));
    }

    /// The base64 of the `sha256` header hash (draft-12 §6.2) of a message with From `a@void.test`
    /// and the Subject `Old`, then `New`.
    const OLD: &str = "9SMH8KXdfgpex/KMFUFZPd6g6+v/DD6nkt0I2s8Jn6Q=";
    const NEW: &str = "65GbDSq0b7yujIJ5PsQxetHGqAHqxG4TZ4/NlirHp9E=";

    /// The base64 of the `sha256` body hash (draft-12 §6.1) of the lines `line 1` to `line 10`.
    const TEN: &str = "KdW5MqBPAto8IKOeS/lbxtbWcgzsSvVzfC/bFvHK/p0=";
    /// The same with the lines `-- ` and `list` after them.
    const FOOTER: &str = "ZgHS1WeBw4FVY7T4Bqt9og3WRI47gCLOyCyLv+f+NcU=";
    /// The same with `Old text` as line 5, and with that line removed.
    const WITH_TEXT: &str = "ZOYT5TvSJ4938ret1jISH95cEy6sNloNSs5podF5e18=";
    const WITHOUT: &str = "hxAWeZ/Oaw4O/oTwNdQ6sSdud5MAMwLD86InhfiCQQI=";

    /// The lines `line 1` to `line 10`, with `replaced` as line 5 when it is given.
    fn ten(replaced: Option<&str>) -> Vec<String> {
        let mut lines = Vec::new();
        for number in 1..=10 {
            lines.push(match replaced {
                Some(text) if number == 5 => text.to_owned(),
                _ => format!("line {number}"),
            });
        }
        lines
    }

    /// The signing with `dkim2` after the message with the header section `raw` and the body
    /// `lines`, each ending in CRLF.
    fn message(dkim2: Dkim2Signing, raw: &str, lines: &[String]) -> Signing {
        let mut signing = read_header(dkim2, raw, &Limits::default());
        for line in lines {
            signing.body_chunk(line.as_bytes()).unwrap();
            signing.body_chunk(b"\r\n").unwrap();
        }
        signing.end_of_message().unwrap();
        signing
    }

    /// The header section of a message with the Subject `subject`, which is signed as `i=1` when
    /// `hashes`, `h=` of its Message-Instance, is given.
    fn header_of(subject: &str, hashes: Option<&str>) -> String {
        let mut raw = format!("From: a@void.test\r\nSubject: {subject}\r\n");
        if let Some(hashes) = hashes {
            raw.push_str(&signature("1", "1"));
            raw.push_str(&instance("1").replace("sha256:AAAA:BBBB", hashes));
        }
        raw
    }

    /// What a message gives DKIM2 signing with `revision`: the plan with the base64 of its header
    /// and body hash, or the error that stops it. The message has the Subject `subject` and the body
    /// `lines`, each ending in CRLF. With `hashes`, `h=` of its Message-Instance, it is signed as
    /// `i=1`.
    fn hashed(
        revision: Option<Revision>,
        (subject, hashes): (&str, Option<&str>),
        lines: &[String],
    ) -> Result<(Plan, [String; 2]), SignatureError> {
        let mut dkim2 = signing("void.test", "<a@void.test>");
        dkim2.revision = revision;
        let mut signing = message(dkim2, &header_of(subject, hashes), lines);
        // DKIM signing asks its signer, and DKIM2 signing asks its own unless it stopped.
        let planned = planned(&signing);
        assert_eq!(signing.take_requests().len(), 1 + planned.iter().len());
        let plan = planned?;
        let State::Asked(_, contents, _) = signing.signings.dkim2().unwrap().state() else {
            panic!("the message has no hashes");
        };
        let mut texts = [String::new(), String::new()];
        let hashes = contents.hashes;
        for (text, hash) in texts.iter_mut().zip([hashes.header, hashes.body]) {
            let mut octets = Vec::new();
            encode(&hash, &mut octets);
            *text = String::from_utf8(octets).unwrap();
        }
        Ok((plan, texts))
    }

    /// The plan `i=2` with the Message-Instance `m=<instance>`, a new one unless it is `m=1`, and the
    /// hashes of the outgoing message.
    fn second(
        instance: u64,
        header: &str,
        body: &str,
    ) -> Result<(Plan, [String; 2]), SignatureError> {
        let plan = plan(2, instance, instance == 2)?;
        Ok((plan, [header.to_owned(), body.to_owned()]))
    }

    /// `h=` of a Message-Instance with the `sha256` hashes `header` and `body`.
    fn sha256(header: &str, body: &str) -> String {
        format!("sha256:{header}:{body}")
    }

    /// The revision whose earlier body is `runs`.
    fn runs(runs: Vec<EarlierLines>) -> Option<Revision> {
        Some(Revision {
            body: Some(BodyRevision::Earlier(runs)),
            ..Revision::default()
        })
    }

    /// The revision that asks for a null body recipe and has the fields of `revision`.
    fn null(revision: Option<Revision>) -> Option<Revision> {
        Some(Revision {
            body: Some(BodyRevision::NullRecipe),
            ..revision.unwrap()
        })
    }

    /// The lines `first` to `last` of the new body, unchanged.
    fn unchanged(first: u64, last: u64) -> EarlierLines {
        EarlierLines::Unchanged { first, last }
    }

    /// SIGN-020, SIGN-023, DK2-014 and draft-12 §5.2, §12.1: a body recipe that gives the earlier
    /// body back, and one that copies a line of the footer too.
    #[test]
    fn sign_020_a_footer_below_unchanged_lines() {
        let mut lines = ten(None);
        lines.extend(["-- ".to_owned(), "list".to_owned()]);
        let message = sha256(OLD, TEN);
        let message = ("Old", Some(message.as_str()));
        let described = hashed(runs(vec![unchanged(1, 10)]), message, &lines);
        assert_eq!(described, second(2, OLD, FOOTER));
        lines.push("third".to_owned());
        let described = hashed(runs(vec![unchanged(1, 11)]), message, &lines);
        assert_eq!(described, Err(SignatureError::RevisionMismatch));
    }

    /// SIGN-021, DK2-014 and draft-12 §5.2: a removed line comes back from the recipe.
    #[test]
    fn sign_021_a_removed_line_with_its_content() {
        let mut lines = ten(None);
        lines.remove(4);
        let message = sha256(OLD, WITH_TEXT);
        let message = ("Old", Some(message.as_str()));
        let removed = EarlierLines::Replaced(vec![b"Old text".to_vec()]);
        let revision = runs(vec![unchanged(1, 4), removed, unchanged(5, 9)]);
        let described = hashed(revision, message, &lines);
        assert_eq!(described, second(2, OLD, WITHOUT));
    }

    /// SIGN-022, DK2-014 and draft-12 §12.1: a body that changed needs a revision that says so.
    #[test]
    fn sign_022_a_body_change_that_no_revision_describes() {
        let message = sha256(NEW, TEN);
        let message = ("New", Some(message.as_str()));
        let stopped = Err(SignatureError::RevisionMismatch);
        let changed = ten(Some("Old text"));
        let subject = earlier("Subject", " New");
        assert_eq!(hashed(subject.clone(), message, &changed), stopped);
        assert_eq!(hashed(None, message, &changed), stopped);
        assert_eq!(hashed(subject, message, &ten(None)), second(2, NEW, TEN));
        assert_eq!(hashed(None, message, &ten(None)), second(1, NEW, TEN));
    }

    /// SIGN-025, DK2-014 and draft-12 §5.1: the earlier value of a changed field gives the earlier
    /// header hash back.
    #[test]
    fn sign_025_the_earlier_value_of_a_changed_field() {
        let message = sha256(OLD, TEN);
        let message = ("New", Some(message.as_str()));
        let lines = ten(None);
        let described = hashed(earlier("Subject", " Old"), message, &lines);
        assert_eq!(described, second(2, NEW, TEN));
        let stopped = Err(SignatureError::RevisionMismatch);
        assert_eq!(hashed(earlier("Subject", " Odd"), message, &lines), stopped);
        assert_eq!(hashed(None, message, &lines), stopped);
    }

    /// SIGN-024, SIGN-097, DK2-014 and draft-12 §12.1: a null recipe covers any change of the body,
    /// and none of the header section.
    #[test]
    fn sign_097_a_null_recipe_describes_only_the_body() {
        let message = sha256(OLD, TEN);
        let message = ("New", Some(message.as_str()));
        let lines = ten(Some("Old text"));
        let stopped = Err(SignatureError::RevisionMismatch);
        let body_only = null(Some(Revision::default()));
        assert_eq!(hashed(body_only, message, &lines), stopped);
        let both = null(earlier("Subject", " Old"));
        assert_eq!(hashed(both, message, &lines), second(2, NEW, WITH_TEXT));
    }

    /// SIGN-098, DK2-014 and draft-12 §14.7: a hash of an algorithm that assaytrum doesn't know shows
    /// no change, and a `sha256` one beside it does.
    #[test]
    fn sign_098_hashes_of_an_unknown_algorithm() {
        let lines = ten(Some("Old text"));
        let unknown = "sha3:AAAA:BBBB";
        let body_only = null(Some(Revision::default()));
        let message = ("New", Some(unknown));
        assert_eq!(hashed(None, message, &lines), second(1, NEW, WITH_TEXT));
        let described = hashed(body_only.clone(), message, &lines);
        assert_eq!(described, second(2, NEW, WITH_TEXT));
        let groups = format!("{unknown}|{}", sha256(OLD, TEN));
        let reversed = format!("{}|{unknown}", sha256(OLD, TEN));
        for hashes in [groups, reversed] {
            for revision in [None, body_only.clone()] {
                let stopped = Err(SignatureError::RevisionMismatch);
                let message = ("New", Some(hashes.as_str()));
                assert_eq!(hashed(revision, message, &lines), stopped, "{hashes}");
            }
        }
    }

    /// SIGN-085, SIGN-099, DK2-014 and draft-12 §5.2, §12.1: the hashes of a first Message-Instance,
    /// and a revision that copies a line past the end of the new body.
    #[test]
    fn sign_099_a_revision_copies_a_line_past_the_end() {
        let lines = ten(None);
        let first = plan(1, 1, true).unwrap();
        let hashes = [OLD.to_owned(), TEN.to_owned()];
        assert_eq!(hashed(None, ("Old", None), &lines), Ok((first, hashes)));
        let revision = runs(vec![unchanged(1, 3)]);
        let described = hashed(revision, ("Old", None), &lines[..2]);
        assert_eq!(described, Err(SignatureError::RevisionMismatch));
    }

    /// The Message-Instance that DKIM2 signing writes under `limits` for a message with no DKIM2 field
    /// and the body `body`, which `revision` describes, without its folds, or the limit that stops it
    /// at the end of the message.
    fn described_by(
        revision: Option<Revision>,
        body: &str,
        limits: &Limits,
    ) -> Result<String, SignatureError> {
        let mut dkim2 = signing("void.test", "<a@void.test>");
        dkim2.revision = revision;
        let mut signing = read_header(dkim2, "From: a@void.test\r\n", limits);
        assert_eq!(planned(&signing), plan(1, 1, true));
        signing.body_chunk(body.as_bytes()).unwrap();
        signing.end_of_message().unwrap();
        let answers = vec![octets_of(64); planned(&signing).iter().len()];
        let fields = outcome(signing, answers)?;
        let value = String::from_utf8(fields[1].value().to_vec()).unwrap();
        Ok(value.split_whitespace().collect())
    }

    /// `r=` with `recipe`.
    fn in_base64(recipe: &str) -> String {
        let mut text = Vec::from(b"r=");
        encode(recipe.as_bytes(), &mut text);
        String::from_utf8(text).unwrap()
    }

    /// Checks that DKIM2 signing writes `recipe` for the message that ends with `body`, which
    /// `revision` describes, up to the limits that this recipe reaches, and stops past them.
    #[track_caller]
    fn counts(revision: &Option<Revision>, body: &str, recipe: &str) {
        let tags = InstanceTags {
            number: 1,
            header_hash: &[0; 32],
            body_hash: &[0; 32],
            recipes: Some(recipe.as_bytes()),
        };
        let instance = octets(INSTANCE, &write_instance(&tags, FieldForm::default()));
        let recipe_octets = u32::try_from(recipe.len()).unwrap();
        let written = in_base64(recipe);
        for (limit, value, fits) in [
            (Limit::RecipeSize, recipe_octets, true),
            (Limit::RecipeSize, recipe_octets - 1, false),
            (Limit::RecipeSize, recipe_octets / 2, false),
            (Limit::HeaderFieldSize, instance, true),
            (Limit::HeaderFieldSize, instance - 1, false),
        ] {
            let given = described_by(revision.clone(), body, &limited(limit, value));
            match fits {
                true => assert!(given.unwrap().ends_with(&written), "{limit:?}"),
                false => assert_eq!(given, Err(SignatureError::Limit(limit))),
            }
        }
    }

    /// SIGN-103, SIGN-104, DK2-014, DK2-016 and STR-001: the empty lines at the end of the body
    /// count against the limits of the recipe that gives them.
    #[test]
    fn sign_104_empty_lines_count_against_the_limits() {
        let x = EarlierLines::Replaced(vec![b"X".to_vec()]);
        let empties = runs(vec![unchanged(1, 201), x]);
        let body = format!("A\r\n{}", "\r\n".repeat(200));
        let lines = r#""","#.repeat(200);
        let recipe = format!(r#"{{"b":[{{"c":[1,1]}},{{"d":[{lines}"X"]}}]}}"#);
        counts(&empties, &body, &recipe);
    }

    /// SIGN-041, SIGN-104, DK2-014, DK2-016 and STR-001: a last line with no CRLF counts against
    /// the limits of the recipe that gives it.
    #[test]
    fn sign_104_a_last_line_counts_against_the_limits() {
        let x = EarlierLines::Replaced(vec![b"X".to_vec()]);
        let last = runs(vec![unchanged(1, 2), x]);
        let line = "b".repeat(600);
        let recipe = format!(r#"{{"b":[{{"c":[1,1]}},{{"d":["{line}","X"]}}]}}"#);
        counts(&last, &format!("A\r\n{line}"), &recipe);
    }

    /// SIGN-105, DK2-014 and draft-12 §5.2: a last line with a bare LF stays in its `c` step, even
    /// when the LF stands after the octets that signing keeps of the line.
    #[test]
    fn sign_105_a_long_last_line_with_a_bare_lf() {
        let x = EarlierLines::Replaced(vec![b"X".to_vec()]);
        let last = runs(vec![unchanged(1, 2), x]);
        let body = format!("A\r\n{}\nC", "b".repeat(600));
        let recipe = r#"{"b":[{"c":[1,2]},{"d":["X"]}]}"#;
        let limits = limited(Limit::RecipeSize, u32::try_from(recipe.len()).unwrap());
        let written = described_by(last, &body, &limits).unwrap();
        assert!(written.ends_with(&in_base64(recipe)), "{written}");
    }

    /// `mf=` and `rt=` that [`signing`] gives for `<a@void.test>` and `<c@next.test>`.
    const ENVELOPE: &str = "mf=PGFAdm9pZC50ZXN0Pg==;rt=PGNAbmV4dC50ZXN0Pg==";

    /// SIGN-003, SGN-002 and draft-12 §3.5, §12.8: an `mldsa44` signer gets the signing input
    /// unhashed.
    #[test]
    fn sign_003_mldsa44_signs_the_input_unhashed() {
        let statement = SignerStatement::new(Algorithm::Mldsa44, vec![0; 1312]);
        let mut dkim2 = signing("void.test", "<a@void.test>");
        dkim2.groups = vec![vec![signer("sel", &statement)]];
        let mut signing = message(dkim2, "From: a@void.test\r\nSubject: Old\r\n", &ten(None));
        let requests = signing.take_requests();
        let [_, request] = requests.as_slice() else {
            panic!("DKIM2 signing asks for one signature");
        };
        assert_eq!(request.kind, SigningKind::Dkim2);
        assert_eq!(request.statement, statement);
        let expected = format!(
            "message-instance:m=1;h=sha256:{OLD}:{TEN}\r\n\
             dkim2-signature:i=1;m=1;t=0;d=void.test;{ENVELOPE};s=sel:mldsa44:\r\n"
        );
        assert_eq!(str::from_utf8(&request.data), Ok(expected.as_str()));
    }

    /// DKIM2 signing of a message that nobody signed, by a signer with the public key of RFC 6979
    /// Appendix A.2.6, and its request. `verify` says whether the signature has to verify.
    fn with_p384(verify: bool) -> (Signing, SigningRequest) {
        let statement =
            SignerStatement::new(Algorithm::Nistp384Sha384, nistp384::tests::public_key());
        let mut dkim2 = signing("void.test", "<a@void.test>");
        dkim2.groups = vec![vec![signer("sel", &statement)]];
        dkim2.verify = verify;
        let raw = "From: a@void.test\r\nSubject: Old\r\n";
        let request = message(dkim2.clone(), raw, &ten(None))
            .take_requests()
            .remove(1);
        assert_eq!(request.statement, statement);
        (message(dkim2, raw, &ten(None)), request)
    }

    /// SIGN-112, SGN-002, DK2-009 and draft-12 §3.4, §12.8: a `nistp384-sha384` signer gets the
    /// SHA-384 hash of the signing input.
    #[test]
    fn sign_112_nistp384_signs_the_sha384_hash() {
        let (_, request) = with_p384(false);
        assert_eq!(request.kind, SigningKind::Dkim2);
        let input = format!(
            "message-instance:m=1;h=sha256:{OLD}:{TEN}\r\n\
             dkim2-signature:i=1;m=1;t=0;d=void.test;{ENVELOPE};s=sel:nistp384-sha384:\r\n"
        );
        assert_eq!(request.data, sha384(input.as_bytes()));
    }

    /// CAN-243, HCN-007, SGN-002 and draft-12 §12.8: the signing input holds the earlier DKIM2
    /// fields with their signature values, by ascending `m=` and `i=`, then the new field.
    #[test]
    fn can_243_the_input_of_a_third_signature() {
        let tags = "t=1700000000; d=void.test; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==";
        let raw = format!(
            "DKIM2-Signature: i=2; m=2; {tags};\r\n s=sel2:ed25519-sha256:DDDD\r\n\
             Message-Instance: m=2; h=sha256:QVPXIxG+3r8b+L2QN0A3tN\r\n \
             gR8Q9JS/iQ4x6QITXfY2Q=:j+uJ1+KwQjMpdNiCngwvlv2FTzZnzkokoCYASnN36NE=\r\n\
             DKIM2-Signature: i=1; m=1; {tags}; s=sel1:ed25519-sha256:CCCC\r\n\
             Message-Instance: m=1; h=sha256:AAAA:BBBB\r\nFrom: a@void.test\r\n"
        );
        let mut dkim2 = signing("void.test", "<a@void.test>");
        dkim2.groups[0][0].selector = b"sel3".to_vec();
        let mut signing = message(dkim2, &raw, &["Hi".to_owned()]);
        assert_eq!(planned(&signing), plan(3, 2, false));
        let hash = hex("8377755640fcb5ee70fbe669224ef997c01f01a535d7132ef2fc5ec7c9a7b578");
        assert_eq!(signing.take_requests()[1].data, hash);
    }

    /// The signer with the selector `selector` that states `statement`.
    fn signer(selector: &str, statement: &SignerStatement) -> Dkim2Signer {
        Dkim2Signer::new(selector.as_bytes().to_vec(), statement.clone())
    }

    /// Statements of an `rsa-sha256` key of 2,048 bits, an `ed25519-sha256` key and an `mldsa44`
    /// key.
    fn stated() -> [SignerStatement; 3] {
        let modulus = key(&[0xff; 256], &[1, 0, 1]);
        [
            SignerStatement::new(Algorithm::RsaSha256, modulus),
            SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]),
            SignerStatement::new(Algorithm::Mldsa44, vec![0; 1312]),
        ]
    }

    /// The selectors that [`three`] gives its signers, in lookup form.
    const SELECTORS: [&str; 3] = ["xn--tda", "two", "three"];

    /// DKIM2 signing with a group of two signers and a group of one, which state `statements`.
    fn three(statements: &[SignerStatement; 3]) -> Dkim2Signing {
        let [first, second, third] = statements;
        let mut dkim2 = signing("void.test", "<a@void.test>");
        let group = vec![signer("ü", first), signer("two", second)];
        dkim2.groups = vec![group, vec![signer("three", third)]];
        dkim2
    }

    /// SIGN-100, SGN-002, DK2-009 and draft-12 §3, §12.8: one request for each signer, in the order
    /// of `s=`, over a Message-Instance with recipes.
    #[test]
    fn sign_100_one_request_for_each_signer() {
        let statements = stated();
        let mut dkim2 = three(&statements);
        dkim2.revision = earlier("Subject", " Old");
        let mut signing = message(dkim2, "From: a@void.test\r\nSubject: New\r\n", &ten(None));
        let requests = signing.take_requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].kind, SigningKind::Dkim);
        let input = format!(
            "message-instance:m=1;h=sha256:{NEW}:{TEN};\
             r=eyJoIjp7InN1YmplY3QiOlt7ImQiOlsiIE9sZCJdfV19fQ==\r\n\
             dkim2-signature:i=1;m=1;t=0;d=void.test;{ENVELOPE};\
             s=xn--tda:rsa-sha256:,two:ed25519-sha256:|three:mldsa44:\r\n"
        );
        let hash = hex("5eb2c04fb410ca532aa64d3a8ed0dec1f583ccaec1b6dd0a5edec497939caf41");
        let data = [hash.clone(), hash, input.into_bytes()];
        for (place, request) in requests[1..].iter().enumerate() {
            assert_eq!(request.kind, SigningKind::Dkim2);
            assert_eq!(request.domain, "void.test");
            assert_eq!(request.selector, SELECTORS[place].as_bytes());
            assert_eq!(request.statement, statements[place]);
            assert_eq!(request.data, data[place]);
        }
    }

    /// SAF-002: a new field over a limit at the end of the message stops DKIM2 signing with this
    /// limit, and asks nobody.
    #[test]
    fn other_limits_at_the_end_of_the_message_stop_signing() {
        let options = signing("void.test", "<a@void.test>");
        let raw = "From: a@void.test\r\n";
        let read = read_header(options, raw, &Limits::default());
        let checked = read.signings.dkim2().unwrap().checked().clone();
        let mut dkim2 = dkim2::signing::Signing::new(checked, None);
        let section = split(raw.as_bytes());
        let header = (raw.as_bytes(), &section);
        let mut recorder = Recorder::new(Level::Off, None, 0);
        dkim2.end_header(header, None, &Limits::default(), &mut recorder);
        let limits = limited(Limit::Dkim2SignatureCount, 0);
        let asks = dkim2.end_message((raw.as_bytes(), section.lines()), &limits, &mut recorder);
        assert_eq!(asks, []);
        let error = SignatureError::Limit(Limit::Dkim2SignatureCount);
        assert!(matches!(dkim2.state(), State::Stopped(stop) if *stop == error));
    }

    /// A signer's answer to a request.
    type Answer = Result<Signature, SignerFailure>;

    /// The fields that `signing` gives for DKIM2, or the error that stopped it, once each DKIM2
    /// request has its answer of `answers`, the last one first. DKIM signing beside it writes its
    /// field.
    fn outcome(
        mut signing: Signing,
        answers: Vec<Answer>,
    ) -> Result<Vec<HeaderFieldOut>, SignatureError> {
        let requests = signing.take_requests();
        assert_eq!(requests.len(), 1 + answers.len());
        for (request, answer) in requests[1..].iter().zip(answers).rev() {
            signing.answer(request.id, answer).unwrap();
        }
        signing.answer(requests[0].id, octets_of(64)).unwrap();
        let results = signing.take_results().unwrap();
        assert!(matches!(results.dkim, Some(SigningOutcome::Written(_))));
        match results.dkim2.unwrap() {
            SigningOutcome::Written(fields) => Ok(fields),
            SigningOutcome::Stopped(error) => Err(error),
        }
    }

    /// A signature of `count` octets, 0, 1, 2 and so on.
    fn octets_of(count: usize) -> Answer {
        Ok(Signature::new((0..=255).cycle().take(count).collect()))
    }

    /// `s=` with the signature `octets_of(64)`, on a line of its own.
    const SIGNED: &str = "\r\n\ts=sel:ed25519-sha256:\
        AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygp\r\n\
        \tKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==";

    /// SIGN-085, DK2-003 and draft-12 §9, §12.1: the first signature comes with a Message-Instance
    /// that has both hashes, and the next signature of an unchanged message comes alone.
    #[test]
    fn sign_085_the_fields_of_two_signatures() {
        let (mut raw, lines) = (header_of("Old", None), ten(None));
        let first = signing("void.test", "<a@void.test>");
        let first = outcome(message(first, &raw, &lines), vec![octets_of(64)]).unwrap();
        let hashes = format!("m=1;h={}", sha256(OLD, TEN));
        let start = format!("i=1;m=1;t=0;d=void.test;{ENVELOPE};s=sel:ed25519-sha256:AAEC");
        let expected = [(SIGNATURE, start), (INSTANCE, hashes)];
        assert_eq!(first.len(), expected.len());
        for (field, (name, start)) in first.iter().zip(expected).rev() {
            let value = str::from_utf8(field.value()).unwrap();
            let unfolded = value.replace(['\r', '\n', '\t', ' '], "");
            assert_eq!(field.name(), name);
            assert!(unfolded.starts_with(&start), "{value}");
            raw = format!("{name}:{value}\r\n{raw}");
        }
        let second = signing("next.test", "<c@next.test>");
        let second = outcome(message(second, &raw, &lines), vec![octets_of(64)]).unwrap();
        let [field] = second.as_slice() else {
            panic!("one field: {second:?}");
        };
        assert_eq!(field.name(), SIGNATURE);
        let start = " i=2; m=1; t=0; d=next.test; ";
        assert!(field.value().starts_with(start.as_bytes()));
    }

    /// SIGN-086, DK2-003, STR-009 and draft-12 §10, §12.8: the tags that the options give, with the
    /// signature, in the form of the options.
    #[test]
    fn sign_086_the_tags_of_a_signature() {
        let mut full = signing("void.test", "<a@void.test>");
        full.rcpt_to.insert(0, b"<b@next.test>".to_vec());
        full.nonce = Some("id42".to_owned());
        (full.flags.feedback, full.flags.exploded) = (true, true);
        let custody = "mf=PGFAdm9pZC50ZXN0Pg==;\r\n\
            \trt=PGJAbmV4dC50ZXN0Pg==,PGNAbmV4dC50ZXN0Pg==; n=id42; f=feedback,exploded;";
        let start = "i=2; m=1; t=1798000000; d=void.test;";
        let full_value = format!(" {start} {custody}{SIGNED}");
        let next_value = format!("{start} nd=next.test;{SIGNED}").replace("\r\n", "\n");
        let lf = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let raw = header_of("Old", Some(&sha256(OLD, TEN)));
        let text = format!("{raw}\r\n{}\r\n", ten(None).join("\r\n"));
        for (dkim2, form, value) in [
            (full, FieldForm::default(), full_value),
            (next("void.test", "next.test"), lf, next_value),
        ] {
            let mut options = read_header(dkim2, "", &Limits::default()).options().clone();
            options.time = VerificationTime::from_unix_seconds(1_798_000_000).unwrap();
            options.field_form = form;
            let mut signing = Signing::new(options).unwrap();
            signing.whole_message(text.as_bytes()).unwrap();
            let fields = outcome(signing, vec![octets_of(64)]).unwrap();
            let expected = HeaderFieldOut::new(SIGNATURE.to_owned(), value.into_bytes());
            assert_eq!(fields, [expected]);
        }
    }

    /// The message of two header fields and ten lines, unsigned, with the signers of `dkim2`.
    fn unsigned(dkim2: Dkim2Signing) -> Signing {
        message(dkim2, &header_of("Old", None), &ten(None))
    }

    /// SIGN-101, SGN-004, CHK-003 and draft-12 §10.9: the first signer in the order of `s=` whose
    /// answer gives no signature to write stops DKIM2 signing, whatever the order of the answers.
    #[test]
    fn sign_101_the_first_answer_without_a_signature_stops_signing() {
        let failed = Err(SignerFailure::new("no key".to_owned()));
        let wrong = [(0, 256, 255), (1, 64, 63), (1, 64, 65), (2, 2420, 2421)];
        let mut cases = Vec::new();
        for (place, expected, actual) in wrong {
            let error = SignatureError::WrongSize {
                domain: "void.test".to_owned(),
                selector: SELECTORS[place].as_bytes().to_vec(),
                expected,
                actual,
            };
            cases.push((place, octets_of(actual), error));
        }
        let error = SignatureError::SignerFailed {
            domain: "void.test".to_owned(),
            selector: b"two".to_vec(),
            description: "no key".to_owned(),
        };
        cases.push((1, failed.clone(), error));
        for (place, answer, error) in cases {
            let mut answers = vec![octets_of(256), octets_of(64), octets_of(2420)];
            assert!(outcome(unsigned(three(&stated())), answers.clone()).is_ok());
            // The signers after it fail too, and answer first.
            for later in &mut answers[place..] {
                *later = failed.clone();
            }
            answers[place] = answer;
            assert_eq!(outcome(unsigned(three(&stated())), answers), Err(error));
        }
    }

    /// ADR 0004: DKIM2 signing without the answers that it asked for, which no input gives because the
    /// signing waits for every answer, stops.
    #[test]
    fn missing_answers_stop_signing() {
        let dkim2 = signing("void.test", "<a@void.test>");
        let raw = "From: a@void.test\r\n";
        let limits = Limits::default();
        for signing in [read_header(dkim2, raw, &limits), unsigned(three(&stated()))] {
            let dkim2 = signing.signings.dkim2().unwrap();
            let error = SignatureError::HeaderLimit(HeaderLimit::HeaderSectionSize);
            let mut recorder = Recorder::new(Level::Off, None, 0);
            let outcome = dkim2.outcome(&[], FieldForm::default(), &mut recorder);
            assert_eq!(outcome, Err(error));
        }
    }

    /// The statement of the key of `algorithm` that `seed` gives, and its signature of `data`.
    fn signs(algorithm: Algorithm, seed: u8, data: &[u8]) -> (SignerStatement, Answer) {
        let (public_key, signature) = match algorithm {
            // SIGN-113 has the signatures with the example key of RFC 6979.
            Algorithm::Nistp384Sha384 => panic!("{algorithm:?}"),
            Algorithm::RsaSha256 => {
                let (key, public_key) = rsa_signer(1024, seed.into());
                let digest = data.try_into().unwrap();
                let signature = key.sign_sha256(digest, &mut Counter::new(0));
                (public_key, signature.unwrap())
            }
            Algorithm::Ed25519Sha256 => {
                let key = ed25519::SecretKey::from_bytes(&[seed; 32]);
                let public_key = key.public_key().to_bytes();
                (public_key.to_vec(), key.sign(data).to_vec())
            }
            Algorithm::Mldsa44 => {
                let key = mldsa::SecretKey::from_seed(&[seed; 32]);
                let signature = key.sign(data, &[0; 32]).unwrap();
                (key.public_key().to_bytes().to_vec(), signature.to_vec())
            }
        };
        let statement = SignerStatement::new(algorithm, public_key);
        (statement, Ok(Signature::new(signature)))
    }

    /// SIGN-113, SGN-004, SGN-006, DK2-009 and draft-12 §3.4: with `verify` on, DKIM2 signing takes
    /// a signature of the hash in the request, with r before s, and no other.
    #[test]
    fn sign_113_a_p384_signature_has_to_verify() {
        let (_, request) = with_p384(true);
        let hash = <&[u8; 48]>::try_from(request.data.as_slice()).unwrap();
        let good = nistp384::tests::sign(hash);
        let (domain, selector) = (request.domain.clone(), request.selector.clone());
        let not_verified = SignatureError::NotVerified {
            domain: domain.clone(),
            selector: selector.clone(),
        };
        let wrong_size = SignatureError::WrongSize {
            domain,
            selector,
            expected: 96,
            actual: 97,
        };
        let hashed_again = nistp384::tests::sign(&sha384(hash));
        let swapped = [&good[48..], &good[..48]].concat();
        let longer = [&good[..], &[0]].concat();
        for (signature, error) in [
            (good, None),
            (hashed_again, Some(not_verified.clone())),
            (swapped, Some(not_verified)),
            (longer, Some(wrong_size)),
        ] {
            let answers = vec![Ok(Signature::new(signature))];
            match (outcome(with_p384(true).0, answers), error) {
                (Ok(fields), None) => assert_eq!(fields.len(), 2),
                (outcome, error) => assert_eq!(outcome.err(), error),
            }
        }
    }

    /// SIGN-102, SGN-006, VAL-143 and draft-12 §3.2, §3.3, §3.5: with `verify` on, a signature from
    /// another key than the stated one stops DKIM2 signing.
    #[test]
    fn sign_102_each_signature_has_to_verify() {
        let algorithms = [
            Algorithm::RsaSha256,
            Algorithm::Ed25519Sha256,
            Algorithm::Mldsa44,
        ];
        let mut statements = stated();
        for (statement, algorithm) in statements.iter_mut().zip(algorithms) {
            *statement = signs(algorithm, 1, &[0; 32]).0;
        }
        let mut dkim2 = three(&statements);
        dkim2.verify = true;
        let requests = unsigned(dkim2.clone()).take_requests();
        let mut good = Vec::new();
        for (request, algorithm) in requests[1..].iter().zip(algorithms) {
            good.push(signs(algorithm, 1, &request.data).1);
        }
        let written = outcome(unsigned(dkim2.clone()), good.clone()).unwrap();
        assert_eq!(written.len(), 2);
        for (place, algorithm) in algorithms.into_iter().enumerate() {
            let mut answers = good.clone();
            answers[place] = signs(algorithm, 2, &requests[1 + place].data).1;
            let error = SignatureError::NotVerified {
                domain: "void.test".to_owned(),
                selector: SELECTORS[place].as_bytes().to_vec(),
            };
            assert_eq!(
                outcome(unsigned(dkim2.clone()), answers.clone()),
                Err(error)
            );
            let unchecked = three(&statements);
            assert!(outcome(unsigned(unchecked), answers).is_ok());
        }
    }
}
