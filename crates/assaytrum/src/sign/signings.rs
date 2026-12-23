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
            Some(checked) => Some(dkim2::signing::Signing::new(checked)),
            None => None,
        };
        Signings {
            dkim,
            #[cfg(feature = "unstable-dkim2")]
            dkim2,
        }
    }

    /// Ends the header section `header` for each kind of signing, with the entries of
    /// `options`.
    pub(super) fn header(&mut self, header: &HeaderInput, options: &SigningOptions) {
        if let Some(dkim) = &mut self.dkim {
            let split = (header.raw(), header.section());
            dkim.end_header(split, header.limit(), &options.dkim);
        }
        #[cfg(feature = "unstable-dkim2")]
        if let Some(dkim2) = &mut self.dkim2 {
            let split = (header.raw(), header.section());
            dkim2.end_header(split, header.limit(), &options.limits);
        }
    }

    /// Passes the next chunk of the body to each kind of signing.
    pub(super) fn body(&mut self, chunk: &[u8]) {
        if let Some(dkim) = &mut self.dkim {
            dkim.body(chunk);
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
    /// `options`, and records the steps of each header hash in `recorder`.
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
                requests.add(SigningKind::Dkim, entry.statement.clone(), ask);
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
    use crate::dkim::signing::Header as DkimHeader;
    use crate::dkim2::fields::set::read;
    use crate::dkim2::fields::set::tests::{instance, null_instance, section, signature};
    use crate::dkim2::signing::fields::Numbers;
    use crate::dkim2::signing::{Header, Plan};
    use crate::header::section::split;
    use crate::sign::dkim2_signing::{Dkim2Signer, Dkim2Signing};
    use crate::{
        Algorithm, DkimSigning, HeaderLimit, Limits, SignatureError, SignerStatement, Signing,
        SigningOptions, VerificationTime,
    };

    /// DKIM2 signing for `domain` with the MAIL FROM `mail_from`.
    fn signing(domain: &str, mail_from: &str) -> Dkim2Signing {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let signer = Dkim2Signer::new(b"sel".to_vec(), statement);
        let mut signing = Dkim2Signing::new(domain.to_owned(), vec![vec![signer]]);
        signing.mail_from = Some(mail_from.as_bytes().to_vec());
        signing.rcpt_to = vec![b"<c@next.test>".to_vec()];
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
    fn ended(signing: Dkim2Signing, raw: &str, limits: &Limits) -> Header {
        let signing = read_header(signing, raw, limits);
        let dkim = signing.signings.dkim().unwrap().header();
        assert!(matches!(dkim, DkimHeader::Named(..)));
        signing.signings.dkim2().unwrap().header().clone()
    }

    /// The plan of a signature `i=<sequence>; m=<instance>`, with a new Message-Instance when
    /// `adds_instance` says so.
    fn plan(sequence: u64, instance: u64, adds_instance: bool) -> Header {
        Header::Planned(Plan {
            numbers: Numbers { sequence, instance },
            adds_instance,
        })
    }

    /// SIGN-026, SGN-004 and draft-09 §12.5: the `exploded` flag never stands on `i=1`.
    #[test]
    fn sign_026_exploded_on_the_first_signature_stops_signing() {
        let mut signing = signing("void.test", "<a@void.test>");
        signing.flags.exploded = true;
        let (limits, none) = (Limits::default(), section(&[]));
        let stopped = Header::Stopped(SignatureError::ExplodedFirstSignature);
        assert_eq!(ended(signing.clone(), &none, &limits), stopped);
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
        let header = signing.signings.dkim2().unwrap().header();
        assert_eq!(header, &Header::Stopped(error));
    }

    /// SIGN-078, DK2-015 and draft-09 §12, §14.2: invalid DKIM2 fields stop DKIM2 signing, with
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
            let stopped = Header::Stopped(SignatureError::Dkim2FieldsInvalid { text });
            let signing = signing("void.test", "<a@void.test>");
            assert_eq!(ended(signing, &raw, &limits), stopped);
        }
    }

    /// SIGN-079, DK2-015 and draft-09 §5.2, §13: a null body recipe stops no signing.
    #[test]
    fn sign_079_signing_goes_on_above_a_null_body_recipe() {
        let signatures = [signature("2", "2"), signature("1", "1")];
        let raw = section(&[signatures.concat(), null_instance("2"), instance("1")]);
        let signing = signing("void.test", "<a@void.test>");
        let planned = ended(signing, &raw, &Limits::default());
        assert_eq!(planned, plan(3, 2, false));
    }

    /// SIGN-085 and draft-09 §12.1: a message with no DKIM2 field gets `i=1` and `m=1`.
    #[test]
    fn sign_085_the_first_signature_comes_with_a_message_instance() {
        let signing = signing("void.test", "<a@void.test>");
        let planned = ended(signing, &section(&[]), &Limits::default());
        assert_eq!(planned, plan(1, 1, true));
    }
}
