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
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "DKIM2 signing reads the message in a later change"
        )
    )]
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
