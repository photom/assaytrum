//! The kinds of signing that a signing runs, fixed when it is created (INV-016,
//! [ADR 0101](https://github.com/photom/assaytrum/blob/main/docs/adr/0101-checks-and-signings-fix-their-evaluations-when-created-keep-each-input-once-and-lend-it-to-each-call-that-reads-it.md)).

use crate::SigningOptions;
use crate::dkim::signing::Signing;
use crate::dkim::signing::field::EntryTags;
use crate::header::input::HeaderInput;

/// DKIM signing, and DKIM2 signing once it is in. `new` alone decides which
/// fields hold a signing, and `None` means the signing caller didn't ask for
/// that kind.
#[derive(Debug)]
pub(super) struct Signings {
    /// DKIM signing, when [`SigningOptions::dkim`] isn't empty.
    dkim: Option<Signing>,
}

impl Signings {
    /// The kinds of signing that the options ask for, with `tags`, the tag values that
    /// `Signing::new` checked for each entry of [`SigningOptions::dkim`].
    pub(super) fn new(tags: Vec<EntryTags>) -> Signings {
        if tags.is_empty() {
            return Signings { dkim: None };
        }
        Signings {
            dkim: Some(Signing::new(tags)),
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

    /// DKIM signing, when the signing caller asked for it.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the field writer reads it next")
    )]
    pub(super) fn dkim(&self) -> Option<&Signing> {
        self.dkim.as_ref()
    }
}
