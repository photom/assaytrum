//! The comparison of a message as it arrived with the message as it goes out, which gives the
//! [`Revision`] for DKIM2 signing (ADR 0126).

use crate::sign::dkim2_signing::Revision;
use crate::{BodyRevision, FieldForm};

/// What [`Revision::between`] says about the earlier body when the body changed (draft-12 §5.2,
/// DK2-014). Available with the `unstable-dkim2` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EarlierBody {
    /// Its lines, as [`BodyRevision::Earlier`], so that a receiver can rebuild it. A recipient can
    /// then read each line that the edited message doesn't hold any more, because the recipe in
    /// the Message-Instance gives it back.
    Lines,
    /// None of its lines, as [`BodyRevision::NullRecipe`]. This keeps a harmful attachment or
    /// private text that the system removed out of the message. A check then gives LOCALPASS,
    /// which isn't a pass, and a receiver that doesn't know the signing domain may refuse the
    /// message (ADR 0120).
    Null,
}

impl Revision {
    /// Compares a message as it arrived with the message as it goes out, and describes the changes
    /// for DKIM2 signing
    /// ([ADR 0126](https://github.com/photom/assaytrum/blob/main/docs/adr/0126-a-function-compares-the-original-and-the-edited-message-and-describes-the-changes-for-dkim2-signing.md)).
    ///
    /// Use it when one program edits a message and another one signs it, or when describing the
    /// changes yourself takes too much code. Call it after the last change, and put the result in
    /// [`Dkim2Signing::revision`](crate::Dkim2Signing::revision).
    ///
    /// [`header_fields`](Revision::header_fields) gets one entry for each name whose fields differ,
    /// in the order of the names in lowercase. It holds all the earlier values of that name. The
    /// function compares the fields in the form of the header hash (draft-12 §6.2). In that form,
    /// other folds or more white space don't change a field. It skips the fields that DKIM2 doesn't
    /// sign, such as Received, and lines that aren't header fields.
    ///
    /// [`body`](Revision::body) is `None` when the bodies differ in nothing, or only in the empty
    /// lines at the end and the CRLF of the last line (draft-12 §6.1). Otherwise it holds what
    /// `earlier_body` asks for. The function finds the unchanged lines at the start and at the end.
    /// In the rest of both bodies, it finds the lines that occur once in each, as far as they keep
    /// their order, and the unchanged lines next to those. All other lines of the original count
    /// as replaced. So a line that moved can count as replaced, and the recipe can be larger than
    /// the smallest possible one.
    ///
    /// The time grows as n log n with the size of the messages, whatever they hold. No limit of
    /// [`Limits`](crate::Limits) applies here. DKIM2 signing checks the recipes against its limits.
    ///
    /// DKIM2 signing also checks the result itself. It rebuilds the original from the recipes, and
    /// stops with [`SignatureError::RevisionMismatch`](crate::SignatureError::RevisionMismatch) when
    /// that isn't the message that the last signer signed. A message with no Message-Instance has
    /// no hashes to compare with, so there signing can't find a wrong `original`.
    ///
    /// When the body changed, the From field usually has to change too (draft-12 §11.2). This
    /// function doesn't check that, because it doesn't know the signing domain. DKIM2 signing stops
    /// with [`SignatureError::FromUnchanged`](crate::SignatureError::FromUnchanged).
    ///
    /// # Parameters
    ///
    /// - `original`: the whole message as it arrived, before any change: the header section, the
    ///   empty line and the body, with CRLF at the end of each line. A message with no empty line
    ///   has no body.
    /// - `edited`: the whole message as it goes out, in the same form. It needs no field that
    ///   signing adds.
    /// - `earlier_body`: whether the result holds the earlier lines of a changed body or asks for a
    ///   null body recipe.
    /// - `form`: the form of the values in [`header_fields`](Revision::header_fields). Pass the one
    ///   of [`SigningOptions::field_form`](crate::SigningOptions::field_form). It says nothing about
    ///   the two messages.
    ///
    /// A milter can append the header fields, the empty line and the body chunks to one buffer as
    /// they arrive, so it needs no second copy of the original. It ends each field with CRLF, and
    /// writes CRLF for each line break inside a folded value.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-260 | `original` | Each earlier value of a name whose fields differ holds a CR or an LF only in a fold, a CRLF before white space | [`revision.header_field_break`](RevisionError::HeaderFieldBreak), which names the field | DK2-014, draft-12 §5.1 | API-260 |
    /// | VAL-261 | `original` | With [`EarlierBody::Lines`], no line of the body that counts as replaced holds a bare CR or LF | [`revision.body_line_break`](RevisionError::BodyLineBreak), which names the line | DK2-014, draft-12 §5.2 | API-261 |
    ///
    /// Requirements: DK2-014, SAF-004.
    pub fn between(
        original: &[u8],
        edited: &[u8],
        earlier_body: EarlierBody,
        form: FieldForm,
    ) -> Result<Revision, RevisionError> {
        unimplemented!()
    }
}

/// Why [`Revision::between`] can't describe the changes: no string of a recipe can hold a CR or an
/// LF (draft-12 §5). Available with the `unstable-dkim2` feature.
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `revision.header_field_break` | [`HeaderFieldBreak`](Self::HeaderFieldBreak) | [`Revision::between`] | VAL-260 | DK2-014 |
/// | `revision.body_line_break` | [`BodyLineBreak`](Self::BodyLineBreak) | [`Revision::between`] | VAL-261 | DK2-014 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevisionError {
    /// `revision.header_field_break`: the fields of a name changed, and one of its earlier values
    /// holds a bare CR or LF. [`EarlierBody::Null`] doesn't help, because a header recipe can't be
    /// null (draft-12 §5.1). Send the message with the fields of that name as they arrived, or
    /// without a DKIM2 signature.
    HeaderFieldBreak {
        /// The name of the fields, in lowercase.
        name: String,
    },
    /// `revision.body_line_break`: a line of the original body that the edited message doesn't
    /// hold has a bare CR or LF in it. Keep that line, or ask for [`EarlierBody::Null`].
    BodyLineBreak {
        /// The line in the body of the original, counted from 1.
        line: u64,
    },
}

impl RevisionError {
    /// The error's code, such as `revision.body_line_break` (STB-001).
    pub fn code(&self) -> &'static str {
        unimplemented!()
    }
}

impl core::fmt::Display for RevisionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        unimplemented!()
    }
}

impl core::error::Error for RevisionError {}
