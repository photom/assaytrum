//! The rules of [`Revision`], the changes that a Reviser describes (VAL-242 to VAL-245). They keep
//! out what no recipe can hold (draft-12 §5.1, §5.2).

use crate::dkim2::header_hash::rule_for;
use crate::dkim2::signing::options::{BodyRevision, EarlierLines, FieldRevision, Revision};
use crate::header::is_field_name;
use crate::{LineBreak, SignaturePlace, SigningOptionsError};
use std::collections::BTreeSet;

/// Checks the rules of `revision`, whose values fold with `folds`, in the order of the validation
/// table of [`Signing::new`](crate::Signing::new), and gives the error of the first rule broken.
pub(in crate::sign) fn validate(
    revision: &Revision,
    folds: LineBreak,
) -> Result<(), SigningOptionsError> {
    if let Some(BodyRevision::Earlier(runs)) = &revision.body {
        check_unchanged(runs)?;
        check_replaced(runs)?;
    }
    check_names(&revision.header_fields)?;
    check_values(&revision.header_fields, folds)
}

/// Checks that each `Unchanged` run of `runs` starts after the one before it, from line 1 on, and
/// ends no earlier than it starts (VAL-242, draft-12 §5.2).
fn check_unchanged(runs: &[EarlierLines]) -> Result<(), SigningOptionsError> {
    let mut before = 0;
    for (index, run) in runs.iter().enumerate() {
        let EarlierLines::Unchanged { first, last } = run else {
            continue;
        };
        if *first <= before || last < first {
            let place = SignaturePlace::Dkim2EarlierLines { index };
            return Err(SigningOptionsError::RevisionInvalid { place });
        }
        before = *last;
    }
    Ok(())
}

/// Checks that each `Replaced` run of `runs` has a line, and that no line holds a CR or an LF
/// (VAL-243, draft-12 §5, §5.2).
fn check_replaced(runs: &[EarlierLines]) -> Result<(), SigningOptionsError> {
    for (index, run) in runs.iter().enumerate() {
        let EarlierLines::Replaced(lines) = run else {
            continue;
        };
        let mut fits = !lines.is_empty();
        for line in lines {
            fits &= !line.contains(&b'\r') && !line.contains(&b'\n');
        }
        if !fits {
            let place = SignaturePlace::Dkim2EarlierLines { index };
            return Err(SigningOptionsError::RevisionInvalid { place });
        }
    }
    Ok(())
}

/// Checks that each name of `fields` is a `field-name`, that DKIM2 signs the fields it names, and
/// that no earlier entry has it in any case (VAL-244, draft-12 §5.1).
fn check_names(fields: &[FieldRevision]) -> Result<(), SigningOptionsError> {
    let mut earlier = BTreeSet::new();
    for (index, field) in fields.iter().enumerate() {
        let name = &field.name;
        if !is_field_name(name)
            || rule_for(name.as_bytes()).is_some()
            || !earlier.insert(name.to_ascii_lowercase())
        {
            let place = SignaturePlace::Dkim2FieldRevision { index };
            return Err(SigningOptionsError::RevisionInvalid { place });
        }
    }
    Ok(())
}

/// Checks that each earlier value of `fields` holds a CR or an LF only in a fold, as `folds`
/// writes it, which the recipe leaves out (VAL-245, draft-12 §5.1).
fn check_values(fields: &[FieldRevision], folds: LineBreak) -> Result<(), SigningOptionsError> {
    for (index, field) in fields.iter().enumerate() {
        for value in &field.earlier_values {
            if !breaks_only_in_folds(value, folds) {
                let place = SignaturePlace::Dkim2FieldRevision { index };
                return Err(SigningOptionsError::RevisionInvalid { place });
            }
        }
    }
    Ok(())
}

/// Whether each CR and LF of `value` belongs to a fold: the line break `folds` before WSP
/// (RFC 5322 §2.2.3, STR-008).
pub(in crate::sign) fn breaks_only_in_folds(value: &[u8], folds: LineBreak) -> bool {
    let mut rest = value;
    while let Some((octet, after)) = rest.split_first() {
        rest = match (folds, octet, after) {
            (LineBreak::Crlf, b'\r', [b'\n', line @ ..]) | (LineBreak::Lf, b'\n', line)
                if matches!(line, [b' ' | b'\t', ..]) =>
            {
                line
            }
            (_, b'\r' | b'\n', _) => return false,
            _ => after,
        };
    }
    true
}

#[cfg(test)]
mod tests {
    use crate::dkim2::signing::options::{
        BodyRevision, Dkim2Signer, Dkim2Signing, EarlierLines, FieldRevision, Revision,
    };
    use crate::{
        Algorithm, FieldForm, LeadingSpace, LineBreak, SignaturePlace, SignerStatement, Signing,
        SigningOptions, SigningOptionsError, VerificationTime,
    };

    /// What `Signing::new` gives for DKIM2 signing with `revision`, alone.
    fn created(revision: Revision) -> Result<Signing, SigningOptionsError> {
        folded(revision, LineBreak::Crlf)
    }

    /// What `Signing::new` gives for the same, with values that fold with `folds`.
    fn folded(revision: Revision, folds: LineBreak) -> Result<Signing, SigningOptionsError> {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let signer = Dkim2Signer::new(b"sel".to_vec(), statement);
        let mut signing = Dkim2Signing::new("void.test".to_owned(), vec![vec![signer]]);
        signing.next_domain = Some("next.test".to_owned());
        signing.revision = Some(revision);
        let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(0).unwrap());
        options.dkim2 = Some(signing);
        options.field_form = FieldForm {
            folds,
            leading_space: LeadingSpace::Kept,
        };
        Signing::new(options)
    }

    /// What `Signing::new` gives for an earlier body of `runs`.
    fn body(runs: Vec<EarlierLines>) -> Result<Signing, SigningOptionsError> {
        created(Revision {
            body: Some(BodyRevision::Earlier(runs)),
            header_fields: Vec::new(),
        })
    }

    /// What `Signing::new` gives for the changed `fields`, each a name and one earlier value.
    fn header(fields: &[(&str, &[u8])]) -> Result<Signing, SigningOptionsError> {
        created(changed(fields))
    }

    /// A revision that changed `fields`, each a name and one earlier value.
    fn changed(fields: &[(&str, &[u8])]) -> Revision {
        let mut revision = Revision::default();
        for (name, value) in fields {
            revision.header_fields.push(FieldRevision {
                name: (*name).to_owned(),
                earlier_values: vec![value.to_vec()],
            });
        }
        revision
    }

    /// The lines `first` to `last`, unchanged.
    fn unchanged(first: u64, last: u64) -> EarlierLines {
        EarlierLines::Unchanged { first, last }
    }

    /// Checks that `result` is the error for the run of lines at `index`.
    #[track_caller]
    fn refuses_lines(result: Result<Signing, SigningOptionsError>, index: usize) {
        let error = result.unwrap_err();
        let place = SignaturePlace::Dkim2EarlierLines { index };
        assert_eq!(error, SigningOptionsError::RevisionInvalid { place });
        assert_eq!(error.code(), "signing_options.revision_invalid");
        let message =
            format!("signing_options.revision_invalid: dkim2.revision.body[{index}] breaks ");
        assert!(error.to_string().starts_with(&message));
    }

    /// Checks that `result` is the error for the changed field at `index`.
    #[track_caller]
    fn refuses_field(result: Result<Signing, SigningOptionsError>, index: usize) {
        let error = result.unwrap_err();
        let place = SignaturePlace::Dkim2FieldRevision { index };
        assert_eq!(error, SigningOptionsError::RevisionInvalid { place });
        let message = format!(
            "signing_options.revision_invalid: dkim2.revision.header_fields[{index}] breaks "
        );
        assert!(error.to_string().starts_with(&message));
    }

    /// API-242, VAL-242, DK2-014 and draft-12 §5.2: runs of unchanged lines start at line 1 or
    /// later and ascend without overlap.
    #[test]
    fn api_242_the_unchanged_lines_ascend() {
        refuses_lines(body(vec![unchanged(5, 10), unchanged(1, 4)]), 1);
        refuses_lines(body(vec![unchanged(1, 4), unchanged(4, 10)]), 1);
        refuses_lines(body(vec![unchanged(0, 4)]), 0);
        refuses_lines(body(vec![unchanged(3, 2)]), 0);
        let added = EarlierLines::Replaced(vec![b"Old text".to_vec()]);
        assert!(body(vec![unchanged(1, 4), added, unchanged(5, 5)]).is_ok());
    }

    /// API-243, VAL-243, DK2-014 and draft-12 §5, §5.2: a run of earlier lines has a line, and
    /// no line holds a CR or an LF.
    #[test]
    fn api_243_the_replaced_lines_fit_a_step() {
        let empty = EarlierLines::Replaced(Vec::new());
        refuses_lines(body(vec![unchanged(1, 4), empty]), 1);
        for line in [b"Old\r\n".as_slice(), b"a\rb", b"a\nb"] {
            let lines = vec![b"Old text".to_vec(), line.to_vec(), Vec::new()];
            refuses_lines(
                body(vec![unchanged(1, 4), EarlierLines::Replaced(lines)]),
                1,
            );
        }
        let lines = vec![Vec::new(), vec![0xff]];
        assert!(body(vec![EarlierLines::Replaced(lines)]).is_ok());
    }

    /// API-244, VAL-244, DK2-014 and draft-12 §5.1: each changed field has a name that DKIM2
    /// signs, once.
    #[test]
    fn api_244_the_names_of_the_changed_fields() {
        for name in ["Sub ject", "", "Received", "X-Mailer", "dkim2-signature"] {
            refuses_field(header(&[("To", b" b@void.test"), (name, b" Old")]), 1);
        }
        refuses_field(header(&[("Subject", b" Old"), ("SUBJECT", b" Old")]), 1);
        assert!(header(&[("Subject", b" Old"), ("To", b" b@void.test")]).is_ok());
    }

    /// API-245, VAL-245, DK2-014 and draft-12 §5.1: an earlier value holds a CR or an LF only in
    /// a fold.
    #[test]
    fn api_245_the_earlier_values_break_only_in_folds() {
        let refused = [
            b" Old\r\n".as_slice(),
            b" Old\r\ntext",
            b" Old\n text",
            b" Old\r text",
        ];
        for value in refused {
            refuses_field(header(&[("Subject", value)]), 0);
        }
        assert!(header(&[("Subject", b" Old\r\n text\r\n\tand more")]).is_ok());
    }

    /// API-246, VAL-245, STR-008 and draft-12 §5.1: an earlier value has the folds of
    /// `field_form`, as a milter gives them.
    #[test]
    fn api_246_the_folds_have_the_field_form() {
        let revision = changed(&[("Subject", b" Old\n text\n\tand more")]);
        assert!(folded(revision, LineBreak::Lf).is_ok());
        let refused = [
            b" Old\n".as_slice(),
            b" Old\ntext",
            b" Old\r\n text",
            b" Old\r text",
        ];
        for value in refused {
            let revision = changed(&[("Subject", value)]);
            refuses_field(folded(revision, LineBreak::Lf), 0);
        }
    }
}
