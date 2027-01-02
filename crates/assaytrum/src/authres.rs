//! Authentication-Results header fields (RFC 8601).

mod dkim;
#[cfg(feature = "unstable-dkim2")]
mod dkim2;
mod dmarc;
mod parser;
mod spf;
mod values;
mod writer;

use self::parser::{authserv_id, id_and_version, payload};
use self::values::{reached, value};
use self::writer::field;
use crate::header::rebuild::{lf_offset, push_lf_value};
use crate::idna::lookup::unicode_form;
use crate::limits::as_size;
use crate::parse::write_parse_error;
use crate::{
    CheckResults, FieldForm, HeaderFieldOut, Limit, Limits, LimitsError, LineBreak, ParseError,
};
use std::borrow::Cow;

/// The verifying caller's authserv-id (AR-001).
///
/// [`AuthservId::new`] checks it, and the field is private.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthservId {
    /// The authserv-id as written, with the quotes of a quoted-string.
    id: Vec<u8>,
    /// The authserv-id without quotes and the backslash of each quoted-pair.
    name: String,
}

impl AuthservId {
    /// Makes the verifying caller's authserv-id.
    ///
    /// # Parameters
    ///
    /// - `id`: an authserv-id: a `value` of RFC 2045 §5.1, a token or a
    ///   quoted-string with its quotes. Only a quoted-string holds UTF-8 (RFC
    ///   6532), such as a U-label.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-701 | `id` | Matches `value` of RFC 2045 §5.1, a token or a quoted-string, with the UTF-8 that RFC 6532 adds to a quoted-string. It holds no fold, and no control character except a tab (RFC 5322 §4) | [`authres.authserv_id_invalid`](AuthResError::AuthservIdInvalid) | AR-001, HDR-009, RFC 8601 §2.2 | API-701 |
    /// | VAL-702 | `id` | Each A-label in it converts to a U-label | [`authres.authserv_id_invalid`](AuthResError::AuthservIdInvalid) | AR-005, RFC 8601 §5 | API-702 |
    ///
    /// Requirements: AR-001.
    pub fn new(id: &[u8]) -> Result<AuthservId, AuthResError> {
        let invalid = AuthResError::AuthservIdInvalid;
        for octet in id {
            if octet.is_ascii_control() && *octet != b'\t' {
                return Err(invalid);
            }
        }
        // The octets of a character stay together (RFC 6532 §3.2), so no quoted-pair parts them.
        if core::str::from_utf8(id).is_err() {
            return Err(invalid);
        }
        let Ok(Some((unquoted, end))) = value(id, 0) else {
            return Err(invalid);
        };
        let Ok(name) = core::str::from_utf8(&unquoted) else {
            return Err(invalid);
        };
        if end != id.len() || unicode_form(name).is_none() {
            return Err(invalid);
        }
        Ok(AuthservId {
            id: id.to_vec(),
            name: name.to_owned(),
        })
    }

    /// The authserv-id as [`AuthservId::new`] took it.
    ///
    /// Requirements: AR-001.
    pub fn as_bytes(&self) -> &[u8] {
        &self.id
    }

    /// Whether `other`, an authserv-id without its quotes, is this one: it has the same labels,
    /// where an A-label counts as its U-label and ASCII letters have no case (ADR 0116).
    fn is(&self, other: &[u8]) -> bool {
        // The parser gives an authserv-id only in UTF-8.
        let Ok(other) = core::str::from_utf8(other) else {
            return false;
        };
        let (mut own, mut others) = (self.name.split('.'), other.split('.'));
        loop {
            match (own.next(), others.next()) {
                (None, None) => return true,
                (Some(label), Some(other)) if same_label(label, other) => {}
                _ => return false,
            }
        }
    }
}

/// Whether `one` and `other` are the same label without regard to the case of ASCII letters, where
/// an A-label counts as its U-label.
fn same_label(one: &str, other: &str) -> bool {
    u_label(one).eq_ignore_ascii_case(&u_label(other))
}

/// The U-label that `label` encodes, when `label` is an A-label (RFC 8601 §5), or `label` as
/// written.
fn u_label(label: &str) -> String {
    match unicode_form(label) {
        Some(form) => form,
        None => label.to_owned(),
    }
}

/// An Authentication-Results header field (RFC 8601): writing one from
/// results, reading one or only its version, and telling whether one carries the
/// verifying caller's authserv-id.
///
/// [`AuthenticationResults::parse`] builds the value, and the verifying caller
/// reads its fields. Comments don't appear in these types.
///
/// Whoever wrote the field chose these values. `authserv_id`, each `reason`
/// and each property value can hold control characters, CR and LF included,
/// because a quoted-string takes any ASCII character after a backslash (RFC
/// 5322 §4.1). Escape a value before you write it to a log or a header field.
///
/// | Rule | Requirements |
/// |---|---|
/// | [`generate`](Self::generate) writes one result for each SPF identity, each DKIM signature up to `dkim_signature_count`, DKIM2 and DMARC, and maps each typed reason to one result value | AR-006, [ADR 0056](https://github.com/photom/assaytrum/blob/main/docs/adr/0056-authentication-results-map-each-typed-reason-to-one-result-value.md) |
/// | [`generate`](Self::generate) writes one result for all the DKIM signatures after `dkim_signature_count`, and leaves out a property with a value over 320 octets, so a sender can't make the field too large | AR-006, [ADR 0114](https://github.com/photom/assaytrum/blob/main/docs/adr/0114-a-generated-authentication-results-field-has-one-result-for-the-dkim-signatures-past-the-limit-and-no-value-over-320-octets.md) |
/// | [`generate`](Self::generate) builds each `reason` and comment from the typed reasons, so it works at every trace level | AR-002 |
/// | [`generate`](Self::generate) writes `dkim2=none` for a message without DKIM2 fields, when the results hold DKIM2 | AR-004 |
/// | [`generate`](Self::generate) puts the text of a DKIM2 result other than PASS and NONE in a comment, escaped, in ASCII and up to 400 characters | AR-004, [ADR 0117](https://github.com/photom/assaytrum/blob/main/docs/adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md) |
/// | [`generate`](Self::generate) adds a comment that says time checks were off, when they were | TIM-005 |
/// | [`carries_authserv_id`](Self::carries_authserv_id) compares after converting A-labels to U-labels, as RFC 8601 §5 asks for internationalized messages, and without regard to the case of ASCII letters, so a field that names the verifying caller's ID in any of these forms matches | AR-005, [ADR 0116](https://github.com/photom/assaytrum/blob/main/docs/adr/0116-an-authentication-results-field-carries-an-authserv-id-that-is-equal-without-regard-to-ascii-case-and-a-labels.md) |
/// | [`parse_version`](Self::parse_version) reads a field up to its version, so it also gives the version of a field that this version of the grammar doesn't match | AR-008, [ADR 0148](https://github.com/photom/assaytrum/blob/main/docs/adr/0148-a-function-gives-the-version-of-an-authentication-results-field-and-reads-nothing-after-it.md) |
/// | assaytrum deletes no field. The verifying caller decides whether to delete a field that carries its authserv-id or has a version that the caller doesn't support | AR-005, AR-008, GEN-006 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthenticationResults {
    /// The authserv-id, without the quotes of a quoted-string (HDR-009).
    pub authserv_id: Vec<u8>,
    /// `authres-version`, as its digits (RFC 8601 §2.2).
    pub version: Option<String>,
    /// Each result, in order. Empty for `none` (RFC 8601 §2.2).
    pub results: Vec<MethodResult>,
}

impl AuthenticationResults {
    /// Writes an Authentication-Results field from the results of a check.
    ///
    /// [Authentication-Results](https://github.com/photom/assaytrum/blob/main/docs/reference/design/authentication-results.md)
    /// gives the order of the results, the result value and `reason` for each
    /// typed reason, the properties, the comments, and how values are quoted
    /// and folded.
    ///
    /// Each parameter is valid by its type, so the function has no rule to
    /// check (ARH-008).
    ///
    /// The verifying caller puts the field above the header section (RFC 8601
    /// §4.1). If the line below the field starts with a space or a tab, that
    /// line becomes part of the field (RFC 5322 §2.2.3), and a sender can add
    /// a result with it, such as ` ; dmarc=pass`. This function doesn't see
    /// the message, so the verifying caller reads
    /// [`CheckResults::first_line_folded`] first
    /// ([ADR 0129](https://github.com/photom/assaytrum/blob/main/docs/adr/0129-signing-stops-and-a-check-says-so-when-the-first-line-of-the-header-section-starts-with-a-space-or-a-tab.md)).
    /// When it is `Some(true)`, the caller refuses the message, or puts
    /// another field between the two. When it is `None`, the check took no
    /// header section, and the caller looks at the line itself.
    ///
    /// The comment of a `dkim2` result can name a recipient, also one of a
    /// blind copy. A caller that delivers one copy of the message to several
    /// recipients can set the `text` of the DKIM2 result to `None` first
    /// ([ADR 0117](https://github.com/photom/assaytrum/blob/main/docs/adr/0117-a-dkim2-result-other-than-pass-carries-a-text-and-its-authentication-results-comment-shows-it-in-ascii-up-to-400-characters.md)).
    ///
    /// # Parameters
    ///
    /// - `results`: the results of a check.
    /// - `id`: the verifying caller's authserv-id.
    /// - `form`: the form of the value.
    ///
    /// Requirements: AR-001, AR-002, AR-004, AR-006, AR-007, TIM-005, STR-009.
    pub fn generate(results: &CheckResults, id: &AuthservId, form: FieldForm) -> HeaderFieldOut {
        let mut written = Vec::new();
        if let Some(result) = &results.spf_helo {
            written.push(spf::spf(result));
        }
        if let Some(result) = &results.spf_mail_from {
            written.push(spf::spf(result));
        }
        if let Some(results) = &results.dkim {
            written.extend(dkim::dkim(results));
        }
        #[cfg(feature = "unstable-dkim2")]
        if let Some(result) = &results.dkim2 {
            written.push(dkim2::dkim2(result));
        }
        if let Some(result) = &results.dmarc {
            written.push(dmarc::dmarc(result));
        }
        let comment = match results.time_checks {
            true => None,
            false => Some("time checks off"),
        };
        field(id, comment, &written, form)
    }

    /// Reads one Authentication-Results field.
    ///
    /// # Parameters
    ///
    /// - `value`: the value of one Authentication-Results field: the octets
    ///   after the colon, without the line ending that ends the field.
    /// - `form`: the form of the value, whose folds are CRLF or LF with white
    ///   space after it. A removed leading space makes no difference, because
    ///   white space may stand before the authserv-id.
    /// - `limits`: the limits that apply: `header_field_size` and
    ///   `comment_depth`.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-709 | `limits` | Each limit within its range, and `header_field_size` at most `header_section_size`, as [`Limits::validate`](crate::Limits::validate) checks them | [`authres.limits_invalid`](AuthResError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-709 |
    /// | VAL-710 | `value` | At most `header_field_size` octets | [`authres.syntax`](AuthResError::Syntax), naming the limit | SAF-002 | API-710 |
    /// | VAL-711 | `value` | Matches `authres-payload` of RFC 8601 §2.2, with the folds that `form` says | [`authres.syntax`](AuthResError::Syntax), with the rule and the offset in `value` as given | HDR-009, PAR-001, STR-008 | ARH-001 to ARH-007, ARH-058 |
    /// | VAL-712 | `value` | Comments nest at most `comment_depth` levels | [`authres.syntax`](AuthResError::Syntax), naming the limit | HDR-011 | API-712 |
    ///
    /// Requirements: AR-003, HDR-009.
    pub fn parse(
        value: &[u8],
        form: FieldForm,
        limits: &Limits,
    ) -> Result<AuthenticationResults, AuthResError> {
        let depth = depth_within(value, limits)?;
        match payload(&crlf_folds(value, form), depth) {
            Ok(results) => Ok(results),
            Err(error) => Err(AuthResError::Syntax(as_given(error, value, form))),
        }
    }

    /// Tells whether one Authentication-Results field carries the verifying
    /// caller's authserv-id.
    ///
    /// Two authserv-ids match when they have the same labels, where an A-label
    /// counts as its U-label and the case of ASCII letters doesn't count
    /// ([ADR 0116](https://github.com/photom/assaytrum/blob/main/docs/adr/0116-an-authentication-results-field-carries-an-authserv-id-that-is-equal-without-regard-to-ascii-case-and-a-labels.md)).
    /// The field is read up to its authserv-id, so a field that breaks the
    /// grammar after it still matches.
    ///
    /// A field whose authserv-id doesn't parse can't be matched. The error says
    /// so, and the verifying caller decides what to do with the field
    /// (GEN-006). Keeping such a field lets a sender put in a field that a more
    /// tolerant reader trusts.
    ///
    /// # Parameters
    ///
    /// - `value`, `form`: as for [`parse`](Self::parse).
    /// - `id`: the verifying caller's authserv-id.
    /// - `limits`: the limits that apply: `header_field_size` and
    ///   `comment_depth`.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-720 | `limits`, `value` | The rules of VAL-709 and VAL-710, and those of VAL-711 and VAL-712 up to the authserv-id | [`authres.limits_invalid`](AuthResError::LimitsInvalid) or [`authres.syntax`](AuthResError::Syntax) | AR-005 | API-720 |
    ///
    /// Requirements: AR-005.
    pub fn carries_authserv_id(
        value: &[u8],
        form: FieldForm,
        id: &AuthservId,
        limits: &Limits,
    ) -> Result<bool, AuthResError> {
        let depth = depth_within(value, limits)?;
        match authserv_id(&crlf_folds(value, form), depth) {
            Ok((written, _)) => Ok(id.is(&written)),
            Err(error) => Err(AuthResError::Syntax(as_given(error, value, form))),
        }
    }

    /// Reads the version of one Authentication-Results field.
    ///
    /// The version stands after the authserv-id. This function gives its
    /// digits as written, or `None` for a field without a version, which means
    /// version 1 (RFC 8601 §2.2). It reads the field up to those digits, so it
    /// also gives the version of a field that breaks the grammar after it, or
    /// that another version of the specification defines
    /// ([ADR 0148](https://github.com/photom/assaytrum/blob/main/docs/adr/0148-a-function-gives-the-version-of-an-authentication-results-field-and-reads-nothing-after-it.md)).
    /// Printable text in place of the digits, such as `v2`, breaks the grammar
    /// and still counts as no version.
    ///
    /// A field whose beginning can't be read gives an error and never `None`.
    /// Its authserv-id or a comment before the version doesn't parse, or an
    /// octet stands there that fits nowhere, such as a CR without LF. The
    /// verifying caller decides what to do with the field (GEN-006). Keeping
    /// such a field lets a sender hide a version that a more tolerant reader
    /// finds.
    ///
    /// # Parameters
    ///
    /// - `value`, `form`: as for [`parse`](Self::parse).
    /// - `limits`: the limits that apply: `header_field_size` and
    ///   `comment_depth`.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-721 | `limits`, `value` | The rules of VAL-709 and VAL-710, and those of VAL-711 and VAL-712 up to the version | [`authres.limits_invalid`](AuthResError::LimitsInvalid) or [`authres.syntax`](AuthResError::Syntax) | AR-008 | API-721 |
    ///
    /// Requirements: AR-008.
    pub fn parse_version(
        value: &[u8],
        form: FieldForm,
        limits: &Limits,
    ) -> Result<Option<String>, AuthResError> {
        let depth = depth_within(value, limits)?;
        match id_and_version(&crlf_folds(value, form), depth) {
            Ok((_, version, _)) => Ok(version),
            Err(error) => Err(AuthResError::Syntax(as_given(error, value, form))),
        }
    }
}

/// The levels that comments may nest under `limits`, once `limits` hold their own rules and
/// `value` is no longer than a field may be (VAL-709, VAL-710).
fn depth_within(value: &[u8], limits: &Limits) -> Result<usize, AuthResError> {
    if let Err(error) = limits.validate() {
        return Err(AuthResError::LimitsInvalid(error));
    }
    let size = as_size(limits.header_field_size);
    if value.len() > size {
        let error = reached("authres-payload", size, Limit::HeaderFieldSize);
        return Err(AuthResError::Syntax(error));
    }
    Ok(as_size(limits.comment_depth))
}

/// `value`, given in the form `form`, with CRLF for each fold, as the parser reads it (STR-008).
fn crlf_folds(value: &[u8], form: FieldForm) -> Cow<'_, [u8]> {
    match form.folds {
        LineBreak::Crlf => Cow::Borrowed(value),
        LineBreak::Lf => {
            let mut folded = Vec::with_capacity(value.len());
            push_lf_value(value, &mut folded);
            Cow::Owned(folded)
        }
    }
}

/// `error` of the text that [`crlf_folds`] gave, with its offset in `value` (PAR-001).
fn as_given(mut error: ParseError, value: &[u8], form: FieldForm) -> ParseError {
    if form.folds == LineBreak::Lf {
        error.offset = lf_offset(value, error.offset);
    }
    error
}

/// One result of an Authentication-Results field (RFC 8601 §2.2). The names are as the field
/// writes them, in any case.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MethodResult {
    /// The method, such as `dkim`.
    pub method: String,
    /// The method version, as its digits.
    pub method_version: Option<String>,
    /// The result value, such as `pass`.
    pub result: String,
    /// The reason's value, without the quotes of a quoted-string (AR-002).
    pub reason: Option<Vec<u8>>,
    /// Each property, in order.
    pub properties: Vec<Property>,
}

/// One property of a result (RFC 8601 §2.2). The names are as the field writes them, in any
/// case.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Property {
    /// The property type, such as `header`.
    pub ptype: String,
    /// The property, such as `d`.
    pub property: String,
    /// The value, without the quotes of a quoted-string. An address keeps the
    /// quotes of its local part, as in `"a b"@void.test`.
    pub value: Vec<u8>,
}

/// The error of [`AuthservId::new`], [`AuthenticationResults::parse`],
/// [`AuthenticationResults::carries_authserv_id`] and
/// [`AuthenticationResults::parse_version`] (AR-003, AR-005, AR-008).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `authres.limits_invalid` | [`LimitsInvalid`](Self::LimitsInvalid) | [`AuthenticationResults::parse`], [`AuthenticationResults::carries_authserv_id`], [`AuthenticationResults::parse_version`] | VAL-709, VAL-720, VAL-721 | PAR-004 |
/// | `authres.authserv_id_invalid` | [`AuthservIdInvalid`](Self::AuthservIdInvalid) | [`AuthservId::new`] | VAL-701, VAL-702 | AR-001, AR-005 |
/// | `authres.syntax` | [`Syntax`](Self::Syntax) | [`AuthenticationResults::parse`], [`AuthenticationResults::carries_authserv_id`], [`AuthenticationResults::parse_version`] | VAL-710 to VAL-712, VAL-720, VAL-721 | HDR-009, PAR-001 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthResError {
    /// `authres.limits_invalid`: limits that break a rule of their `validate` method.
    LimitsInvalid(LimitsError),
    /// `authres.authserv_id_invalid`: an authserv-id that isn't a `value`, or
    /// holds a bad A-label.
    AuthservIdInvalid,
    /// `authres.syntax`: a field value that doesn't parse, or reaches a limit.
    Syntax(ParseError),
}

impl AuthResError {
    /// The error's code, such as `authres.syntax` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            AuthResError::LimitsInvalid(_) => "authres.limits_invalid",
            AuthResError::AuthservIdInvalid => "authres.authserv_id_invalid",
            AuthResError::Syntax(_) => "authres.syntax",
        }
    }
}

impl core::fmt::Display for AuthResError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            AuthResError::LimitsInvalid(error) => write!(f, "{code}: {error}"),
            AuthResError::AuthservIdInvalid => {
                write!(f, "{code}: no token or quoted-string, or a bad A-label")
            }
            AuthResError::Syntax(error) => {
                write!(f, "{code}: ")?;
                write_parse_error(f, error)
            }
        }
    }
}

impl std::error::Error for AuthResError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AuthResError::LimitsInvalid(error) => Some(error),
            AuthResError::AuthservIdInvalid | AuthResError::Syntax(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "unstable-dkim2")]
    use super::dkim2::tests::result as dkim2_result;
    use super::spf::tests::{SENDER, spf_result};
    use super::values::broken;
    use super::{AuthResError, AuthenticationResults, AuthservId, dkim, dmarc};
    use crate::{
        CheckResults, Data, DkimReason, DkimResults, DmarcOutcome, DmarcReason, DmarcResult,
        Domain, FieldForm, LeadingSpace, Limit, Limits, LimitsError, LineBreak, ParseError,
        PolicyTag, PolicyTagName, QuestionType, SpfIdentity, SpfOutcome, SpfReason, SpfResult,
    };
    #[cfg(feature = "unstable-dkim2")]
    use crate::{Dkim2Reason, Dkim2Result, Dkim2State, Position};

    /// The form of a value that a milter gets, with its leading space.
    const MILTER: FieldForm = FieldForm {
        folds: LineBreak::Lf,
        leading_space: LeadingSpace::Kept,
    };

    /// The error of `value` with `limits`, whose text starts with its code.
    fn error(value: &[u8], limits: &Limits) -> AuthResError {
        let error = AuthenticationResults::parse(value, FieldForm::default(), limits).unwrap_err();
        let text = error.to_string();
        assert!(text.starts_with(&format!("{}: ", error.code())), "{text}");
        error
    }

    /// An `authres.syntax` of `rule` at `offset`, where the input reached `limit`.
    fn reached(rule: &str, offset: u64, limit: Limit) -> AuthResError {
        AuthResError::Syntax(ParseError {
            rule: rule.to_owned(),
            offset,
            input: "Authentication-Results field".to_owned(),
            limit: Some(limit),
        })
    }

    /// AR-001, RFC 8601 §2.2 with RFC 2045 §5.1 and RFC 6532 §3.2, and RFC 5322 §4.
    #[test]
    fn api_701_an_authserv_id_is_a_value() {
        for id in [
            "mx.void.test",
            "\"mx void.test\"",
            "\"例え.test\"",
            "\"a\\\"\tb\"",
        ] {
            let made = AuthservId::new(id.as_bytes()).unwrap();
            assert_eq!(made.as_bytes(), id.as_bytes());
        }
        let invalid: [&[u8]; 10] = [
            b"",
            b"mx void.test",
            b" mx.void.test",
            b"mx.void.test;",
            b"\"mx.void.test",
            b"\"mx\r\n void.test\"",
            b"\"mx\\\n\"",
            b"\"mx\xFF\"",
            b"\"\xC3\\\xA9\"",
            "例え.test".as_bytes(),
        ];
        for id in invalid {
            let error = AuthservId::new(id).unwrap_err();
            assert_eq!(error, AuthResError::AuthservIdInvalid, "{id:?}");
            assert_eq!(error.code(), "authres.authserv_id_invalid");
            let text = error.to_string();
            assert!(text.starts_with("authres.authserv_id_invalid: "), "{text}");
        }
    }

    /// AR-005, RFC 8601 §5 and RFC 5891 §5.3: each A-label converts to a U-label.
    #[test]
    fn api_702_a_bad_a_label() {
        assert!(AuthservId::new(b"mx.xn--r8jz45g.test").is_ok());
        for id in ["xn--.test", "mx.XN--ls8h.test", "\"xn--.test\""] {
            let error = AuthservId::new(id.as_bytes()).unwrap_err();
            assert_eq!(error, AuthResError::AuthservIdInvalid, "{id}");
        }
    }

    /// PAR-004: `parse` checks the limits first.
    #[test]
    fn api_709_limits_out_of_range() {
        let limits = Limits {
            comment_depth: 0,
            ..Limits::default()
        };
        let limit = Limit::CommentDepth;
        let error = error(b"mx.void.test; none", &limits);
        let expected = AuthResError::LimitsInvalid(LimitsError::OutOfRange { limit });
        assert_eq!(error, expected);
        let id = AuthservId::new(b"mx.void.test").unwrap();
        let value = b"mx.void.test; none";
        let carries = AuthenticationResults::carries_authserv_id(value, MILTER, &id, &limits);
        assert_eq!(carries, Err(expected.clone()));
        let version = AuthenticationResults::parse_version(value, MILTER, &limits);
        assert_eq!(version, Err(expected));
        assert_eq!(error.code(), "authres.limits_invalid");
        let source = std::error::Error::source(&error).unwrap();
        assert!(source.to_string().contains("comment_depth"), "{source}");
    }

    /// SAF-002: a value of `header_field_size` octets parses, and one octet more doesn't.
    #[test]
    fn api_710_a_value_over_header_field_size() {
        let limits = Limits {
            header_field_size: 64,
            ..Limits::default()
        };
        let mut value = b"void.test; none".to_vec();
        value.resize(64, b' ');
        assert!(AuthenticationResults::parse(&value, FieldForm::default(), &limits).is_ok());
        value.resize(100, b' ');
        let expected = reached("authres-payload", 64, Limit::HeaderFieldSize);
        let error = error(&value, &limits);
        assert_eq!(error, expected);
        assert_eq!(error.code(), "authres.syntax");
        assert!(error.to_string().contains("header_field_size"), "{error}");
    }

    /// HDR-011, RFC 5322 §3.2.2: comments nest to `comment_depth` and no deeper.
    #[test]
    fn api_712_comments_over_comment_depth() {
        let limits = Limits {
            comment_depth: 2,
            ..Limits::default()
        };
        assert!(
            AuthenticationResults::parse(b"void.test (a (b)); none", FieldForm::default(), &limits)
                .is_ok()
        );
        let error = error(b"void.test (a (b (c))); none", &limits);
        assert_eq!(error, reached("comment", 16, Limit::CommentDepth));
    }

    /// AR-003, STR-008, HDR-012 and PAR-001: the folds of a field from a milter are LF, and an
    /// error gives its offset in the value as given.
    #[test]
    fn arh_058_fields_from_a_milter() {
        let limits = Limits::default();
        for (value, count) in [
            (" void.test;\r\n spf=pass smtp.mailfrom=sender.test", 1),
            (
                " void.test;\r\n auth=pass (cram-md5) smtp.auth=a@b.test;\r\n\tspf=pass",
                2,
            ),
            (
                " foo.void.test (foobar) 1 (baz);\r\n dkim (a) / 1 (b)\r\n = (c) fail\r\n policy.a=1",
                1,
            ),
        ] {
            let folded =
                AuthenticationResults::parse(value.as_bytes(), FieldForm::default(), &limits);
            let expected = folded.unwrap();
            assert_eq!(expected.results.len(), count);
            let value = value.replace("\r\n", "\n");
            let read = AuthenticationResults::parse(value.as_bytes(), MILTER, &limits);
            assert_eq!(read.unwrap(), expected);
            let removed = FieldForm {
                leading_space: LeadingSpace::Removed,
                ..MILTER
            };
            let read =
                AuthenticationResults::parse(value.trim_start().as_bytes(), removed, &limits);
            assert_eq!(read.unwrap(), expected);
        }
        let lf = "void.test (a\n b);\n spf";
        let crlf = lf.replace('\n', "\r\n");
        for (value, form, rule, offset) in [
            (lf, FieldForm::default(), "comment", 12),
            (lf, MILTER, "methodspec", 22),
            (crlf.as_str(), MILTER, "comment", 12),
            (crlf.as_str(), FieldForm::default(), "methodspec", 24),
        ] {
            let error = AuthenticationResults::parse(value.as_bytes(), form, &limits).unwrap_err();
            assert_eq!(
                error,
                AuthResError::Syntax(broken(rule, offset)),
                "{value:?}"
            );
        }
    }

    /// Whether the field value `value` in the form of a milter carries the authserv-id `id`.
    fn carries(value: &[u8], id: &str) -> Result<bool, AuthResError> {
        let id = AuthservId::new(id.as_bytes()).unwrap();
        AuthenticationResults::carries_authserv_id(value, MILTER, &id, &Limits::default())
    }

    /// AR-005, ADR 0116, RFC 8601 §5 and RFC 4343 §3: the case of ASCII letters, the form of an
    /// IDN label and what follows the authserv-id make no difference.
    #[test]
    fn arh_010_011_059_fields_that_carry_the_own_authserv_id() {
        let (own, idn) = ("mx.void.test", "mx.xn--r8jz45g.test");
        let cases: [(&[u8], &str, bool); 15] = [
            (b" mx.void.test; none", own, true),
            (b" other.test; none", own, false),
            (b"MX.Void.TEST; none", own, true),
            (b" (a)\n \"mx.\\void.test\" 1; none", own, true),
            (b"mx.void.test; spf", own, true),
            (b"mx.void.test; \xFF", own, true),
            (b"mx.void.test.; none", own, false),
            (b"void.test; none", own, false),
            (b"mx.void; none", own, false),
            (b"mx.void.test.other.test; none", own, false),
            (b"xn--.void.test; none", own, false),
            ("\"MX.例え.test\"; none".as_bytes(), idn, true),
            (b"mx.XN--R8JZ45G.test; none", idn, true),
            (b"mx.xn--r8jz45g.test; none", "\"mx.例え.test\"", true),
            (b"mx.void.test; none", "\"mx.void.test\"", true),
        ];
        for (value, id, expected) in cases {
            let shown = String::from_utf8_lossy(value);
            assert_eq!(carries(value, id), Ok(expected), "{shown}");
        }
    }

    /// AR-005, SAF-002 and PAR-001: a field with no readable authserv-id gives an error.
    #[test]
    fn api_720_a_field_with_no_authserv_id() {
        let utf8 = AuthResError::Syntax(broken("UTF8-non-ascii", 10));
        for (value, expected) in [
            (
                &b"; none"[..],
                AuthResError::Syntax(broken("authserv-id", 0)),
            ),
            (b"(a\n b) \"\xC3\xA9\xFF\"; none", utf8),
            (
                &[b'a'; 65_537],
                reached("authres-payload", 65_536, Limit::HeaderFieldSize),
            ),
        ] {
            assert_eq!(carries(value, "mx.void.test"), Err(expected));
        }
    }

    /// The version of the field value `value` in the form of a milter, with `limits`.
    fn version(value: &[u8], limits: &Limits) -> Result<Option<String>, AuthResError> {
        AuthenticationResults::parse_version(value, MILTER, limits)
    }

    /// AR-008, RFC 8601 §2.2, §2.6 and §5: a version is the digits after the authserv-id and CFWS,
    /// and what follows it makes no difference.
    #[test]
    fn arh_065_the_version_of_a_field() {
        let limits = Limits::default();
        let cases: [(&[u8], Option<&str>); 9] = [
            (b"other.test 2; spf=pass", Some("2")),
            (b"(a)\n \"other.test\" (b) 2 new=format", Some("2")),
            (b"other.test 01; none", Some("01")),
            (b"other.test 2x; none", Some("2")),
            (b"other.test (\xFF) 2; \xFF", Some("2")),
            (b"other.test", None),
            (b"other.test; 2", None),
            (b"other.test v2; none", None),
            (b"spf=pass smtp.mailfrom=a.test", None),
        ];
        for (value, expected) in cases {
            let shown = String::from_utf8_lossy(value);
            let read = version(value, &limits).unwrap();
            assert_eq!(read.as_deref(), expected, "{shown}");
        }
    }

    /// AR-008, RFC 8601 §2.2 and RFC 5322 §2.2: an octet that fits nowhere before the version gives
    /// an error, because another reader may still find a version there.
    #[test]
    fn arh_066_an_octet_that_hides_the_version() {
        let cases: [(&[u8], usize); 5] = [
            (b"\"other.test\"2; none", 12),
            (b"other.test \r2; none", 11),
            (b"other.test\r\n 2; none", 10),
            (b"other.test \x002; none", 11),
            ("other.test \u{A0}2; none".as_bytes(), 11),
        ];
        for (value, offset) in cases {
            let expected = AuthResError::Syntax(broken("authres-payload", offset));
            let shown = String::from_utf8_lossy(value);
            assert_eq!(
                version(value, &Limits::default()),
                Err(expected),
                "{shown:?}"
            );
        }
    }

    /// AR-008, SAF-002, HDR-011 and PAR-001: a field whose beginning can't be read gives an error,
    /// and not the answer for a field without a version.
    #[test]
    fn api_721_a_field_whose_beginning_does_not_parse() {
        let limits = Limits {
            comment_depth: 1,
            ..Limits::default()
        };
        let none = AuthResError::Syntax(broken("authserv-id", 0));
        let open = AuthResError::Syntax(broken("comment", 24));
        let size = reached("authres-payload", 65_536, Limit::HeaderFieldSize);
        for (value, expected) in [
            (&b"; none"[..], none),
            (b"other.test (a\n b 2; none", open),
            (
                b"other.test (a (b)) 2; none",
                reached("comment", 14, Limit::CommentDepth),
            ),
            (&[b'a'; 65_537], size),
        ] {
            assert_eq!(version(value, &limits), Err(expected));
        }
    }

    /// The next number below `below` from the generator `state`, a linear congruential step with
    /// the constants of Knuth's MMIX.
    fn pick(state: &mut u64, below: usize) -> usize {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        usize::try_from(*state >> 33).unwrap() % below
    }

    /// Up to six pieces of names and of the syntax of the field, in one of four texts as the quoted
    /// local part of an address.
    fn text(state: &mut u64) -> Data {
        let pieces: [&[u8]; 18] = [
            b"void",
            b".test",
            b"a",
            b"_",
            b".",
            b"@",
            b"\"",
            b"\\",
            b"(",
            b")",
            b";",
            b"=",
            b" ",
            b"\t",
            b"\r\n ",
            b"\n",
            b"\xff",
            "例え".as_bytes(),
        ];
        let mut bytes = Vec::new();
        let local_part = pick(state, 4) == 0;
        if local_part {
            bytes.push(b'"');
        }
        for _ in 0..pick(state, 7) {
            bytes.extend_from_slice(pieces[pick(state, pieces.len())]);
        }
        if local_part {
            bytes.extend_from_slice(b"\"@void.test");
        }
        Data {
            bytes,
            from: SENDER,
        }
    }

    /// The domain written as `text`.
    fn domain(text: &Data) -> Domain {
        match Domain::new(&text.bytes, &String::from_utf8_lossy(&text.bytes), SENDER) {
            Ok(domain) => domain,
            Err((domain, _)) => domain,
        }
    }

    /// A result as the field gives it: the method and the result, the reason, and each property
    /// with its value.
    type Written = (&'static str, &'static str, Vec<(&'static str, Vec<u8>)>);

    /// Adds the property `name` with `text` to `written`, without the CRLF of its folds, unless
    /// no quoted-string can hold it.
    fn property(written: &mut Written, name: &'static str, text: &Data) {
        let Ok(value) = str::from_utf8(&text.bytes) else {
            return;
        };
        let value = value.replace("\r\n ", " ");
        if !value.contains('\n') {
            written.2.push((name, value.into_bytes()));
        }
    }

    /// SPF results for HELO and MAIL FROM with texts from the generator `state`, and what the field
    /// gives for them.
    fn spf_results(state: &mut u64, expected: &mut Vec<Written>) -> Vec<SpfResult> {
        let mut made = Vec::new();
        for (identity, name) in [
            (SpfIdentity::Helo, "smtp.helo"),
            (SpfIdentity::MailFrom, "smtp.mailfrom"),
        ] {
            let reason = SpfReason::TemporaryFailure {
                record_type: QuestionType::Txt,
                name: text(state).bytes,
                description: Some(text(state).bytes),
                limit: None,
            };
            let shown = text(state);
            let mut result = spf_result(identity, "", SpfOutcome::Temperror, reason);
            result.domain = domain(&shown);
            let mut written = ("spf=temperror", "DNS temporary failure", Vec::new());
            let holds = match identity {
                SpfIdentity::Helo => shown.bytes.is_ascii(),
                SpfIdentity::MailFrom => result.domain.lookup.is_some(),
            };
            if holds {
                property(&mut written, name, &shown);
            }
            expected.push(written);
            made.push(result);
        }
        made
    }

    /// One to three DKIM results with texts from the generator `state`, and what the field gives
    /// for them.
    fn dkim_results(state: &mut u64, expected: &mut Vec<Written>) -> DkimResults {
        let mut signatures = Vec::new();
        for _ in 0..=pick(state, 3) {
            let mut result = dkim::tests::bare(DkimReason::KeyTemporaryFailure {
                description: Some(text(state).bytes),
                limit: None,
            });
            let mut written = ("dkim=temperror", "key unavailable", Vec::new());
            let shown = text(state);
            property(&mut written, "header.d", &shown);
            result.domain = Some(domain(&shown));
            for (name, tag) in [
                ("header.i", &mut result.identity),
                ("header.a", &mut result.algorithm),
                ("header.s", &mut result.selector),
            ] {
                let shown = text(state);
                property(&mut written, name, &shown);
                *tag = Some(shown);
            }
            expected.push(written);
            signatures.push(result);
        }
        DkimResults {
            signatures,
            stopped: None,
        }
    }

    /// A DKIM2 result with texts from the generator `state`, and what the field gives for it.
    #[cfg(feature = "unstable-dkim2")]
    fn dkim2_written(state: &mut u64, expected: &mut Vec<Written>) -> Dkim2Result {
        let step = Position { path: vec![4] };
        let mut result = dkim2_result(Dkim2State::Temperror, Dkim2Reason::Keys { step });
        result.text = Some(String::from_utf8_lossy(&text(state).bytes).into_owned());
        let mut written = ("dkim2=temperror", "public key unavailable", Vec::new());
        let shown = text(state);
        property(&mut written, "header.d", &shown);
        result.header_d = Some(shown);
        expected.push(written);
        result
    }

    /// An author domain with comments and white space around its dots, and the domain without them.
    fn author(state: &mut u64) -> (Data, Data) {
        let labels = ["void", "a_b", "例え", "test"];
        let dots = [".", "\t. ", "(.void.test).", ".\r\n (\\\n\"; a=b (c))"];
        let label = labels[pick(state, labels.len())];
        let (mut written, mut read) = (label.to_owned(), label.to_owned());
        for _ in 0..pick(state, 4) {
            let label = labels[pick(state, labels.len())];
            written.push_str(dots[pick(state, dots.len())]);
            written.push_str(label);
            read.push('.');
            read.push_str(label);
        }
        let (bytes, read) = (written.into_bytes(), read.into_bytes());
        let from = SENDER;
        (Data { bytes, from }, Data { bytes: read, from })
    }

    /// A DMARC result with texts from the generator `state`, and what the field gives for it.
    fn dmarc_written(state: &mut u64, expected: &mut Vec<Written>) -> DmarcResult {
        let reason = DmarcReason::TemporaryFailure {
            record_type: QuestionType::Txt,
            name: text(state).bytes,
            description: Some(text(state).bytes),
            limit: None,
        };
        let mut result = dmarc::tests::dmarc_result(DmarcOutcome::Temperror, reason);
        result.policy_tag = PolicyTag::Applied {
            tag: PolicyTagName::P,
            value: text(state),
        };
        let mut written = ("dmarc=temperror", "DNS temporary failure", Vec::new());
        let (shown, read) = author(state);
        property(&mut written, "header.from", &read);
        result.author_domain = Some(domain(&shown));
        expected.push(written);
        result
    }

    /// The results of a check with texts from the generator `state` in each place that a sender or
    /// a resolver controls, and what the field gives for them.
    fn results(state: &mut u64) -> (CheckResults, Vec<Written>) {
        let mut expected = Vec::new();
        let mut spf = spf_results(state, &mut expected);
        let mail_from = spf.pop();
        let results = CheckResults {
            spf_helo: spf.pop(),
            spf_mail_from: mail_from,
            dkim: Some(dkim_results(state, &mut expected)),
            #[cfg(feature = "unstable-dkim2")]
            dkim2: Some(dkim2_written(state, &mut expected)),
            dmarc: Some(dmarc_written(state, &mut expected)),
            time_checks: pick(state, 2) == 0,
            first_line_folded: Some(pick(state, 2) == 0),
        };
        (results, expected)
    }

    /// A result as the parser reads it, in the parts of `Written`.
    type Found = (String, String, Vec<(String, Vec<u8>)>);

    /// The results that `field` holds, read by the parser.
    fn read(field: &[u8]) -> Vec<Found> {
        let field =
            AuthenticationResults::parse(field, FieldForm::default(), &Limits::default()).unwrap();
        assert_eq!(field.authserv_id, b"mx.void.test");
        let mut found = Vec::new();
        for result in field.results {
            let mut properties = Vec::new();
            for property in result.properties {
                let name = format!("{}.{}", property.ptype, property.property);
                properties.push((name, property.value));
            }
            let value = format!("{}={}", result.method, result.result);
            let reason = String::from_utf8(result.reason.unwrap()).unwrap();
            found.push((value, reason, properties));
        }
        found
    }

    /// AR-001, AR-002, AR-006, STR-009, HDR-009 and RFC 8601 §2.4: a field reads back as its
    /// results in both forms, whatever a sender or a resolver put into them.
    #[test]
    fn arh_008_030_a_field_reads_back() {
        let id = AuthservId::new(b"mx.void.test").unwrap();
        let milter = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let mut state = 0x4152_4830_3038;
        for round in 0..5_000 {
            let (results, expected) = results(&mut state);
            let field = AuthenticationResults::generate(&results, &id, FieldForm::default());
            let found = format!("{:?}", read(field.value()));
            assert_eq!(found, format!("{expected:?}"), "round {round}");
            let other = AuthenticationResults::generate(&results, &id, milter);
            let other = str::from_utf8(other.value()).unwrap();
            let field = str::from_utf8(field.value()).unwrap();
            assert_eq!(format!(" {other}"), field.replace("\r\n", "\n"));
            let mut starts = 0;
            for line in other.split('\n') {
                let method = line.split_once('=');
                starts += usize::from(matches!(
                    method,
                    Some(("\tspf" | "\tdkim" | "\tdkim2" | "\tdmarc", _))
                ));
            }
            assert_eq!(starts, expected.len(), "{other}");
        }
    }
}
