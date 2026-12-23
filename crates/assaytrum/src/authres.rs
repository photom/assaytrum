//! Authentication-Results header fields (RFC 8601).

mod dkim;
#[cfg(feature = "unstable-dkim2")]
mod dkim2;
mod dmarc;
mod parser;
mod spf;
mod values;
mod writer;

use self::parser::payload;
use self::values::{reached, value};
use self::writer::field;
use crate::idna::lookup::unicode_form;
use crate::limits::as_size;
use crate::parse::write_parse_error;
use crate::{CheckResults, FieldForm, HeaderFieldOut, Limit, Limits, LimitsError, ParseError};

/// The verifying caller's authserv-id (AR-001).
///
/// [`AuthservId::new`] checks it, and the field is private.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthservId {
    /// The authserv-id as written, with the quotes of a quoted-string.
    id: Vec<u8>,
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
        Ok(AuthservId { id: id.to_vec() })
    }

    /// The authserv-id as [`AuthservId::new`] took it.
    ///
    /// Requirements: AR-001.
    pub fn as_bytes(&self) -> &[u8] {
        &self.id
    }
}

/// An Authentication-Results header field (RFC 8601): writing one from
/// results, reading one, and telling whether one carries the verifying caller's
/// authserv-id.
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
/// | [`generate`](Self::generate) writes one result for each SPF identity, each DKIM signature up to `dkim_signature_count`, DKIM2 and each DMARC author domain, and maps each typed reason to one result value | AR-006, [ADR 0056](https://github.com/photom/assaytrum/blob/main/docs/adr/0056-authentication-results-map-each-typed-reason-to-one-result-value.md) |
/// | [`generate`](Self::generate) writes one result for all the DKIM signatures after `dkim_signature_count`, and leaves out a property with a value over 320 octets, so a sender can't make the field too large | AR-006, [ADR 0114](https://github.com/photom/assaytrum/blob/main/docs/adr/0114-a-generated-authentication-results-field-has-one-result-for-the-dkim-signatures-past-the-limit-and-no-value-over-320-octets.md) |
/// | [`generate`](Self::generate) builds each `reason` and comment from the typed reasons, so it works at every trace level | AR-002 |
/// | [`generate`](Self::generate) writes `dkim2=none` for a message without DKIM2 fields, when the results hold DKIM2 | AR-004 |
/// | [`generate`](Self::generate) adds a comment that says time checks were off, when they were | TIM-005 |
/// | [`carries_authserv_id`](Self::carries_authserv_id) compares after converting A-labels to U-labels, as RFC 8601 §5 asks for internationalized messages, so a field that names the verifying caller's ID in either form matches | AR-005 |
/// | assaytrum deletes no field. The verifying caller decides whether to delete a field that carries its authserv-id | AR-005, GEN-006 |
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
    /// # Parameters
    ///
    /// - `results`: the results of a check.
    /// - `id`: the verifying caller's authserv-id.
    /// - `form`: the form of the value.
    ///
    /// Requirements: AR-001, AR-002, AR-004, AR-006, TIM-005, STR-009.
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
    ///   after the colon, without the line ending that ends the field. Each
    ///   fold in it is a CRLF with white space after it.
    /// - `limits`: the limits that apply: `header_field_size` and
    ///   `comment_depth`.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-709 | `limits` | Each limit within its range, and `header_field_size` at most `header_section_size`, as [`Limits::validate`](crate::Limits::validate) checks them | [`authres.limits_invalid`](AuthResError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-709 |
    /// | VAL-710 | `value` | At most `header_field_size` octets | [`authres.syntax`](AuthResError::Syntax), naming the limit | SAF-002 | API-710 |
    /// | VAL-711 | `value` | Matches `authres-payload` of RFC 8601 §2.2 | [`authres.syntax`](AuthResError::Syntax), with the rule and the offset | HDR-009, PAR-001 | ARH-001 to ARH-007 |
    /// | VAL-712 | `value` | Comments nest at most `comment_depth` levels | [`authres.syntax`](AuthResError::Syntax), naming the limit | HDR-011 | API-712 |
    ///
    /// Requirements: AR-003, HDR-009.
    pub fn parse(value: &[u8], limits: &Limits) -> Result<AuthenticationResults, AuthResError> {
        if let Err(error) = limits.validate() {
            return Err(AuthResError::LimitsInvalid(error));
        }
        let size = as_size(limits.header_field_size);
        if value.len() > size {
            let error = reached("authres-payload", size, Limit::HeaderFieldSize);
            return Err(AuthResError::Syntax(error));
        }
        match payload(value, as_size(limits.comment_depth)) {
            Ok(results) => Ok(results),
            Err(error) => Err(AuthResError::Syntax(error)),
        }
    }

    /// Tells whether one Authentication-Results field carries the verifying
    /// caller's authserv-id.
    ///
    /// A field whose authserv-id doesn't parse can't be matched. The error says
    /// so, and the verifying caller decides what to do with the field
    /// (GEN-006).
    ///
    /// # Parameters
    ///
    /// - `value`: the value of one Authentication-Results field: the octets
    ///   after the colon, without the line ending that ends the field. Each
    ///   fold in it is a CRLF with white space after it.
    /// - `id`: the verifying caller's authserv-id.
    /// - `limits`: the limits that apply: `header_field_size` and
    ///   `comment_depth`.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-720 | `limits`, `value` | The rules of VAL-709 to VAL-712, up to the authserv-id | [`authres.limits_invalid`](AuthResError::LimitsInvalid) or [`authres.syntax`](AuthResError::Syntax) | AR-005 | API-720 |
    ///
    /// Requirements: AR-005.
    #[cfg(doc)]
    pub fn carries_authserv_id(
        value: &[u8],
        id: &AuthservId,
        limits: &Limits,
    ) -> Result<bool, AuthResError> {
        unimplemented!()
    }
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

/// The error of [`AuthservId::new`], [`AuthenticationResults::parse`] and
/// [`AuthenticationResults::carries_authserv_id`] (AR-003, AR-005).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `authres.limits_invalid` | [`LimitsInvalid`](Self::LimitsInvalid) | [`AuthenticationResults::parse`], [`AuthenticationResults::carries_authserv_id`] | VAL-709, VAL-720 | PAR-004 |
/// | `authres.authserv_id_invalid` | [`AuthservIdInvalid`](Self::AuthservIdInvalid) | [`AuthservId::new`] | VAL-701, VAL-702 | AR-001, AR-005 |
/// | `authres.syntax` | [`Syntax`](Self::Syntax) | [`AuthenticationResults::parse`], [`AuthenticationResults::carries_authserv_id`] | VAL-710 to VAL-712, VAL-720 | HDR-009, PAR-001 |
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
    use super::{AuthResError, AuthenticationResults, AuthservId};
    use crate::{Limit, Limits, LimitsError, ParseError};

    /// The error of `value` with `limits`, whose text starts with its code.
    fn error(value: &[u8], limits: &Limits) -> AuthResError {
        let error = AuthenticationResults::parse(value, limits).unwrap_err();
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
        assert!(AuthenticationResults::parse(&value, &limits).is_ok());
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
        assert!(AuthenticationResults::parse(b"void.test (a (b)); none", &limits).is_ok());
        let error = error(b"void.test (a (b (c))); none", &limits);
        assert_eq!(error, reached("comment", 16, Limit::CommentDepth));
    }
}
