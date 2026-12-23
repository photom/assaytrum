//! The form of header field values, and the header fields that assaytrum
//! generates. The header section splitter and the milter field reader stay
//! crate-private.

// The doc comments link to items of other modules.
#[cfg(doc)]
use crate::{AuthenticationResults, Check, CheckOptions, Signing, SigningOptions, SigningOutcome};

pub(crate) mod input;
pub(crate) mod lines;
pub(crate) mod rebuild;
pub(crate) mod section;
pub(crate) mod steps;

/// Whether `name` is a header field name, `1*ftext`: printable ASCII other than `:`
/// (RFC 5322 §3.6.8).
pub(crate) fn is_field_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    for octet in name.bytes() {
        if !matches!(octet, 33..=57 | 59..=126) {
            return false;
        }
    }
    true
}

/// The form of the header field values that [`Check::header_field`] and
/// [`Signing::header_field`] take, and that assaytrum generates (STR-008,
/// STR-009).
///
/// [`CheckOptions::field_form`] and [`SigningOptions::field_form`] hold it,
/// and [`AuthenticationResults::generate`] and
/// [`AuthenticationResults::parse`] take one. Its default is
/// [`LineBreak::Crlf`] and [`LeadingSpace::Kept`]. A value never holds the
/// line ending that ends the field. Each variant means:
///
/// | Field | Variant | A value that `header_field` takes | A value that assaytrum generates |
/// |---|---|---|---|
/// | `folds` | `Crlf` | Its folds are CRLF followed by WSP | Its folds are CRLF followed by WSP |
/// | `folds` | `Lf` | Its folds are LF followed by WSP. assaytrum reads each LF that WSP follows as CRLF | Its folds are LF followed by WSP |
/// | `leading_space` | `Kept` | It is the field body as the message holds it, from the octet after the colon. assaytrum adds nothing | It starts with one SP, so the name, a colon and the value give `Name: value` |
/// | `leading_space` | `Removed` | The receiving side removed the first octet of the field body if that octet was SP. assaytrum can't tell whether it did, adds one SP after the colon, and records that assumption in the trace (STR-008) | It has no leading SP, for a receiving side that adds one |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FieldForm {
    /// The line break between folded lines (STR-008, STR-009).
    pub folds: LineBreak,
    /// Whether the value starts with the SP after the colon (STR-008,
    /// STR-009).
    pub leading_space: LeadingSpace,
}

/// The line break between the folded lines of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LineBreak {
    /// LF followed by WSP.
    Lf,
    /// CRLF followed by WSP, the default.
    #[default]
    Crlf,
}

/// Whether a value starts with the SP after the colon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LeadingSpace {
    /// The receiving side removed one leading SP, or adds one.
    Removed,
    /// The value keeps its leading SP, the default.
    #[default]
    Kept,
}

/// A header field that assaytrum generates: a field name and a whole value
/// (STR-009).
///
/// [`SigningOutcome::Written`] holds the signature fields, and
/// [`AuthenticationResults::generate`] gives one.
/// [`value`](Self::value) gives the value at once, and
/// [`read_value`](Self::read_value) gives it in chunks of the caller's size
/// (STR-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderFieldOut {
    name: String,
    value: Vec<u8>,
}

impl HeaderFieldOut {
    /// The field named `name` with the whole value `value`, without the line
    /// ending that ends the field.
    pub(crate) fn new(name: String, value: Vec<u8>) -> HeaderFieldOut {
        HeaderFieldOut { name, value }
    }

    /// The field name, such as `DKIM-Signature`.
    ///
    /// Requirements: STR-009.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The whole value in the form of the options that made it, without the
    /// line ending that ends the field.
    ///
    /// Requirements: STR-009.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Writes the bytes of the value from `offset` into `buffer`, as many as
    /// fit, and gives how many it wrote. It gives 0 when `offset` is the
    /// length of the value.
    ///
    /// # Parameters
    ///
    /// - `offset`: the octet of the value to start from, counted from 0.
    /// - `buffer`: where the bytes go, from the start of the buffer.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-301 | `buffer` | Holds at least 1 byte | [`header_field.buffer_empty`](HeaderFieldError::BufferEmpty) | STR-002 | API-301 |
    /// | VAL-302 | `offset` | At most the length of the value | [`header_field.offset_out_of_range`](HeaderFieldError::OffsetOutOfRange) | STR-002 | API-302 |
    ///
    /// Requirements: STR-002.
    pub fn read_value(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, HeaderFieldError> {
        if buffer.is_empty() {
            return Err(HeaderFieldError::BufferEmpty);
        }
        let Some(rest) = self.value.get(offset..) else {
            return Err(HeaderFieldError::OffsetOutOfRange);
        };
        let mut written = 0;
        for (to, from) in buffer.iter_mut().zip(rest) {
            *to = *from;
            written += 1;
        }
        Ok(written)
    }
}

/// The error of [`HeaderFieldOut::read_value`] (STR-002).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `header_field.buffer_empty` | [`BufferEmpty`](Self::BufferEmpty) | [`HeaderFieldOut::read_value`] | VAL-301 | STR-002 |
/// | `header_field.offset_out_of_range` | [`OffsetOutOfRange`](Self::OffsetOutOfRange) | [`HeaderFieldOut::read_value`] | VAL-302 | STR-002 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderFieldError {
    /// `header_field.buffer_empty`: a buffer of 0 bytes.
    BufferEmpty,
    /// `header_field.offset_out_of_range`: an offset past the end of the
    /// value.
    OffsetOutOfRange,
}

impl HeaderFieldError {
    /// The error's code, such as `header_field.buffer_empty` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            HeaderFieldError::BufferEmpty => "header_field.buffer_empty",
            HeaderFieldError::OffsetOutOfRange => "header_field.offset_out_of_range",
        }
    }
}

impl core::fmt::Display for HeaderFieldError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            HeaderFieldError::BufferEmpty => write!(f, "{code}: a buffer of 0 bytes"),
            HeaderFieldError::OffsetOutOfRange => {
                write!(f, "{code}: an offset past the end of the value")
            }
        }
    }
}

/// No variant carries another error, so [`Error::source`](std::error::Error::source)
/// gives `None` (ADR 0065).
impl std::error::Error for HeaderFieldError {}
