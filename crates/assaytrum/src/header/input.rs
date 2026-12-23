//! The header section that a check or a signing takes, and the reading of
//! raw input that finds where the header section ends (HDR-001).

use crate::header::section::{HeaderSection, LineKind};
use crate::limits::as_size;
use crate::{HeaderLimit, Limits};

/// The header section of a check or a signing: its raw bytes, split, and the
/// header limit that stopped the splitter, if one did (HDR-001, SAF-002).
#[derive(Debug)]
pub(crate) struct HeaderInput {
    raw: Vec<u8>,
    section: HeaderSection,
    limit: Option<HeaderLimit>,
}

impl HeaderInput {
    /// The header section `raw`, which `section` splits, with the limit that
    /// stopped the splitter, if one did.
    pub(crate) fn new(
        raw: Vec<u8>,
        section: HeaderSection,
        limit: Option<HeaderLimit>,
    ) -> HeaderInput {
        HeaderInput {
            raw,
            section,
            limit,
        }
    }

    /// The raw bytes.
    pub(crate) fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The lines of the raw bytes.
    pub(crate) fn section(&self) -> &HeaderSection {
        &self.section
    }

    /// The header limit that stopped the splitter, if one did.
    pub(crate) fn limit(&self) -> Option<HeaderLimit> {
        self.limit
    }

    /// The values of the fields named `name`, compared without regard to
    /// ASCII case, in header order, as the splitter gave them (HDR-002).
    pub(crate) fn values(&self, name: &str) -> Vec<&[u8]> {
        let mut values = Vec::new();
        for line in self.section.lines() {
            if let LineKind::Field { value, .. } = &line.kind
                && line.has_name(&self.raw, name)
                && let Some(bytes) = self.raw.get(value.clone())
            {
                values.push(bytes);
            }
        }
        values
    }
}

/// Whether the raw header section `raw` holds an empty line before its last line (VAL-110,
/// VAL-173).
pub(crate) fn body_inside(raw: &[u8]) -> bool {
    match empty_line(raw) {
        Some(start) => start + 2 < raw.len(),
        None => false,
    }
}

/// Where the first empty line of `message` starts: the empty line that ends
/// its header section (HDR-001).
pub(crate) fn empty_line(message: &[u8]) -> Option<usize> {
    empty_line_after(message, 0)
}

/// As [`empty_line`], for a message whose first `searched` octets hold no
/// complete empty line.
pub(crate) fn empty_line_after(message: &[u8], searched: usize) -> Option<usize> {
    if message.starts_with(b"\r\n") {
        return Some(0);
    }
    // The CRLF before the empty line and the first octet of its own CRLF may lie before the rest.
    let first = searched.saturating_sub(3);
    for (index, window) in message.windows(4).enumerate().skip(first) {
        if window == b"\r\n\r\n" {
            return Some(index + 2);
        }
    }
    None
}

/// The part of the raw header section `raw` that a check or a signing keeps
/// under `limits`: two octets past `header_section_size`, so the splitter
/// reaches the limit, and the empty line that ends a section within it fits
/// (SAF-002).
pub(crate) fn bounded<'a>(raw: &'a [u8], limits: &Limits) -> &'a [u8] {
    let keep = as_size(limits.header_section_size).saturating_add(2);
    match raw.get(..keep) {
        Some(kept) => kept,
        None => raw,
    }
}
