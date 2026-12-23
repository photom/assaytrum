//! The value of a header field that assaytrum writes, line by line: each line holds at most 78
//! characters (RFC 5322 §2.1.1), and the folds and the leading space have the form that the
//! caller asks for (STR-009).

use crate::{FieldForm, LeadingSpace, LineBreak};

/// The most characters a line holds, without its line break (RFC 5322 §2.1.1).
const LINE: usize = 78;

/// The characters of an empty line after a fold: one tab.
const INDENT: usize = 1;

/// A value being written.
#[derive(Debug)]
pub(crate) struct Lines {
    /// The value so far.
    value: Vec<u8>,
    /// The characters of the current line so far.
    column: usize,
    /// A fold: the line break of the form, then one tab.
    fold: &'static [u8],
}

impl Lines {
    /// An empty value in `form` for the field `name`. The first line in the message starts with
    /// the name, a colon and one space, whether or not the value holds that space.
    pub(crate) fn new(name: &str, form: FieldForm) -> Lines {
        let mut value = Vec::new();
        match form.leading_space {
            LeadingSpace::Kept => value.push(b' '),
            LeadingSpace::Removed => {}
        }
        let fold: &'static [u8] = match form.folds {
            LineBreak::Crlf => b"\r\n\t",
            LineBreak::Lf => b"\n\t",
        };
        Lines {
            value,
            column: width(name.as_bytes()).saturating_add(2),
            fold,
        }
    }

    /// Appends `text` to the current line.
    pub(crate) fn push(&mut self, text: &[u8]) {
        self.value.extend_from_slice(text);
        self.column = self.column.saturating_add(width(text));
    }

    /// Starts a new line when `characters` more don't fit on the current one, unless that line
    /// is still empty: a new one would hold no more, and one FWS has at most one fold.
    pub(crate) fn fold_before(&mut self, characters: usize) {
        if self.column > INDENT && !self.fits(characters) {
            self.fold();
        }
    }

    /// Starts a tag of `characters`: after one space when it fits on the current line, and
    /// after a fold otherwise.
    pub(crate) fn start(&mut self, characters: usize) {
        if self.fits(characters.saturating_add(1)) {
            self.push(b" ");
        } else {
            self.fold();
        }
    }

    /// Appends the tag whose text is `parts`, which never breaks.
    pub(crate) fn tag(&mut self, parts: &[&[u8]]) {
        let mut characters: usize = 0;
        for part in parts {
            characters = characters.saturating_add(width(part));
        }
        self.start(characters);
        for part in parts {
            self.push(part);
        }
    }

    /// Appends `symbols` one by one, each on a new line when it doesn't fit.
    pub(crate) fn fill(&mut self, symbols: &[u8]) {
        for symbol in symbols {
            self.fold_before(1);
            self.push(core::slice::from_ref(symbol));
        }
    }

    /// The value written, without the line break that ends the field.
    pub(crate) fn into_value(self) -> Vec<u8> {
        self.value
    }

    /// Whether `characters` more fit on the current line.
    fn fits(&self, characters: usize) -> bool {
        self.column.saturating_add(characters) <= LINE
    }

    /// Ends the current line with a fold.
    pub(crate) fn fold(&mut self) {
        self.value.extend_from_slice(self.fold);
        self.column = INDENT;
    }
}

/// The characters of `text`, which is UTF-8: each octet but a continuation octet starts one
/// (RFC 3629 §3).
pub(crate) fn width(text: &[u8]) -> usize {
    let mut characters: usize = 0;
    for octet in text {
        if !matches!(octet, 0x80..=0xBF) {
            characters = characters.saturating_add(1);
        }
    }
    characters
}
