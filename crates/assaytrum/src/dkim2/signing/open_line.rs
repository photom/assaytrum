//! The last line of a body that has no CRLF, which the recipe of a new Message-Instance can hold
//! ([ADR 0087](https://github.com/photom/assaytrum/blob/main/docs/adr/0087-a-dkim2-copy-step-emits-each-line-with-crlf-also-a-last-line-that-has-none.md)).

/// The octets of the body after its last CRLF, while the body arrives in chunks.
#[derive(Debug)]
pub(crate) struct OpenLine {
    /// The first `most` of these octets.
    octets: Vec<u8>,
    /// How many octets of the line are kept, which bounds the memory it takes (STR-001).
    most: usize,
    /// Whether the last octet read is a CR, which an LF in the next chunk makes a CRLF.
    cr: bool,
    /// Whether the line holds a CR or LF, also among the octets that aren't kept.
    breaks: bool,
}

impl OpenLine {
    /// The start of a body, whose line keeps at most `most` octets.
    pub(crate) fn new(most: usize) -> OpenLine {
        OpenLine {
            octets: Vec::new(),
            most,
            cr: false,
            breaks: false,
        }
    }

    /// Reads the next chunk of the body.
    pub(crate) fn read(&mut self, chunk: &[u8]) {
        // Where the line starts in the chunk: after the last CRLF that ends there, if one does.
        let mut start = usize::from(self.cr && chunk.starts_with(b"\n"));
        for (at, pair) in chunk.windows(2).enumerate() {
            if pair == b"\r\n" {
                start = at + 2;
            }
        }
        if start > 0 {
            self.octets.clear();
            self.breaks = false;
        }
        if let Some(last) = chunk.last() {
            self.cr = *last == b'\r';
        }
        for octet in chunk.iter().skip(start) {
            self.breaks |= matches!(octet, b'\r' | b'\n');
            if self.octets.len() < self.most {
                self.octets.push(*octet);
            }
        }
    }

    /// The octets kept of the line, once the body has ended, or `None` when the line holds a CR or
    /// LF, which no string of a recipe can (draft-09 §5.2). A body that ends with CRLF, or has no
    /// octet, gives an empty line.
    pub(crate) fn string(&self) -> Option<&[u8]> {
        match self.breaks {
            true => None,
            false => Some(&self.octets),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OpenLine;

    /// The octets of the last line of `body`, at most eight, or `None` when a string can't hold
    /// them, read `chunk` octets at a time with an empty chunk after each.
    fn last(body: &str, chunk: usize) -> Option<Vec<u8>> {
        let mut line = OpenLine::new(8);
        for piece in body.as_bytes().chunks(chunk) {
            line.read(piece);
            line.read(b"");
        }
        Some(line.string()?.to_vec())
    }

    /// SIGN-041, SIGN-105, STR-001, STR-005 and ADR 0037: the octets after the last CRLF, at most
    /// eight, wherever the chunks are cut. A bare CR or LF is one of them, also after the eighth.
    #[test]
    fn the_last_line_in_chunks_of_any_size() {
        for (body, expected) in [
            ("", Some("")),
            ("A\r\n", Some("")),
            ("A\r\n\r\nB", Some("B")),
            ("A\nB\r\r\nC", Some("C")),
            ("A\r\nB\nC", None),
            ("A\r\nB\r", None),
            ("123456789", Some("12345678")),
            ("123456789\nB", None),
            ("1234567\r\nB", Some("B")),
            ("12345678\r\nB", Some("B")),
        ] {
            let expected = match expected {
                Some(line) => Some(line.as_bytes().to_vec()),
                None => None,
            };
            for chunk in 1..=12 {
                assert_eq!(last(body, chunk), expected, "{body:?} by {chunk}");
            }
        }
    }
}
