//! What the query and the response of a DNS-over-HTTPS lookup have in common: the format of DNS
//! messages (RFC 1035 §4, DEM-016, ADR 0130).

use assaytrum::QuestionType;

/// The class IN (RFC 1035 §3.2.4).
pub(crate) const CLASS_IN: u16 = 1;
/// The most octets of a label (RFC 1035 §3.1).
pub(crate) const LABEL_SIZE: u8 = 63;
/// The most octets that a name has in a message, with the length octets of its labels (RFC 1035
/// §3.1).
pub(crate) const NAME_SIZE: usize = 255;
/// The two high bits of a pointer (RFC 1035 §4.1.4).
const POINTER: u8 = 0b1100_0000;

/// The number of a record type (RFC 1035 §3.2.2, RFC 3596 §2.1).
pub(crate) fn number(record_type: QuestionType) -> u16 {
    match record_type {
        QuestionType::A => 1,
        QuestionType::Ptr => 12,
        QuestionType::Mx => 15,
        QuestionType::Txt => 16,
        QuestionType::Aaaa => 28,
    }
}

/// The octets don't follow RFC 1035 §4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// Reads a DNS message from one place on.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    /// The whole message, because a name can point back into it.
    pub message: &'a [u8],
    /// The place of the next octet.
    pub at: usize,
}

impl<'a> Reader<'a> {
    /// The next `count` octets.
    pub fn octets(&mut self, count: usize) -> Result<&'a [u8], Malformed> {
        let end = self.at.saturating_add(count);
        match self.message.get(self.at..end) {
            Some(octets) => {
                self.at = end;
                Ok(octets)
            }
            None => Err(Malformed),
        }
    }

    /// The next `N` octets.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        match self.octets(N)?.try_into() {
            Ok(octets) => Ok(octets),
            Err(_) => Err(Malformed),
        }
    }

    /// The next number of 16 bits.
    pub fn number(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// The next name: its labels joined by dots, without a final dot (RFC 1035 §4.1.4). A pointer
    /// has to lead to a place before the labels that it ends, so each one leads further back, and
    /// reading ends.
    pub fn name(&mut self) -> Result<Vec<u8>, Malformed> {
        // The name with a dot after each label, which takes the place of its length octet.
        let mut name = Vec::new();
        let mut before = self.at;
        let mut after = None;
        while name.len() < NAME_SIZE {
            match self.part()? {
                Part::Label(label) => {
                    name.extend_from_slice(label);
                    name.push(b'.');
                }
                Part::Pointer(target) if target < before => {
                    after.get_or_insert(self.at);
                    before = target;
                    self.at = target;
                }
                Part::Pointer(_) => return Err(Malformed),
                Part::End => {
                    self.at = *after.get_or_insert(self.at);
                    name.pop();
                    return Ok(name);
                }
            }
        }
        Err(Malformed)
    }

    /// The next part of a name.
    fn part(&mut self) -> Result<Part<'a>, Malformed> {
        let [first] = self.array()?;
        match first {
            0 => Ok(Part::End),
            1..=LABEL_SIZE => Ok(Part::Label(self.octets(usize::from(first))?)),
            POINTER.. => {
                let [second] = self.array()?;
                let place = u16::from_be_bytes([first - POINTER, second]);
                Ok(Part::Pointer(usize::from(place)))
            }
            _ => Err(Malformed),
        }
    }
}

/// One part of a name in a message (RFC 1035 §4.1.4).
enum Part<'a> {
    Label(&'a [u8]),
    /// The place in the message where the name goes on.
    Pointer(usize),
    End,
}

#[cfg(test)]
mod tests {
    use super::{Malformed, Reader};

    /// The name at octet `at` of `message`, and the octet after it.
    fn name(message: &[u8], at: usize) -> Result<(Vec<u8>, usize), Malformed> {
        let mut reader = Reader { message, at };
        let name = reader.name()?;
        Ok((name, reader.at))
    }

    /// DEMO-051, DEM-016 and RFC 1035 §4.1.4: a pointer leads back to a name or to the end of one.
    #[test]
    fn demo_051_names_and_pointers() {
        let message = b"\x04void\x04test\x00\x04mail\xc0\x00\xc0\x0b\x01a\xc0\x05";
        for (at, expected, end) in [
            (0, &b"void.test"[..], 11),
            (10, b"", 11),
            (11, b"mail.void.test", 18),
            (18, b"mail.void.test", 20),
            (20, b"a.test", 24),
        ] {
            assert_eq!(name(message, at), Ok((expected.to_vec(), end)));
        }
    }

    /// DEMO-051, SAF-001 and RFC 1035 §3.1 and §4.1.4: a pointer that leads nowhere further back, a
    /// name that is cut off or over 255 octets, and a first octet that is reserved.
    #[test]
    fn demo_051_no_name() {
        for (message, at) in [
            (&b"\xc0\x00"[..], 0),
            (b"\xc0\x00\xc0\x00", 2),
            (b"\x01a\xc0\x00", 0),
            (b"\xc0\x02\x00", 0),
            (b"\xc0", 0),
            (b"\x04voi", 0),
            (b"\x01a", 0),
            (b"\x40a\x00", 0),
            (b"\x80a\x00", 0),
        ] {
            assert_eq!(name(message, at), Err(Malformed), "{message:x?}");
        }
        let mut longest = b"\x01a".repeat(127);
        longest.push(0);
        assert!(name(&longest, 0).is_ok());
        longest.splice(..1, b"\x02a".iter().copied());
        assert_eq!(name(&longest, 0), Err(Malformed));
    }
}
