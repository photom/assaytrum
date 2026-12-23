//! The fuzz entry point of the JSON reader.

use core::ops::Range;

use crate::json::{self, Dialect, Json, JsonError, is_noncharacter};
use crate::trace::member;

/// The depth limits of a run: the default `document_depth`, and one that short texts reach.
const DEPTHS: [u32; 2] = [16, 2];

/// Reads `input` as I-JSON and as the JSON of DKIM2 recipes (PRS-014). Returns whether the reader
/// gives the same value, or the same error at the same offset, as a second reader that follows the
/// grammar of RFC 8259 by recursion, and whether each value reads back from its written form.
pub fn json_text(input: &[u8]) -> bool {
    let mut kept = true;
    for dialect in [Dialect::IJson, Dialect::Recipe] {
        for depth_limit in DEPTHS {
            let read = json::read_as(input, depth_limit, dialect);
            kept &= read == second(input, depth_limit, dialect);
            if let Ok(value) = &read {
                let mut written = Vec::new();
                value.write(&mut written);
                kept &= json::read_as(&written, depth_limit, dialect) == read;
            }
        }
    }
    kept
}

/// What `input` holds, read by the second reader.
fn second(input: &[u8], depth_limit: u32, dialect: Dialect) -> Result<Json, JsonError> {
    let text = match core::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) => return Err(malformed(error.valid_up_to())),
    };
    let reader = Second {
        text,
        depth_limit,
        dialect,
    };
    let (value, after) = reader.value(0, 1)?;
    let end = reader.space(after);
    match reader.octet(end) {
        None => Ok(value),
        Some(_) => Err(malformed(end)),
    }
}

/// The error for the octet at `offset`.
fn malformed(offset: usize) -> JsonError {
    JsonError::Malformed { offset }
}

/// The two-character escapes: the octet after the backslash, and its character (RFC 8259 §7).
const ESCAPES: [(u8, char); 8] = [
    (b'"', '"'),
    (b'\\', '\\'),
    (b'/', '/'),
    (b'b', '\u{8}'),
    (b'f', '\u{c}'),
    (b'n', '\n'),
    (b'r', '\r'),
    (b't', '\t'),
];

/// Where a number stands (RFC 8259 §6). The number may end after `Zero`, `Whole`, `Fraction` and
/// `Exponent`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Start,
    Minus,
    Zero,
    Whole,
    Point,
    Fraction,
    Letter,
    Sign,
    Exponent,
}

/// The second reader. Each method takes the offset where its part of the text starts, and gives
/// what it read with the offset after it.
struct Second<'a> {
    text: &'a str,
    depth_limit: u32,
    dialect: Dialect,
}

impl Second<'_> {
    /// The octet at `at`, if any.
    fn octet(&self, at: usize) -> Option<u8> {
        self.text.as_bytes().get(at).copied()
    }

    /// The text of `range`, or nothing when the text ends before it.
    fn part(&self, range: Range<usize>) -> &str {
        let Some(part) = self.text.get(range) else {
            return "";
        };
        part
    }

    /// The offset of the first octet from `at` that isn't white space (RFC 8259 §2).
    fn space(&self, at: usize) -> usize {
        let mut end = at;
        while matches!(self.octet(end), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            end += 1;
        }
        end
    }

    /// A value, with white space before it (RFC 8259 §3). An array or an object that opens here is
    /// at the level `level`.
    fn value(&self, at: usize, level: u32) -> Result<(Json, usize), JsonError> {
        let start = self.space(at);
        match self.octet(start) {
            Some(b'[' | b'{') if level > self.depth_limit => {
                return Err(JsonError::TooDeep { offset: start });
            }
            Some(b'[') => return self.array(start, level),
            Some(b'{') => return self.object(start, level),
            Some(b'"') => {
                let (text, after) = self.string(start)?;
                return Ok((Json::String(text), after));
            }
            Some(b'-' | b'0'..=b'9') => return self.number(start),
            _ => {}
        }
        let rest = self.part(start..self.text.len());
        for (word, value) in [
            ("null", Json::Null),
            ("true", Json::Bool(true)),
            ("false", Json::Bool(false)),
        ] {
            if rest.starts_with(word) {
                return Ok((value, start + word.len()));
            }
        }
        Err(malformed(start))
    }

    /// The array whose bracket is at `at` (RFC 8259 §5).
    fn array(&self, at: usize, level: u32) -> Result<(Json, usize), JsonError> {
        let mut items = Vec::new();
        let mut next = self.space(at + 1);
        if self.octet(next) == Some(b']') {
            return Ok((Json::Array(items), next + 1));
        }
        loop {
            let (item, after) = self.value(next, level + 1)?;
            items.push(item);
            let end = self.space(after);
            match self.octet(end) {
                Some(b',') => next = end + 1,
                Some(b']') => return Ok((Json::Array(items), end + 1)),
                _ => return Err(malformed(end)),
            }
        }
    }

    /// The object whose brace is at `at`, with no name twice (RFC 8259 §4, RFC 7493 §2.3).
    fn object(&self, at: usize, level: u32) -> Result<(Json, usize), JsonError> {
        let mut members: Vec<(String, Json)> = Vec::new();
        let mut next = self.space(at + 1);
        if self.octet(next) == Some(b'}') {
            return Ok((Json::Object(members), next + 1));
        }
        loop {
            let start = self.space(next);
            if self.octet(start) != Some(b'"') {
                return Err(malformed(start));
            }
            let (name, after) = self.string(start)?;
            if member(&members, &name).is_some() {
                return Err(malformed(start));
            }
            let colon = self.space(after);
            if self.octet(colon) != Some(b':') {
                return Err(malformed(colon));
            }
            let (value, after) = self.value(colon + 1, level + 1)?;
            members.push((name, value));
            let end = self.space(after);
            match self.octet(end) {
                Some(b',') => next = end + 1,
                Some(b'}') => return Ok((Json::Object(members), end + 1)),
                _ => return Err(malformed(end)),
            }
        }
    }

    /// The string whose quote is at `at` (RFC 8259 §7). I-JSON allows no noncharacter in it
    /// (RFC 7493 §2.1).
    fn string(&self, at: usize) -> Result<(String, usize), JsonError> {
        let mut out = String::new();
        let mut next = at + 1;
        loop {
            let rest = self.part(next..self.text.len());
            let (character, after) = match rest.chars().next() {
                Some('"') => return Ok((out, next + 1)),
                Some('\\') => self.escape(next)?,
                Some(character) if character >= ' ' => (character, next + character.len_utf8()),
                _ => return Err(malformed(next)),
            };
            if self.dialect == Dialect::IJson && is_noncharacter(character) {
                return Err(malformed(next));
            }
            out.push(character);
            next = after;
        }
    }

    /// The character of the escape whose backslash is at `at`. The escapes of a high and a low
    /// surrogate give one character together (RFC 8259 §7).
    fn escape(&self, at: usize) -> Result<(char, usize), JsonError> {
        let letter = self.octet(at + 1);
        for (escaped, character) in ESCAPES {
            if letter == Some(escaped) {
                return Ok((character, at + 2));
            }
        }
        if letter != Some(b'u') {
            return Err(malformed(at + 1));
        }
        let first = self.code_unit(at + 2)?;
        let mut units = vec![first];
        let mut after = at + 6;
        let rest = self.part(after..self.text.len());
        if (0xD800..0xDC00).contains(&first) && rest.starts_with("\\u") {
            units.push(self.code_unit(after + 2)?);
            after += 6;
        }
        match String::from_utf16(&units) {
            Ok(text) => match text.chars().next() {
                Some(character) => Ok((character, after)),
                None => Err(malformed(at)),
            },
            Err(_) => Err(malformed(at)),
        }
    }

    /// The UTF-16 code unit of the four hex digits at `at`.
    fn code_unit(&self, at: usize) -> Result<u16, JsonError> {
        for digit in at..at + 4 {
            match self.octet(digit) {
                Some(octet) if octet.is_ascii_hexdigit() => {}
                _ => return Err(malformed(digit)),
            }
        }
        match u16::from_str_radix(self.part(at..at + 4), 16) {
            Ok(unit) => Ok(unit),
            Err(_) => Err(malformed(at)),
        }
    }

    /// The number at `at`, as its text (RFC 8259 §6).
    fn number(&self, at: usize) -> Result<(Json, usize), JsonError> {
        let mut part = Part::Start;
        let mut end = at;
        while let Some(octet) = self.octet(end) {
            part = match (part, octet) {
                (Part::Start, b'-') => Part::Minus,
                (Part::Start | Part::Minus, b'0') => Part::Zero,
                (Part::Start | Part::Minus, b'1'..=b'9') | (Part::Whole, b'0'..=b'9') => {
                    Part::Whole
                }
                (Part::Zero | Part::Whole, b'.') => Part::Point,
                (Part::Point | Part::Fraction, b'0'..=b'9') => Part::Fraction,
                (Part::Zero | Part::Whole | Part::Fraction, b'e' | b'E') => Part::Letter,
                (Part::Letter, b'+' | b'-') => Part::Sign,
                (Part::Letter | Part::Sign | Part::Exponent, b'0'..=b'9') => Part::Exponent,
                _ => break,
            };
            end += 1;
        }
        let written = self.part(at..end);
        match part {
            Part::Zero | Part::Whole | Part::Fraction | Part::Exponent => {
                Ok((Json::Number(written.to_owned()), end))
            }
            Part::Start | Part::Minus | Part::Point | Part::Letter | Part::Sign => {
                Err(malformed(end))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::json_text;
    use crate::json::{JsonError, read};
    use crate::random::Random;

    /// A JSON text that grows from one value: `V` stands for a value and `S` for white space.
    fn grown(random: &mut Random, steps: usize) -> String {
        let nested = [
            "[VS]",
            "[V,SV]",
            "{S\"a\"S:SV}",
            "{\"a\":V,S\"\\u0062\":V}",
            "{\"a\":V,\"\\u0061\":V}",
        ];
        let plain = [
            "[S]",
            "{}",
            "\"\\\"\\/\\b\\ud83d\\uDE00é\"",
            "\"\\uffff\"",
            "\"\\udead\\u0\"",
            "\"\\ud83d\\ud83d\"",
            "\"\\u001f\"",
            "\"\"",
            "-0.50E+07",
            "120e1",
            "0",
            "true",
            "false",
            "null",
        ];
        let mut text = "SVS".to_owned();
        for _ in 0..steps {
            let value = match random.below(3) {
                0 => plain[random.below(plain.len())],
                _ => nested[random.below(nested.len())],
            };
            text = text.replacen('V', value, 1);
        }
        text = text.replace('V', "3");
        while text.contains('S') {
            text = text.replacen('S', ["", " ", "\t\r\n"][random.below(3)], 1);
        }
        text
    }

    /// PAR-001, PAR-005, RFC 8259 §2 to §7, RFC 7493 §2.
    #[test]
    fn prs_014_any_json_text() {
        let octets = b"[]{},:\"\\u0aF-+.eE1 tn\x1f\x7f\xc3\xef";
        let mut random = Random::new(0x510e_527f_ade6_82d1);
        let (mut values, mut errors, mut deep) = (0, 0, 0);
        for _ in 0..8_000 {
            let steps = random.below(12);
            let mut input = grown(&mut random, steps).into_bytes();
            for _ in 0..random.below(3) {
                let at = random.below(input.len());
                let octet = octets[random.below(octets.len())];
                match random.below(3) {
                    0 => input[at] = octet,
                    1 => input.insert(at, octet),
                    _ => input.truncate(at + 1),
                }
            }
            assert!(json_text(&input), "{}", input.escape_ascii());
            match read(&input, 2) {
                Ok(_) => values += 1,
                Err(JsonError::Malformed { .. }) => errors += 1,
                Err(JsonError::TooDeep { .. }) => deep += 1,
            }
        }
        assert!(
            values > 1_000 && errors > 1_000 && deep > 500,
            "{values} {errors} {deep}"
        );
    }
}
