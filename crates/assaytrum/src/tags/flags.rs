//! The flags of a DKIM2-Signature `f=` value (draft-09 §10.10, HDR-007): textstrings joined by
//! `,`.

#![cfg_attr(
    not(any(test, feature = "fuzzing", feature = "unstable-dkim2")),
    expect(dead_code, reason = "only DKIM2 reads f=")
)]

use core::ops::Range;

use super::groups::fws;

/// A textstring's own FWS plus the FWS of the rule around it (draft-09 §2.14).
const NAME_FOLDS: usize = 2;

/// Why an `f=` value doesn't decode. Offsets count from the value's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlagsError {
    /// sig-f-tag-data: no textstring where a flag must start.
    Flag(usize),
    /// sig-f-tag: a flag that neither `,` nor the end of the value follows.
    Separator(usize),
}

/// The flags of the `f=` value `input`, as ranges of the value, in order. Flag names match as
/// written (draft-09 §2.14).
pub(crate) fn flags(input: &[u8]) -> Result<Vec<Range<usize>>, FlagsError> {
    let mut flags = Vec::new();
    let mut at = 0;
    loop {
        let flag = name(input, at)?;
        let end = flag.end;
        flags.push(flag);
        let after = fws(input, end, NAME_FOLDS);
        match input.get(after).copied() {
            // sig-f-tag ends with a flag, never with FWS.
            None if after == end => return Ok(flags),
            Some(b',') => at = fws(input, after + 1, NAME_FOLDS),
            _ => return Err(FlagsError::Separator(after)),
        }
    }
}

/// Reads the textstring at `start`, without its FWS: letters, digits, `-` and `_`
/// (draft-09 §2.14).
fn name(input: &[u8], start: usize) -> Result<Range<usize>, FlagsError> {
    let mut end = start;
    while let Some(octet) = input.get(end).copied() {
        if !octet.is_ascii_alphanumeric() && octet != b'-' && octet != b'_' {
            break;
        }
        end += 1;
    }
    if end == start {
        return Err(FlagsError::Flag(start));
    }
    Ok(start..end)
}

#[cfg(test)]
mod tests {
    use super::FlagsError::{Flag, Separator};
    use super::flags;

    /// The flags of `input` as text, joined by `|`.
    fn names(input: &str) -> String {
        let mut names = Vec::new();
        for range in flags(input.as_bytes()).unwrap() {
            names.push(&input.as_bytes()[range]);
        }
        String::from_utf8(names.join(&b'|')).unwrap()
    }

    /// HDR-007, draft-09 §2.14, §10.10: flags joined by `,`, with an FWS on each side of the
    /// comma, matched as written.
    #[test]
    fn tag_066_flags() {
        assert_eq!(names("exploded"), "exploded");
        assert_eq!(names("feedback,feedhere"), "feedback|feedhere");
        assert_eq!(names("x-new\r\n ,\r\n exploded"), "x-new|exploded");
        assert_eq!(names("Exploded"), "Exploded");
    }

    /// HDR-007, draft-09 §2.14, §10.10: values that break sig-f-tag.
    #[test]
    fn tag_067_flag_errors() {
        let cases = [
            ("", Flag(0)),
            ("exploded,", Flag(9)),
            (",exploded", Flag(0)),
            ("exploded feedback", Separator(9)),
            ("exploded,,feedback", Flag(9)),
            ("ex.ploded", Separator(2)),
            ("exploded\r\n \r\n \r\n ,x", Separator(14)),
        ];
        for (input, error) in cases {
            assert_eq!(flags(input.as_bytes()), Err(error), "{input:?}");
        }
    }
}
