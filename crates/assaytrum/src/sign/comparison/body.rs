//! The lines of the two bodies, and what a recipe says about those of the original (ADR 0126,
//! draft-12 §5.2).

use super::RevisionError;
use crate::EarlierLines;
use crate::trace::wide;

/// The lines of `body`, each without its CRLF, up to the last one that isn't empty (draft-12
/// §6.1). A bare CR or LF is an octet of its line (ADR 0037).
pub(super) fn lines(body: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (index, pair) in body.windows(2).enumerate() {
        if pair == b"\r\n" {
            lines.extend(body.get(start..index));
            start = index + 2;
        }
    }
    lines.extend(body.get(start..));
    while let Some([]) = lines.last() {
        lines.pop();
    }
    lines
}

/// The earlier lines `original`, all of them replaced, or the error for the first one that no recipe
/// can hold (VAL-261).
pub(super) fn earlier_lines(original: &[&[u8]]) -> Result<Vec<EarlierLines>, RevisionError> {
    let mut replaced = Vec::new();
    for (index, line) in original.iter().enumerate() {
        if line.contains(&b'\r') || line.contains(&b'\n') {
            let line = wide(index) + 1;
            return Err(RevisionError::BodyLineBreak { line });
        }
        replaced.push(line.to_vec());
    }
    if replaced.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![EarlierLines::Replaced(replaced)])
}
