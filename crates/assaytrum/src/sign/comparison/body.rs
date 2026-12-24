//! The comparison of two bodies line by line: which lines of the original the edited body still
//! has (ADR 0126, draft-12 §5.2).

use std::collections::BTreeMap;
use std::ops::Range;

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

/// The earlier lines `original` in terms of the lines `edited` of the new body, or the error for
/// the first replaced line that no recipe can hold (VAL-261).
pub(super) fn earlier_lines(
    original: &[&[u8]],
    edited: &[&[u8]],
) -> Result<Vec<EarlierLines>, RevisionError> {
    let mut runs = Vec::new();
    for (index, (line, kept)) in original.iter().zip(kept(original, edited)).enumerate() {
        match kept {
            Some(place) => push_unchanged(wide(place) + 1, &mut runs),
            None if line.contains(&b'\r') || line.contains(&b'\n') => {
                let line = wide(index) + 1;
                return Err(RevisionError::BodyLineBreak { line });
            }
            None => push_replaced(line, &mut runs),
        }
    }
    Ok(runs)
}

/// Adds the line `number` of the new body, which counts from 1, to `runs`.
fn push_unchanged(number: u64, runs: &mut Vec<EarlierLines>) {
    if let Some(EarlierLines::Unchanged { last, .. }) = runs.last_mut()
        && *last + 1 == number
    {
        *last = number;
        return;
    }
    runs.push(EarlierLines::Unchanged {
        first: number,
        last: number,
    });
}

/// Adds the replaced line `line` to `runs`.
fn push_replaced(line: &[u8], runs: &mut Vec<EarlierLines>) {
    if let Some(EarlierLines::Replaced(lines)) = runs.last_mut() {
        lines.push(line.to_vec());
        return;
    }
    runs.push(EarlierLines::Replaced(vec![line.to_vec()]));
}

/// The place in `edited` of each line of `original` that counts as unchanged, in ascending order,
/// and `None` for each other line.
fn kept(original: &[&[u8]], edited: &[&[u8]]) -> Vec<Option<usize>> {
    let mut comparison = Comparison {
        original,
        edited,
        kept: vec![None; original.len()],
    };
    let rest = comparison.trim(Part {
        original: 0..original.len(),
        edited: 0..edited.len(),
    });
    let mut start = (rest.original.start, rest.edited.start);
    for (old, new) in comparison.fixed_points(&rest) {
        comparison.keep(old, new);
        comparison.trim(Part {
            original: start.0..old,
            edited: start.1..new,
        });
        start = (old + 1, new + 1);
    }
    comparison.trim(Part {
        original: start.0..rest.original.end,
        edited: start.1..rest.edited.end,
    });
    comparison.kept
}

/// Lines of both bodies that stand between two pairs of equal lines.
struct Part {
    /// The places of its lines in the original body.
    original: Range<usize>,
    /// The places of its lines in the edited body.
    edited: Range<usize>,
}

/// Two bodies, and what the comparison found so far.
struct Comparison<'m> {
    original: &'m [&'m [u8]],
    edited: &'m [&'m [u8]],
    /// The place in `edited` of each line of `original` that counts as unchanged.
    kept: Vec<Option<usize>>,
}

impl<'m> Comparison<'m> {
    /// Keeps the equal lines at the start and at the end of `part`, and gives the part between
    /// them.
    fn trim(&mut self, mut part: Part) -> Part {
        while !part.original.is_empty()
            && !part.edited.is_empty()
            && self.same(part.original.start, part.edited.start)
        {
            self.keep(part.original.start, part.edited.start);
            part.original.start += 1;
            part.edited.start += 1;
        }
        while !part.original.is_empty()
            && !part.edited.is_empty()
            && self.same(part.original.end - 1, part.edited.end - 1)
        {
            part.original.end -= 1;
            part.edited.end -= 1;
            self.keep(part.original.end, part.edited.end);
        }
        part
    }

    /// Whether the line at `old` of the original is the line at `new` of the edited body.
    fn same(&self, old: usize, new: usize) -> bool {
        match (self.original.get(old), self.edited.get(new)) {
            (Some(old), Some(new)) => old == new,
            _ => false,
        }
    }

    /// Counts the line at `old` of the original as the line at `new` of the edited body.
    fn keep(&mut self, old: usize, new: usize) {
        if let Some(place) = self.kept.get_mut(old) {
            *place = Some(new);
        }
    }

    /// The fixed points of `part`: the places of the lines that occur once in each of its two
    /// sides, as far as they keep their order.
    fn fixed_points(&self, part: &Part) -> Vec<(usize, usize)> {
        let places = single(self.original, &part.original);
        let mut found = BTreeMap::new();
        for (line, new) in single(self.edited, &part.edited) {
            if let (Some(new), Some(Some(old))) = (new, places.get(line)) {
                found.insert(new, *old);
            }
        }
        in_order(&found)
    }
}

/// The place in `lines` of each line of `range`, or `None` for a line that occurs there more than
/// once.
fn single<'m>(lines: &[&'m [u8]], range: &Range<usize>) -> BTreeMap<&'m [u8], Option<usize>> {
    let mut places = BTreeMap::new();
    let lines = lines.iter().enumerate();
    for (place, line) in lines.take(range.end).skip(range.start) {
        match places.get_mut(line) {
            Some(earlier) => *earlier = None,
            None => {
                places.insert(*line, Some(place));
            }
        }
    }
    places
}

/// The most of `places`, which gives a place in the original for places in the edited body, that
/// ascend in both bodies. Each pair starts with the place in the original.
fn in_order(places: &BTreeMap<usize, usize>) -> Vec<(usize, usize)> {
    // For each length, the end of a run of that length: the one that ends first in the original.
    let mut ends: Vec<usize> = Vec::new();
    // The pair before each pair in the longest run that ends with it, by its place in the
    // original.
    let mut before = BTreeMap::new();
    for (new, old) in places {
        let (Ok(at) | Err(at)) = ends.binary_search(old);
        let previous = match at.checked_sub(1) {
            Some(shorter) => ends.get(shorter).copied(),
            None => None,
        };
        before.insert(*old, (*new, previous));
        match ends.get_mut(at) {
            Some(end) => *end = *old,
            None => ends.push(*old),
        }
    }
    let mut run = Vec::new();
    let mut end = ends.last().copied();
    while let Some(old) = end
        && let Some((new, previous)) = before.get(&old)
    {
        run.push((old, *new));
        end = *previous;
    }
    run.reverse();
    run
}
