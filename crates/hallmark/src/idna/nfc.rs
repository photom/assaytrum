//! Whether a label is in Normalization Form C (RFC 5891 §5.4, UAX #15), from the data of the
//! generated table.

use super::unicode::{Decomposition, canonical_decomposition, combining_class, primary_composite};

/// The constants of Hangul syllable composition (Unicode §3.12).
const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// Whether `label` is in Normalization Form C: toNFC leaves it as it is.
pub(crate) fn is_nfc(label: &[char]) -> bool {
    let mut decomposed = Vec::with_capacity(label.len());
    for character in label {
        decompose(*character, &mut decomposed);
    }
    reorder(&mut decomposed);
    compose(&decomposed) == label
}

/// Appends the full canonical decomposition of `character`, which applies every canonical mapping again
/// to its result, and decomposes Hangul syllables (Unicode §3.12).
fn decompose(character: char, output: &mut Vec<char>) {
    if let Some(index) = u32::from(character).checked_sub(S_BASE)
        && index < S_COUNT
    {
        push_code(output, L_BASE + index / N_COUNT);
        push_code(output, V_BASE + index % N_COUNT / T_COUNT);
        if !index.is_multiple_of(T_COUNT) {
            push_code(output, T_BASE + index % T_COUNT);
        }
        return;
    }
    match canonical_decomposition(character) {
        Some(Decomposition::Two(first, second)) => {
            decompose(first, output);
            decompose(second, output);
        }
        Some(Decomposition::One(single)) => decompose(single, output),
        None => output.push(character),
    }
}

/// Sorts each run of code points whose combining class isn't 0 by class, keeping the order of
/// equal classes (the canonical ordering algorithm, Unicode §3.11). Each code point gets the key
/// of the number of starters up to it, its class and its position, so a starter stays first in
/// its run and one sort orders every run, in time that grows as n log n with the label.
fn reorder(chars: &mut [char]) {
    let mut keyed = Vec::with_capacity(chars.len());
    let mut starters = 0_usize;
    for (position, character) in chars.iter().enumerate() {
        let class = combining_class(*character);
        if class == 0 {
            starters += 1;
        }
        keyed.push((starters, class, position, *character));
    }
    // The positions differ, so no two keys are equal and the sort keeps equal classes in order.
    keyed.sort_unstable();
    for (slot, (.., character)) in chars.iter_mut().zip(&keyed) {
        *slot = *character;
    }
}

/// The canonical composition algorithm (Unicode §3.11): when a code point isn't blocked from the
/// last starter and the two have a primary composite, the composite replaces the starter and
/// the code point is dropped.
fn compose(chars: &[char]) -> Vec<char> {
    let mut output: Vec<char> = Vec::with_capacity(chars.len());
    // The index in `output` of the last starter, none before the first one.
    let mut starter = None;
    // The combining class of the last code point in `output`.
    let mut last_class = 0;
    for character in chars {
        let class = combining_class(*character);
        // Not blocked: next to the starter, or after code points of lower classes only, which
        // the canonical ordering puts in ascending order.
        if let Some(at) = starter
            && (at + 1 == output.len() || (last_class != 0 && last_class < class))
            && let Some(base) = output.get_mut(at)
            && let Some(composite) = composite(*base, *character)
        {
            *base = composite;
            continue;
        }
        if class == 0 {
            starter = Some(output.len());
        }
        output.push(*character);
        last_class = class;
    }
    output
}

/// The primary composite of `base` and `character`: a Hangul syllable (Unicode §3.12) or a pair of the
/// table.
fn composite(base: char, character: char) -> Option<char> {
    let (base_code, code) = (u32::from(base), u32::from(character));
    if let (Some(l_index), Some(v_index)) =
        (base_code.checked_sub(L_BASE), code.checked_sub(V_BASE))
        && l_index < L_COUNT
        && v_index < V_COUNT
    {
        return char::from_u32(S_BASE + (l_index * V_COUNT + v_index) * T_COUNT);
    }
    if let (Some(s_index), Some(t_index)) =
        (base_code.checked_sub(S_BASE), code.checked_sub(T_BASE))
        && s_index < S_COUNT
        && s_index.is_multiple_of(T_COUNT)
        && t_index > 0
        && t_index < T_COUNT
    {
        return char::from_u32(base_code + t_index);
    }
    primary_composite(base, character)
}

/// Appends the code point `code`. The Hangul arithmetic keeps it within U+1100..U+11FF, where
/// every value is a scalar value, so `from_u32` never gives `None` here.
fn push_code(output: &mut Vec<char>, code: u32) {
    if let Some(character) = char::from_u32(code) {
        output.push(character);
    }
}

#[cfg(test)]
mod tests {
    use super::is_nfc;

    /// UAX #15 and RFC 5891 §5.4: decomposition, reordering, blocking and composition, Hangul
    /// syllables, a singleton, a composition exclusion and a non-starter decomposition.
    #[test]
    fn dom_040_labels_in_and_out_of_nfc() {
        let cases = [
            ("bücher", true),
            ("bu\u{308}cher", false),
            ("\u{1100}\u{1161}", false),
            ("\u{AC00}\u{11A8}", false),
            ("\u{AC01}", true),
            ("a\u{328}\u{301}", false),
            ("\u{105}\u{301}", true),
            ("\u{212B}", false),
            ("\u{958}", false),
            ("\u{344}", false),
            ("a\u{5AE}\u{300}", false),
            ("\u{E0}\u{5AE}", true),
            ("例え", true),
            ("a\u{301}\u{301}", false),
            ("\u{E1}\u{301}", true),
            ("\u{1E0A}\u{323}", false),
            ("\u{1E0C}\u{307}", true),
        ];
        for (label, expected) in cases {
            let chars: Vec<char> = label.chars().collect();
            assert_eq!(is_nfc(&chars), expected, "{label:?}");
        }
    }

    /// ADR 0064: a label of 20,000 U+0301 then 20,000 U+0323, whose marks the canonical ordering
    /// has to reverse, is decided by one sort, not by moving each mark past the others.
    #[test]
    fn dom_042_a_long_run_of_marks_is_sorted_once() {
        let mut label = vec!['a'];
        label.extend(std::iter::repeat_n('\u{301}', 20_000));
        label.extend(std::iter::repeat_n('\u{323}', 20_000));
        assert!(!is_nfc(&label));
    }
}
