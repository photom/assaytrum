//! Whether a label is in Normalization Form C (RFC 5891 §5.4, UAX #15), from the data of the
//! generated table.

#![cfg_attr(not(test), expect(dead_code, reason = "the lookup form comes later"))]

/// Whether `label` is in Normalization Form C: toNFC leaves it as it is.
pub(crate) fn is_nfc(label: &[char]) -> bool {
    let _ = label;
    true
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
}
