//! Punycode (RFC 3492): the Bootstring parameters of §5, and the decoding and encoding
//! procedures of §6 with the overflow checks of §6.4. A-labels hold Punycode after their
//! `xn--` prefix (RFC 5890 §2.3.2.1).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the lookup form comes later")
)]

/// Why a Punycode string doesn't decode (§6.2), or a string doesn't encode (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PunycodeError {
    /// A code point before the last delimiter that isn't basic, at this offset.
    NotBasic(usize),
    /// An octet after the last delimiter that has no digit-value, at this offset.
    NotDigit(usize),
    /// The input ends inside a variable-length integer.
    Truncated,
    /// A value that doesn't fit in 32 bits (§6.4).
    Overflow,
    /// A decoded value that isn't a Unicode scalar value: a surrogate, or past U+10FFFF.
    NotScalar(u32),
}

/// Decodes the Punycode string `input`, with no `xn--` prefix, into code points (§6.2).
pub(crate) fn decode(input: &[u8]) -> Result<Vec<char>, PunycodeError> {
    let _ = input;
    Err(PunycodeError::Truncated)
}

/// Appends the Punycode of `input`, with no `xn--` prefix, to `output` (§6.3).
pub(crate) fn encode(input: &[char], output: &mut Vec<u8>) -> Result<(), PunycodeError> {
    let _ = (input, output);
    Err(PunycodeError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::PunycodeError::{NotBasic, NotDigit, NotScalar, Overflow, Truncated};
    use super::{decode, encode};

    /// Checks one sample of RFC 3492 §7.1: `code_points` in hex, and its Punycode.
    fn sample(code_points: &str, punycode: &str) {
        let mut expected = Vec::new();
        for hex in code_points.split(' ') {
            let value = u32::from_str_radix(hex, 16).unwrap();
            expected.push(char::from_u32(value).unwrap());
        }
        assert_eq!(decode(punycode.as_bytes()).unwrap(), expected, "{punycode}");
        // The encoder writes lowercase digits. Only the digits after the last delimiter carry
        // the mixed-case annotation of Appendix A, so only they are lowercased.
        let written = match punycode.rfind('-') {
            Some(delimiter) => {
                let (basic, deltas) = punycode.split_at(delimiter);
                basic.to_owned() + &deltas.to_ascii_lowercase()
            }
            None => punycode.to_ascii_lowercase(),
        };
        let mut output = Vec::new();
        encode(&expected, &mut output).unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), written, "{code_points}");
    }

    /// RFC 3492 §7.1 and §5: samples (A) to (K), the translations of one sentence.
    #[test]
    fn dom_012_the_translated_samples_decode_and_encode() {
        // (A)
        sample(
            "0644 064A 0647 0645 0627 0628 062A 0643 0644 0645 0648 0634 0639 0631 \
            0628 064A 061F",
            "egbpdaj6bu4bxfgehfvwxn",
        );
        // (B)
        sample(
            "4ED6 4EEC 4E3A 4EC0 4E48 4E0D 8BF4 4E2D 6587",
            "ihqwcrb4cv8a8dqg056pqjye",
        );
        // (C)
        sample(
            "4ED6 5011 7232 4EC0 9EBD 4E0D 8AAA 4E2D 6587",
            "ihqwctvzc91f659drss3x8bo0yb",
        );
        // (D)
        sample(
            "0050 0072 006F 010D 0070 0072 006F 0073 0074 011B 006E 0065 006D 006C \
            0075 0076 00ED 010D 0065 0073 006B 0079",
            "Proprostnemluvesky-uyb24dma41a",
        );
        // (E)
        sample(
            "05DC 05DE 05D4 05D4 05DD 05E4 05E9 05D5 05D8 05DC 05D0 05DE 05D3 05D1 \
            05E8 05D9 05DD 05E2 05D1 05E8 05D9 05EA",
            "4dbcagdahymbxekheh6e0a7fei0b",
        );
        // (F)
        sample(
            "092F 0939 0932 094B 0917 0939 093F 0928 094D 0926 0940 0915 094D 092F \
            094B 0902 0928 0939 0940 0902 092C 094B 0932 0938 0915 0924 0947 0939 \
            0948 0902",
            "i1baa7eci9glrd9b2ae1bj0hfcgg6iyaf8o0a1dig0cd",
        );
        // (G)
        sample(
            "306A 305C 307F 3093 306A 65E5 672C 8A9E 3092 8A71 3057 3066 304F 308C \
            306A 3044 306E 304B",
            "n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa",
        );
        // (H)
        sample(
            "C138 ACC4 C758 BAA8 B4E0 C0AC B78C B4E4 C774 D55C AD6D C5B4 B97C C774 \
            D574 D55C B2E4 BA74 C5BC B9C8 B098 C88B C744 AE4C",
            "989aomsvi5e83db1d2a355cv1e0vak1dwrv93d5xbh15a0dt30a5jpsd879ccm6fea98c",
        );
        // (I)
        sample(
            "043F 043E 0447 0435 043C 0443 0436 0435 043E 043D 0438 043D 0435 0433 \
            043E 0432 043E 0440 044F 0442 043F 043E 0440 0443 0441 0441 043A 0438",
            "b1abfaaepdrnnbgefbaDotcwatmq2g4l",
        );
        // (J)
        sample(
            "0050 006F 0072 0071 0075 00E9 006E 006F 0070 0075 0065 0064 0065 006E \
            0073 0069 006D 0070 006C 0065 006D 0065 006E 0074 0065 0068 0061 0062 \
            006C 0061 0072 0065 006E 0045 0073 0070 0061 00F1 006F 006C",
            "PorqunopuedensimplementehablarenEspaol-fmd56a",
        );
        // (K)
        sample(
            "0054 1EA1 0069 0073 0061 006F 0068 1ECD 006B 0068 00F4 006E 0067 0074 \
            0068 1EC3 0063 0068 1EC9 006E 00F3 0069 0074 0069 1EBF 006E 0067 0056 \
            0069 1EC7 0074",
            "TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g",
        );
    }

    /// RFC 3492 §7.1 and §5: samples (L) to (S), the Japanese names and the ASCII string.
    #[test]
    fn dom_012_the_other_samples_decode_and_encode() {
        // (L)
        sample(
            "0033 5E74 0042 7D44 91D1 516B 5148 751F",
            "3B-ww4c5e180e575a65lsy2b",
        );
        // (M)
        sample(
            "5B89 5BA4 5948 7F8E 6075 002D 0077 0069 0074 0068 002D 0053 0055 0050 \
            0045 0052 002D 004D 004F 004E 004B 0045 0059 0053",
            "-with-SUPER-MONKEYS-pc58ag80a8qai00g7n9n",
        );
        // (N)
        sample(
            "0048 0065 006C 006C 006F 002D 0041 006E 006F 0074 0068 0065 0072 002D \
            0057 0061 0079 002D 305D 308C 305E 308C 306E 5834 6240",
            "Hello-Another-Way--fc4qua05auwb3674vfr0b",
        );
        // (O)
        sample(
            "3072 3068 3064 5C4B 6839 306E 4E0B 0032",
            "2-u9tlzr9756bt3uc0v",
        );
        // (P)
        sample(
            "004D 0061 006A 0069 3067 004B 006F 0069 3059 308B 0035 79D2 524D",
            "MajiKoi5-783gue6qz075azm5e",
        );
        // (Q)
        sample(
            "30D1 30D5 30A3 30FC 0064 0065 30EB 30F3 30D0",
            "de-jg4avhby1noc0d",
        );
        // (R)
        sample("305D 306E 30B9 30D4 30FC 30C9 3067", "d9juau41awczczp");
        // (S)
        sample(
            "002D 003E 0020 0024 0031 002E 0030 0030 0020 003C 002D",
            "-> $1.00 <--",
        );
    }

    /// RFC 3492 §6.2 and §6.4.
    #[test]
    fn dom_025_strings_that_do_not_decode() {
        assert_eq!(decode("ü-a".as_bytes()), Err(NotBasic(0)));
        assert_eq!(decode(b"a-!"), Err(NotDigit(2)));
        assert_eq!(decode(b"b"), Err(Truncated));
        assert_eq!(decode(b"9999999999"), Err(Overflow));
        assert_eq!(decode(b"bb0c"), Err(NotScalar(0xDCC2)));
        assert_eq!(decode(b"zz99z"), Err(NotScalar(0x0035_F131)));
    }
}
