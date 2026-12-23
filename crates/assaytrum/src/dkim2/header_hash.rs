//! The lines of a header section that the DKIM2 header hash takes (draft-09 §6.2): every header
//! field except Message-Instance, DKIM2-Signature and the fields of §4.1 (HCN-005). A line that
//! isn't a header field stays out too (HCN-006). `header_sets` puts them in the order and form of
//! the hash input.

use std::collections::BTreeMap;

use crate::header::section::{HeaderLine, LineKind};

/// The fields that draft-09 §4.1 lists as not signed, lowercased, apart from the two prefixes.
const UNSIGNED: [&[u8]; 14] = [
    b"apparently-to",
    b"arc-authentication-results",
    b"arc-message-signature",
    b"arc-seal",
    b"authentication-results",
    b"delivered-to",
    b"dkim-signature",
    b"dl-expansion-history",
    b"original-recipient",
    b"received",
    b"return-path",
    b"sio-label-history",
    b"x400-received",
    b"x400-trace",
];

/// `Received-*` and `X-*` of draft-09 §4.1: every name that begins with one of these.
const UNSIGNED_PREFIXES: [&[u8]; 2] = [b"received-", b"x-"];

/// The fields that draft-09 §6.2 leaves out, lowercased.
const DKIM2_FIELDS: [&[u8]; 2] = [b"message-instance", b"dkim2-signature"];

/// Why a line of the header section stays out of the DKIM2 header hash (HCN-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// A field that draft-09 §4.1 lists as not signed.
    Unsigned,
    /// A Message-Instance or DKIM2-Signature field (draft-09 §6.2).
    Dkim2Field,
    /// A line that isn't a header field (HCN-006, draft-09 §2.7 and §6.2).
    NotAField,
}

/// A line of the header section that the DKIM2 header hash leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeftOut {
    /// Its index among the lines of the header section.
    pub(crate) line: usize,
    /// The rule that leaves it out.
    pub(crate) rule: Rule,
}

/// The lines of each lowercased field name that the hash takes, in header order. Pushes the
/// lines it leaves out to `left_out`, in header order. `None` when a name lies outside `input`.
pub(super) fn fields_by_name(
    input: &[u8],
    lines: &[HeaderLine],
    left_out: &mut Vec<LeftOut>,
) -> Option<BTreeMap<Vec<u8>, Vec<usize>>> {
    let mut fields: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        let LineKind::Field { name, .. } = &line.kind else {
            let rule = Rule::NotAField;
            left_out.push(LeftOut { line: index, rule });
            continue;
        };
        let name = input.get(name.clone())?;
        if let Some(rule) = rule_for(name) {
            left_out.push(LeftOut { line: index, rule });
            continue;
        }
        // Only a field that the hash takes gets a lowercased copy of its name.
        let key = name.to_ascii_lowercase();
        match fields.get_mut(&key) {
            Some(indices) => indices.push(index),
            None => {
                fields.insert(key, vec![index]);
            }
        }
    }
    Some(fields)
}

/// The rule that leaves out a field named `name`, or `None` when the hash takes it. `name`
/// matches the lists without regard to case (HCN-005).
pub(crate) fn rule_for(name: &[u8]) -> Option<Rule> {
    for field in DKIM2_FIELDS {
        if name.eq_ignore_ascii_case(field) {
            return Some(Rule::Dkim2Field);
        }
    }
    for field in UNSIGNED {
        if name.eq_ignore_ascii_case(field) {
            return Some(Rule::Unsigned);
        }
    }
    for prefix in UNSIGNED_PREFIXES {
        if let Some(start) = name.get(..prefix.len())
            && start.eq_ignore_ascii_case(prefix)
        {
            return Some(Rule::Unsigned);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Rule::{Dkim2Field, NotAField, Unsigned};
    use super::{LeftOut, Rule};
    use crate::base64;
    use crate::crypto::{HashAlgorithm, HashState};
    use crate::dkim2::header_sets::{Field, HeaderSet};
    use crate::header::section::split;

    /// The header section of CAN-220.
    const CAN_220: &str = concat!(
        "DKIM2-Signature: i=1; m=1; d=void.test; s=sel:ed25519-sha256:CCCC\r\n",
        "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n",
        "Received: from mx.void.test\r\n",
        "Subject: Hi\r\nFrom: a@void.test\r\nTo: b@void.test\r\n",
    );

    /// The fields of CAN-221, each with its CRLF.
    const CAN_221: &str = concat!(
        "RECEIVED: x\r\nReceived-SPF: pass\r\nReceivedBy: k\r\nX-Mailer: y\r\nx-spam: z\r\n",
        "Return-Path: <a@void.test>\r\nAuthentication-Results: mx.void.test; none\r\n",
        "DKIM-Signature: v=1\r\nARC-Seal: i=1\r\nDelivered-To: b@void.test\r\n",
        "X400-Received: r\r\nX400-Trace: t\r\nX400-Other: k\r\n",
        "MESSAGE-INSTANCE: m=1\r\ndkim2-SIGNATURE: i=1\r\n",
        "Apparently-To: c@void.test\r\nARC-Authentication-Results: i=1\r\n",
        "ARC-Message-Signature: i=1\r\nDL-Expansion-History: h\r\n",
        "Original-Recipient: o\r\nSIO-Label-History: s\r\n",
    );

    /// The DKIM2 header hash input of `header` as text, the fields it took, and the lines it
    /// left out.
    fn text(header: &str) -> (String, Vec<usize>, Vec<LeftOut>) {
        let section = split(header.as_bytes());
        let lines = section.lines();
        let set = HeaderSet::current(header.as_bytes(), lines).unwrap();
        let mut output = Vec::new();
        assert!(set.hash_input(header.as_bytes(), lines, &mut output));
        let mut taken = Vec::new();
        for field in set.taken() {
            let Field::Line(index) = field else {
                panic!("no recipe gives a field: {field:?}");
            };
            taken.push(index);
        }
        let bytes = String::from_utf8(output).unwrap();
        (bytes, taken, set.left_out().to_vec())
    }

    /// Checks that `input` hashes with `algorithm` to the digest that `expected` writes in base64.
    fn check_hash(algorithm: HashAlgorithm, input: &str, expected: &str) {
        let mut state = HashState::new(algorithm);
        state.update(input.as_bytes());
        let expected = base64::decode(expected.as_bytes()).unwrap();
        assert_eq!(state.finish().as_bytes(), expected);
    }

    fn left_out(line: usize, rule: Rule) -> LeftOut {
        LeftOut { line, rule }
    }

    /// Draft-09 §3.1, §4.1 and §6.2. STEP-222 checks the trace of HCN-009. This test checks the
    /// input, its hashes and the lines behind the trace.
    #[test]
    fn can_220_dkim2_fields_and_trace_fields_stay_out() {
        let (bytes, taken, left) = text(CAN_220);
        let input = "from:a@void.test\r\nsubject:Hi\r\nto:b@void.test\r\n";
        assert_eq!(bytes, input);
        assert_eq!(taken, [4, 3, 5]);
        let expected = [
            left_out(0, Dkim2Field),
            left_out(1, Dkim2Field),
            left_out(2, Unsigned),
        ];
        assert_eq!(left, expected);
        let sha256 = "bBNukCTVlUuHvmk4qjiuxBg/l9xX3MIA/hW0f2sR4Y0=";
        check_hash(HashAlgorithm::Sha256, &bytes, sha256);
        let sha512 = concat!(
            "IM6vYBgfJOctDbAQHzglQN2uyt4ZjK62xUqWkpE7eNsUihJ4e0n9BMpoFlMZJ3sTNYvL9TBtCROPSsxhN6pkSw",
            "==",
        );
        check_hash(HashAlgorithm::Sha512, &bytes, sha512);
    }

    /// Draft-09 §4.1 and §6.2.
    #[test]
    fn can_221_the_lists_of_sections_4_1_and_6_2_match_without_case() {
        let (bytes, taken, left) = text(CAN_221);
        assert_eq!(bytes, "receivedby:k\r\nx400-other:k\r\n");
        assert_eq!(taken, [2, 12]);
        let mut expected = Vec::new();
        for line in [0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11] {
            expected.push(left_out(line, Unsigned));
        }
        expected.push(left_out(13, Dkim2Field));
        expected.push(left_out(14, Dkim2Field));
        for line in 15..21 {
            expected.push(left_out(line, Unsigned));
        }
        assert_eq!(left, expected);
    }

    /// Draft-09 §5.1 and §6.2.
    #[test]
    fn can_222_fields_with_one_name_go_from_the_bottom_up() {
        let (bytes, taken, _) = text("Comments: 1\r\nCOMMENTS: 2\r\n");
        assert_eq!(bytes, "comments:2\r\ncomments:1\r\n");
        assert_eq!(taken, [1, 0]);
    }

    /// Draft-09 §6.2.
    #[test]
    fn can_223_names_compare_octet_by_octet() {
        let header = concat!(
            "Date: d\r\nContent-Type: t\r\nCc: c\r\nContent: x\r\n",
            "Content-Transfer-Encoding: e\r\n",
        );
        let expected = concat!(
            "cc:c\r\ncontent:x\r\ncontent-transfer-encoding:e\r\n",
            "content-type:t\r\ndate:d\r\n",
        );
        assert_eq!(text(header).0, expected);
    }

    /// Draft-09 §6.2 and §5.1: only the order of two fields with one name counts.
    #[test]
    fn can_282_fields_in_every_order() {
        let fields = [
            "To: t\r\n",
            "CONTENT-TYPE: c\r\n",
            "Content: x\r\n",
            "cc: d\r\n",
        ];
        let expected = "cc:d\r\ncontent:x\r\ncontent-type:c\r\nto:t\r\n";
        let mut orders = BTreeSet::new();
        for number in 0..24 {
            // The place of each field among those before it: `number` in the bases 1, 2, 3 and 4.
            let mut rest = number;
            let mut order = Vec::new();
            for (before, field) in fields.into_iter().enumerate() {
                order.insert(rest % (before + 1), field);
                rest /= before + 1;
            }
            assert_eq!(text(&order.concat()).0, expected, "{order:?}");
            orders.insert(order);
        }
        assert_eq!(orders.len(), 24);
        let swapped = text("To: 2\r\nCc: d\r\nTo: 1\r\n").0;
        assert_ne!(text("To: 1\r\nCc: d\r\nTo: 2\r\n").0, swapped);
    }

    /// Draft-09 §6.2, with the `relaxed` form of HCN-002.
    #[test]
    fn can_224_each_field_gets_the_relaxed_form() {
        let header = "SUBJect:  A \t B \r\nTo: a@void.test,\r\n\tb@void.test\r\n";
        let expected = "subject:A B\r\nto:a@void.test, b@void.test\r\n";
        assert_eq!(text(header).0, expected);
    }

    /// Draft-09 §3.1 and §6.2.
    #[test]
    fn can_225_only_fields_left_out_give_an_empty_input() {
        let (bytes, taken, left) = text("Received: x\r\nX-Spam: y\r\n");
        assert_eq!(bytes, "");
        assert!(taken.is_empty());
        assert_eq!(left, [left_out(0, Unsigned), left_out(1, Unsigned)]);
        let sha256 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        check_hash(HashAlgorithm::Sha256, &bytes, sha256);
    }

    /// Draft-09 §2.7 and §6.2 (HCN-006). STEP-222 checks the caution of CAN-260. This test checks
    /// the rule behind it.
    #[test]
    fn can_260_a_line_that_is_no_field_stays_out() {
        let header = "Subject: Hi\r\nnot a field\r\nFrom: a@void.test\r\n";
        let (bytes, taken, left) = text(header);
        assert_eq!(bytes, "from:a@void.test\r\nsubject:Hi\r\n");
        assert_eq!(taken, [2, 0]);
        assert_eq!(left, [left_out(1, NotAField)]);
    }
}
