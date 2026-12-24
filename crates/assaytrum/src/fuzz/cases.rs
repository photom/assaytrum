//! The fuzz entry point of the reader of demo cases.

use super::snapshots::explained;
use crate::{DemoCase, DocumentLimits, Snapshot};

/// Reads `input` as a demo case (RES-053). Returns whether an error has an offset within `input`,
/// or a major version other than 1, and whether a case reads back from its bytes, writes the same
/// bytes again, and holds a snapshot that stands alone.
pub fn demo_case(input: &[u8]) -> bool {
    let limits = DocumentLimits::default();
    let mut case = match DemoCase::parse(input, &limits) {
        Ok(case) => case,
        Err(error) => return explained(&error, input),
    };
    // A case that is written again holds only the options of the format.
    case.unknown_options.clear();
    let written = case.to_bytes();
    let alone = Snapshot::parse(&case.snapshot.to_bytes(), &limits);
    match (DemoCase::parse(&written, &limits), alone) {
        (Ok(again), Ok(snapshot)) => {
            again == case && again.to_bytes() == written && snapshot == case.snapshot
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::demo_case;
    use crate::fuzz::snapshots::tests::changed;
    use crate::random::Random;
    use crate::snapshot::tests::FIXED;
    use crate::{DemoCase, DocumentLimits};

    /// The members of a case before its snapshot.
    const MEMBERS: &str = r#"{"v":[1,0],"type":"case","message":{"text":"A: b\n","from":["sender"]},"line_endings":"lf","client_ip":"192.0.2.9","helo":{"text":"mx.void.test","from":["sender"]},"mail_from":{"text":"<>","from":["sender"]},"rcpt_to":[{"text":"<b@next.test>","from":["sender"]}],"time":1000,"options":{"kinds":["spf_helo","spf_mail_from","dkim","dmarc"],"time_checks":true,"dmarc_mode":"rfc9989"},"snapshot":"#;

    /// Changes of a case: a part, and what takes its place.
    const CHANGES: [(&str, &str); 12] = [
        ("\"case\"", "\"snapshot\""),
        ("\"lf\"", "\"crlf\""),
        ("\"lf\"", "\"cr\""),
        ("192.0.2.9", "::ffff:c000:209"),
        ("192.0.2.9", "192.0.2"),
        ("\"helo\"", "\"later\""),
        ("1000", "1000000000000"),
        ("\"dkim\",", ""),
        ("\"dkim\",", "\"dkim\",\"dkim\","),
        ("\"time_checks\":true", "\"time_checks\":false,\"later\":[]"),
        ("rfc9989", "rfc7489"),
        (",\"dmarc_mode\":\"rfc9989\"", ""),
    ];

    /// DEM-004, PAR-001, TRC-007.
    #[test]
    fn res_053_any_demo_case() {
        let mut random = Random::new(0x510e_527f_ade6_82d1);
        let mut outcomes = BTreeSet::new();
        for _ in 0..1_000 {
            let mut text = MEMBERS.to_owned();
            for _ in 0..random.below(3) {
                let (from, to) = CHANGES[random.below(CHANGES.len())];
                text = text.replacen(from, to, 1);
            }
            let input = changed(&mut random, format!("{text}{FIXED}}}"));
            assert!(demo_case(&input), "{}", input.escape_ascii());
            outcomes.insert(match DemoCase::parse(&input, &DocumentLimits::default()) {
                Ok(case) if case.unknown_options.is_empty() => "read",
                Ok(_) => "read in part",
                Err(error) => error.code(),
            });
        }
        assert_eq!(outcomes.len(), 8, "{outcomes:?}");
    }
}
