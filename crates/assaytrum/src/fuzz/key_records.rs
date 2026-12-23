//! The fuzz entry point of the readers of DKIM and DKIM2 key records and Domain Policy Records.

use crate::dkim::key::{KeyData, KeyRead, read_key};
#[cfg(feature = "unstable-dkim2")]
use crate::{
    dkim::key::Dropped,
    dkim2::key::{self, Problem},
    dkim2::policy::{self, PolicyRead},
};

/// Reads `input` as a DKIM key record, a DKIM2 key record and a Domain Policy Record (KEY-096).
/// Returns whether each rule that a record breaks has an offset within `input` or at its end,
/// whether the data of each key isn't empty and is shorter than `input`, and whether the two
/// readers of key records agree on the data and on the version.
pub fn key_record(input: &[u8]) -> bool {
    let read = read_key(input);
    let kept = match &read {
        KeyRead::Key(record) => match &record.data {
            KeyData::Data(data) => fits(input, data),
            KeyData::Revoked => true,
        },
        KeyRead::Dropped(_) => true,
        KeyRead::Malformed(fault) => fault.offset <= input.len(),
    };
    #[cfg(feature = "unstable-dkim2")]
    let kept = kept && dkim2_key(input, &read) && policy(input);
    kept
}

/// Whether `data`, the decoded `p=` of the record `input`, holds octets, and fewer than `input`.
fn fits(input: &[u8], data: &[u8]) -> bool {
    !data.is_empty() && data.len() < input.len()
}

/// What [`key_record`] checks of a DKIM2 key record. `dkim` is what the reader of DKIM key records
/// gave for it. Both readers drop a record that begins with another `v=` than `DKIM1`, whatever
/// follows it (RFC 6376 §3.6.1, dns-04 §4.1), and one record is never several.
#[cfg(feature = "unstable-dkim2")]
fn dkim2_key(input: &[u8], dkim: &KeyRead) -> bool {
    let dropped = *dkim == KeyRead::Dropped(Dropped::Version);
    let kept = match key::read(&[input]) {
        key::KeyRead::Key(key) => {
            let same = match dkim {
                KeyRead::Key(record) => record.data == KeyData::Data(key.data.clone()),
                KeyRead::Dropped(_) | KeyRead::Malformed(_) => true,
            };
            same && fits(input, &key.data)
        }
        key::KeyRead::Problem(Problem::Syntax(_, at)) => at <= input.len(),
        key::KeyRead::Problem(Problem::Missing) => return dropped,
        key::KeyRead::Problem(Problem::Revoked) => match dkim {
            KeyRead::Key(record) => record.data == KeyData::Revoked,
            KeyRead::Dropped(_) | KeyRead::Malformed(_) => true,
        },
        key::KeyRead::Problem(Problem::Multiple) => false,
    };
    kept && !dropped
}

/// What [`key_record`] checks of a Domain Policy Record. A record doesn't apply when its first tag
/// isn't `v=DKIM1` (dns-04 §5), and one record is never several.
#[cfg(feature = "unstable-dkim2")]
fn policy(input: &[u8]) -> bool {
    match policy::read(&[input]) {
        PolicyRead::Policy(_) => policy::applies(input),
        PolicyRead::Malformed(_, at) => policy::applies(input) && at <= input.len(),
        PolicyRead::Absent => !policy::applies(input),
        PolicyRead::Multiple => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::key_record;
    use crate::dkim::key::{Dropped, KeyRead, read_key};
    use crate::random::Random;

    /// REC-050 to REC-053, SAF-001, RFC 6376 §3.6.1 and dns-04 §4: records of up to 64 KiB, among
    /// which each outcome of a DKIM key record comes up.
    #[test]
    fn key_090_any_key_record() {
        let parts = [
            "v=DKIM1",
            "v=DKIM1;",
            "v=DKIM2",
            "v\r\n \r\n =DKIM2",
            "v=\r\n \r\n DKIM1",
            "\r\n \r\n v=DKIM2",
            "k=rsa",
            "k=ed25519",
            "k=x",
            "k=x-",
            "h=sha256",
            "h=sha1:sha256",
            "s=email",
            "s=*",
            "s=x; p=AAAA",
            "t=y:s",
            "n=a=20b",
            "p=",
            "p=AAAA",
            "p=AA AA",
            "p=QQ",
            "x=1",
            "f=strict",
            "f=a:strict",
            "f=a-",
            "f=a b",
            ";",
            ";",
            ";",
            "; ",
            ":",
            "=",
            " ",
            "\r\n ",
            "\u{e9}",
            "A",
        ];
        let mut random = Random::new(0x1f83_d9ab_fb41_bd6b);
        let mut outcomes = BTreeSet::new();
        for round in 0..6_000 {
            let count = match round % 1_000 {
                0 => 14_000,
                _ => random.below(10),
            };
            let text = random.text(&parts, count);
            assert!(key_record(text.as_bytes()), "{text:?}");
            outcomes.insert(match read_key(text.as_bytes()) {
                KeyRead::Key(_) => "key",
                KeyRead::Dropped(Dropped::Version) => "version",
                KeyRead::Dropped(Dropped::Service) => "service",
                KeyRead::Malformed(_) => "malformed",
            });
        }
        assert_eq!(outcomes.len(), 4, "{outcomes:?}");
    }
}
