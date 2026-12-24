//! Tests of the answers that DNS messages give. The scenarios are in docs/testing/demo.md.

use core::net::Ipv4Addr;

use assaytrum::{Answer, QuestionType, Record};

use super::answer;
use crate::dns_query::query;

/// The response of RFC 8484 §4.2.2.
const RFC_8484: &[u8; 61] = b"\x00\x00\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x07example\x03com\
    \x00\x00\x1c\x00\x01\xc0\x0c\x00\x1c\x00\x01\x00\x00\x0e\x7d\x00\x10\x20\x01\x0d\xb8\xab\xcd\x00\x12\
    \x00\x01\x00\x02\x00\x03\x00\x04";
/// A pointer to the name of the question.
const NAME: &[u8] = b"\xc0\x0c";

/// A record of a response: the owner, the number of the type and the data.
type Given<'a> = (&'a [u8], u8, &'a [u8]);

/// A response to the question for `record_type` at `a.test`, with `flags` in place of those of a
/// complete response, and `records`.
fn response(record_type: QuestionType, flags: u16, records: &[Given<'_>]) -> Vec<u8> {
    let mut message = query(record_type, b"a.test").unwrap();
    message[2..4].copy_from_slice(&flags.to_be_bytes());
    message[7] = u8::try_from(records.len()).unwrap();
    for (owner, number, data) in records {
        message.extend_from_slice(owner);
        message.extend_from_slice(&[0, *number, 0, 1, 0, 0, 0, 60, 0]);
        message.push(u8::try_from(data.len()).unwrap());
        message.extend_from_slice(data);
    }
    message
}

/// The answer to the question for `record_type` at `a.test` from a complete response with
/// `records`.
fn records(record_type: QuestionType, records: &[Given<'_>]) -> Answer {
    answer(
        record_type,
        b"a.test",
        &response(record_type, 0x8180, records),
    )
}

/// The temporary failure with `text`.
fn failure(text: &str) -> Answer {
    Answer::TemporaryFailure(Some(text.as_bytes().to_vec()))
}

/// DEMO-041, DEM-016, DNS-006 and RFC 8484 §4.2.2.
#[test]
fn demo_041_the_response_of_rfc_8484() {
    let address = "2001:db8:abcd:12:1:2:3:4".parse().unwrap();
    assert_eq!(
        answer(QuestionType::Aaaa, b"www.example.com", RFC_8484),
        Answer::Records(vec![Record::Aaaa(address)])
    );
}

/// DEMO-042, DNS-006, RFC 1035 §4.1.4 and RFC 4343 §2: two records of each type, in the order of
/// the response, with an owner in other letter case and names that end in a pointer.
#[test]
fn demo_042_two_records_of_each_type() {
    // Octet 14 of the message starts the label `test`.
    let owner: &[u8] = b"\x01A\xc0\x0e";
    let cases = [
        (
            QuestionType::A,
            [
                (NAME, 1, &b"\xc0\x00\x02\x01"[..]),
                (owner, 1, b"\xc0\x00\x02\x02"),
            ],
            [
                Record::A(Ipv4Addr::new(192, 0, 2, 1)),
                Record::A(Ipv4Addr::new(192, 0, 2, 2)),
            ],
        ),
        (
            QuestionType::Mx,
            [
                (NAME, 15, b"\x00\x0a\x02mx\xc0\x0c"),
                (owner, 15, b"\x01\x00\x00"),
            ],
            [
                Record::Mx {
                    preference: 10,
                    exchange: b"mx.a.test".to_vec(),
                },
                Record::Mx {
                    preference: 256,
                    exchange: Vec::new(),
                },
            ],
        ),
        (
            QuestionType::Ptr,
            [
                (NAME, 12, b"\x04mail\x04void\xc0\x0e"),
                (owner, 12, b"\xc0\x0e"),
            ],
            [
                Record::Ptr(b"mail.void.test".to_vec()),
                Record::Ptr(b"test".to_vec()),
            ],
        ),
        (
            QuestionType::Txt,
            [(NAME, 16, b"\x01x\x00\x02yz"), (owner, 16, b"\x00")],
            [
                Record::Txt(vec![b"x".to_vec(), Vec::new(), b"yz".to_vec()]),
                Record::Txt(vec![Vec::new()]),
            ],
        ),
    ];
    for (record_type, given, expected) in cases {
        assert_eq!(
            records(record_type, &given),
            Answer::Records(expected.to_vec())
        );
    }
}

/// DEMO-052, DNS-002, RFC 1035 §4.1.1 and §4.1.3: records of another type, name or class aren't part
/// of the answer, and RCODE 3 says that the name doesn't exist.
#[test]
fn demo_052_no_records_and_no_name() {
    let kind = QuestionType::A;
    let address = b"\xc0\x00\x02\x01";
    let others: [Given<'_>; 2] = [(NAME, 99, address), (b"\x01b\xc0\x0e", 1, address)];
    assert_eq!(records(kind, &others), Answer::NoRecords);
    assert_eq!(records(kind, &[]), Answer::NoRecords);
    let mut chaos = response(kind, 0x8180, &[(NAME, 1, address)]);
    // Octet 24 starts the record, and octet 29 ends its class. The class CH is 3.
    chaos[29] = 3;
    assert_eq!(answer(kind, b"a.test", &chaos), Answer::NoRecords);
    let unknown = response(kind, 0x8183, &[]);
    assert_eq!(answer(kind, b"a.test", &unknown), Answer::NameNotFound);
}

/// DEMO-044, DNS-009, RFC 8484 §10 and RFC 1035 §4.1: a response without a complete answer is a
/// temporary failure that says why.
#[test]
fn demo_044_no_complete_answer() {
    let kind = QuestionType::A;
    let short: Given<'_> = (NAME, 1, b"\xc0\x00\x02");
    let long: Given<'_> = (NAME, 1, b"\xc0\x00\x02\x01\x01");
    let right: Given<'_> = (NAME, 1, b"\xc0\x00\x02\x01");
    // Octet 24 starts the first record, and octet 36 its data. The first owner points to itself,
    // and the second one to a pointer that does.
    let itself: Given<'_> = (b"\xc0\x18", 1, b"\xc0\x00\x02\x01");
    let further: [Given<'_>; 2] = [(NAME, 16, b"\xc0\x24"), (b"\xc0\x24", 1, b"")];
    let malformed = "the response is no DNS message";
    for (message, text) in [
        (Vec::new(), malformed),
        (RFC_8484[..11].to_vec(), malformed),
        (query(kind, b"a.test").unwrap(), "the response is a query"),
        (response(kind, 0x8380, &[]), "the response is cut off (TC)"),
        (
            response(QuestionType::Aaaa, 0x8180, &[]),
            "the response answers another question",
        ),
        (RFC_8484.to_vec(), "the response answers another question"),
        (response(kind, 0x8182, &[]), "RCODE 2 (SERVFAIL)"),
        (response(kind, 0x818b, &[]), "RCODE 11"),
        (response(kind, 0x8180, &[long])[..32].to_vec(), malformed),
        (response(kind, 0x8180, &[short]), malformed),
        (response(kind, 0x8180, &[short, right]), malformed),
        (response(kind, 0x8180, &[long]), malformed),
        (response(kind, 0x8180, &[itself]), malformed),
        (response(kind, 0x8180, &further), malformed),
    ] {
        assert_eq!(
            answer(kind, b"a.test", &message),
            failure(text),
            "{message:x?}"
        );
    }
    for data in [&b"\x05x"[..], b""] {
        let answer = records(QuestionType::Txt, &[(NAME, 16, data)]);
        assert_eq!(answer, failure(malformed));
    }
    let another = "the response answers another question";
    let mut message = response(kind, 0x8180, &[]);
    assert_eq!(answer(kind, b"b.test", &message), failure(another));
    // Octet 23 ends the class of the question, and octet 5 the number of questions.
    message[23] = 3;
    assert_eq!(answer(kind, b"a.test", &message), failure(another));
    message[23] = 1;
    message[5] = 0;
    assert_eq!(answer(kind, b"a.test", &message), failure(another));
}
