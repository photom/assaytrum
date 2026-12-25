//! DEMO-105: the reader of DNS messages in the demo, on any response. The macro
//! takes its input in the syntax of a closure, the one exception to the rule of
//! ADR 0064 against closures (ADR 0069).

#![no_main]

use assaytrum::{Answer, QuestionType, Record};
use assaytrum_wasm::dns_message::Reader;
use assaytrum_wasm::dns_response::answer;

/// Where the question of a message starts, after the header (RFC 1035 §4.1).
const QUESTION: usize = 12;
/// The most octets of a name written with dots, without a final dot (RFC 1035
/// §3.1).
const NAME_SIZE: usize = 253;

libfuzzer_sys::fuzz_target!(|response: &[u8]| {
    // The page asks for the name in the response, so that the reader goes on to
    // the records.
    let mut reader = Reader {
        message: response,
        at: QUESTION,
    };
    let name = reader.name().unwrap_or_default();
    for record_type in [
        QuestionType::A,
        QuestionType::Aaaa,
        QuestionType::Mx,
        QuestionType::Ptr,
        QuestionType::Txt,
    ] {
        match answer(record_type, &name, response) {
            Answer::Records(records) => {
                assert!(!records.is_empty());
                for record in &records {
                    assert!(fits(record_type, record));
                }
            }
            Answer::TemporaryFailure(reason) => assert!(reason.is_some()),
            Answer::NameNotFound | Answer::NoRecords => {}
        }
    }
});

/// Whether `record` has the type of the question, and its parts have sizes that
/// a DNS message can hold.
fn fits(record_type: QuestionType, record: &Record) -> bool {
    match (record_type, record) {
        (QuestionType::A, Record::A(_)) | (QuestionType::Aaaa, Record::Aaaa(_)) => true,
        (QuestionType::Mx, Record::Mx { exchange, .. }) => exchange.len() <= NAME_SIZE,
        (QuestionType::Ptr, Record::Ptr(name)) => name.len() <= NAME_SIZE,
        (QuestionType::Txt, Record::Txt(strings)) => {
            for string in strings {
                if string.len() > usize::from(u8::MAX) {
                    return false;
                }
            }
            !strings.is_empty()
        }
        _ => false,
    }
}
