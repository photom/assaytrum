//! The query of a DNS-over-HTTPS lookup: the DNS message for a question of a check, and its URL
//! (RFC 8484 §4.1, DEM-016, ADR 0130).

use assaytrum::QuestionType;

use crate::dns_message::{CLASS_IN, LABEL_SIZE, NAME_SIZE, number};

/// The flags of a query: only RD, which asks for recursion (RFC 1035 §4.1.1).
const RECURSION_DESIRED: u16 = 0x0100;
/// The alphabet of base64url (RFC 4648 §5).
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The DNS message that asks for the records of `record_type` at `name`, a name in lookup form
/// (DNS-008). Its ID is 0, as RFC 8484 §4.1 recommends. No message can hold a name with a label
/// that is empty or over 63 octets, or a name over 255 octets (RFC 1035 §3.1).
pub fn query(record_type: QuestionType, name: &[u8]) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    // The ID, the flags, and the counts of the four sections.
    for field in [0, RECURSION_DESIRED, 1, 0, 0, 0] {
        message.extend_from_slice(&u16::to_be_bytes(field));
    }
    let header = message.len();
    for label in str::from_utf8(name).ok()?.split('.') {
        match u8::try_from(label.len()) {
            Ok(size @ 1..=LABEL_SIZE) => message.push(size),
            _ => return None,
        }
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    if message.len() - header > NAME_SIZE {
        return None;
    }
    message.extend_from_slice(&number(record_type).to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(message)
}

/// The URL that asks the DNS-over-HTTPS server at `server`, such as
/// `https://dns.google/dns-query`, with the DNS message `query` (RFC 8484 §4.1 and §6).
pub fn url(server: &str, query: &[u8]) -> String {
    format!("{server}?dns={}", base64url(query))
}

/// `octets` in base64url without padding (RFC 4648 §5).
fn base64url(octets: &[u8]) -> String {
    let mut text = String::new();
    for group in octets.chunks(3) {
        let mut bits = 0;
        for (place, octet) in group.iter().enumerate() {
            bits |= u32::from(*octet) << (16 - 8 * place);
        }
        // A group of n octets gives n + 1 symbols.
        for symbol in 0..=group.len() {
            let value = (bits >> (18 - 6 * symbol)) & 0x3f;
            if let Ok(value) = usize::try_from(value)
                && let Some(symbol) = BASE64URL.get(value)
            {
                text.push(char::from(*symbol));
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use assaytrum::QuestionType;

    use super::{query, url};

    /// DEMO-040, DEM-016 and RFC 8484 §4.1.1: the DNS message of the example there, and its URL.
    #[test]
    fn demo_040_the_example_of_rfc_8484() {
        let message = query(QuestionType::A, b"www.example.com").unwrap();
        let expected = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\
            \x00\x00\x01\x00\x01";
        assert_eq!(message, expected);
        assert_eq!(
            url("https://dnsserver.example.net/dns-query", &message),
            "https://dnsserver.example.net/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
        );
        // The name of the last example there gives octets whose base64url has a `-`.
        let name = b"a.62characterlabel-makes-base64url-distinct-from-standard-base64.example.com";
        let message = query(QuestionType::A, name).unwrap();
        assert_eq!(message.len(), 94);
        assert_eq!(
            url("", &message),
            "?dns=AAABAAABAAAAAAAAAWE-NjJjaGFyYWN0ZXJsYWJlbC1tYWtlcy1iYXNlNjR1cmwtZGlzdGluY3QtZnJvbS1z\
             dGFuZGFyZC1iYXNlNjQHZXhhbXBsZQNjb20AAAEAAQ"
        );
    }

    /// DEMO-040, DNS-008 and RFC 1035 §4.1: a key question, and the types of the other questions.
    #[test]
    fn demo_040_a_key_question_and_the_types() {
        let message = query(QuestionType::Txt, b"sel._domainkey.void.test").unwrap();
        let question = b"\x03sel\x0a_domainkey\x04void\x04test\x00\x00\x10\x00\x01";
        assert_eq!(
            message.strip_prefix(b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"),
            Some(&question[..])
        );
        for (record_type, number) in [
            (QuestionType::Ptr, 12),
            (QuestionType::Mx, 15),
            (QuestionType::Aaaa, 28),
        ] {
            let message = query(record_type, b"void.test").unwrap();
            assert!(message.ends_with(&[0, 0, number, 0, 1]), "{record_type:?}");
        }
    }

    /// DEMO-040 and RFC 1035 §3.1: a label has 1 to 63 octets, and a name at most 255 with the
    /// octets that hold the sizes.
    #[test]
    fn demo_040_a_name_that_no_message_holds() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert!(query(QuestionType::A, longest.as_bytes()).is_some());
        for name in [
            format!("{longest}a"),
            format!("{label}a.test"),
            "void..test".to_owned(),
            String::new(),
        ] {
            assert_eq!(query(QuestionType::A, name.as_bytes()), None, "{name}");
        }
    }
}
