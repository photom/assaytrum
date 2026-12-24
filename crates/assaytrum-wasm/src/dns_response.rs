//! The response of a DNS-over-HTTPS lookup: the answer that its DNS message gives to a question of a
//! check (RFC 1035 §4, DEM-016, ADR 0130).

use core::net::{Ipv4Addr, Ipv6Addr};

use assaytrum::{Answer, QuestionType, Record};

use crate::dns_message::{CLASS_IN, Malformed, Reader, number};

#[cfg(test)]
mod tests;

/// The flag that makes a message a response (QR, RFC 1035 §4.1.1).
const RESPONSE: u16 = 0x8000;
/// The flag of a response that is cut off (TC).
const TRUNCATED: u16 = 0x0200;
/// The bits of the RCODE in the flags.
const RCODE: u16 = 0x000f;
/// The type of a CNAME record (RFC 1035 §3.2.2).
const CNAME: u16 = 5;

/// Why a response gives no answer.
enum Unusable {
    /// It doesn't follow RFC 1035 §4.
    Malformed,
    /// It is a query.
    NoResponse,
    /// The TC bit says that it is cut off.
    Truncated,
    /// It answers another question.
    OtherQuestion,
    /// An RCODE other than 0 and 3.
    Failed(u16),
    /// Its CNAME records lead back to a name before.
    Loop,
}

impl From<Malformed> for Unusable {
    fn from(_: Malformed) -> Unusable {
        Unusable::Malformed
    }
}

impl Unusable {
    /// The reason in words, for the temporary failure of the question (DNS-009).
    fn text(&self) -> String {
        let text = match self {
            Unusable::Malformed => "the response is no DNS message",
            Unusable::NoResponse => "the response is a query",
            Unusable::Truncated => "the response is cut off (TC)",
            Unusable::OtherQuestion => "the response answers another question",
            Unusable::Failed(1) => "RCODE 1 (FORMERR)",
            Unusable::Failed(2) => "RCODE 2 (SERVFAIL)",
            Unusable::Failed(4) => "RCODE 4 (NOTIMP)",
            Unusable::Failed(5) => "RCODE 5 (REFUSED)",
            Unusable::Failed(rcode) => return format!("RCODE {rcode}"),
            Unusable::Loop => "the CNAME records form a loop",
        };
        text.to_owned()
    }
}

/// The answer that the DNS message `response` gives to the question for the records of
/// `record_type` at `name`. A response without a complete answer is a temporary failure that says
/// why (DNS-009).
pub fn answer(record_type: QuestionType, name: &[u8], response: &[u8]) -> Answer {
    match read(record_type, name, response) {
        Ok(answer) => answer,
        Err(unusable) => Answer::TemporaryFailure(Some(unusable.text().into_bytes())),
    }
}

/// One record of a response.
struct Entry<'a> {
    /// The name that it belongs to.
    owner: Vec<u8>,
    /// The number of its type.
    number: u16,
    /// Reads the message from the start of the data.
    data: Reader<'a>,
    /// Where the data ends.
    end: usize,
}

/// Reads `response` as [`answer`] describes.
fn read(record_type: QuestionType, name: &[u8], response: &[u8]) -> Result<Answer, Unusable> {
    let mut reader = Reader {
        message: response,
        at: 0,
    };
    let _id = reader.number()?;
    let flags = reader.number()?;
    let questions = reader.number()?;
    let records = reader.number()?;
    let _authorities = reader.number()?;
    let _additional = reader.number()?;
    if flags & RESPONSE == 0 {
        return Err(Unusable::NoResponse);
    }
    let rcode = flags & RCODE;
    if !matches!(rcode, 0 | 3) {
        return Err(Unusable::Failed(rcode));
    }
    if flags & TRUNCATED != 0 {
        return Err(Unusable::Truncated);
    }
    if questions != 1
        || !reader.name()?.eq_ignore_ascii_case(name)
        || reader.number()? != number(record_type)
        || reader.number()? != CLASS_IN
    {
        return Err(Unusable::OtherQuestion);
    }
    if rcode == 3 {
        return Ok(Answer::NameNotFound);
    }
    let mut entries = Vec::new();
    for _ in 0..records {
        let owner = reader.name()?;
        let number = reader.number()?;
        let class = reader.number()?;
        let _ttl = reader.octets(4)?;
        let size = usize::from(reader.number()?);
        let data = reader.clone();
        reader.octets(size)?;
        if class == CLASS_IN {
            entries.push(Entry {
                owner,
                number,
                data,
                end: reader.at,
            });
        }
    }
    follow(record_type, name.to_vec(), &entries)
}

/// The records of `record_type` among `entries`, at `name` or at the end of the CNAME records that
/// start there (RFC 1034 §3.6.2). Each CNAME record leads to one more name, so more names than
/// records mean a loop.
fn follow(
    record_type: QuestionType,
    mut name: Vec<u8>,
    entries: &[Entry<'_>],
) -> Result<Answer, Unusable> {
    for _ in 0..=entries.len() {
        let mut records = Vec::new();
        let mut target = None;
        for entry in entries {
            if !entry.owner.eq_ignore_ascii_case(&name) {
                continue;
            }
            if entry.number == number(record_type) {
                records.push(entry.record(record_type)?);
            } else if entry.number == CNAME {
                target = Some(entry.target()?);
            }
        }
        if !records.is_empty() {
            return Ok(Answer::Records(records));
        }
        match target {
            Some(target) => name = target,
            None => return Ok(Answer::NoRecords),
        }
    }
    Err(Unusable::Loop)
}

impl Entry<'_> {
    /// The name that a CNAME record leads to (RFC 1035 §3.3.1).
    fn target(&self) -> Result<Vec<u8>, Malformed> {
        let mut data = self.data.clone();
        let target = data.name()?;
        match data.at == self.end {
            true => Ok(target),
            false => Err(Malformed),
        }
    }

    /// The record, whose type is `record_type` (RFC 1035 §3.3 and §3.4.1, RFC 3596 §2.2). The data
    /// has to fill the size that the record states.
    fn record(&self, record_type: QuestionType) -> Result<Record, Unusable> {
        let mut data = self.data.clone();
        let record = match record_type {
            QuestionType::A => Record::A(Ipv4Addr::from_octets(data.array()?)),
            QuestionType::Aaaa => Record::Aaaa(Ipv6Addr::from_octets(data.array()?)),
            QuestionType::Mx => Record::Mx {
                preference: data.number()?,
                exchange: data.name()?,
            },
            QuestionType::Ptr => Record::Ptr(data.name()?),
            QuestionType::Txt => {
                let mut strings = Vec::new();
                while strings.is_empty() || data.at < self.end {
                    let [size] = data.array()?;
                    strings.push(data.octets(usize::from(size))?.to_vec());
                }
                Record::Txt(strings)
            }
        };
        match data.at == self.end {
            true => Ok(record),
            false => Err(Unusable::Malformed),
        }
    }
}
