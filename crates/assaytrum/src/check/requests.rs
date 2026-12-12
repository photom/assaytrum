//! The question table of a check: the DNS questions that the evaluations
//! need, numbered in the order they appear, each with its answer in a
//! write-once slot (DNS-007, INV-001 to INV-003).

use super::{CheckError, Request};
use crate::dns::codes::Lookup;
use crate::write_once::WriteOnce;
use crate::{Answer, Limit, Question, QuestionId, QuestionType, Record};
use std::collections::HashMap;

/// The most octets of one TXT character-string (RFC 1035 §3.3).
const TXT_STRING_SIZE: usize = 255;

/// The requests of a check, in the order they appeared. A request's ID is
/// its place in that order, from 0 (INV-002). DNS questions and public
/// suffix questions share one ID space, so the public suffix questions of
/// RFC 7489 mode join this list when they come (DMC-010).
#[derive(Debug)]
pub(super) struct Requests {
    questions: Vec<Entry>,
    /// The place of each question by its type and its name in ASCII lowercase,
    /// since names compare without regard to ASCII case (INV-001, ADS-003).
    places: HashMap<(QuestionType, String), usize>,
    /// How many requests [`Requests::take`] has handed out. The ones before
    /// this place are Taken or Answered, and the rest are Waiting
    /// ([Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#requests)).
    taken: usize,
}

/// One DNS question and what the check took for it.
#[derive(Debug)]
struct Entry {
    record_type: QuestionType,
    /// The name in lookup form, as the first evaluation that needed it wrote it.
    name: String,
    answer: WriteOnce<Stored>,
}

/// What the check took for one question (VAL-125).
#[derive(Debug)]
enum Stored {
    /// The answer as the verifying caller gave it.
    Answer(Answer),
    /// The answer went over this limit, which the check takes as a temporary
    /// failure (GEN-005, SAF-004).
    Limited(Limit),
}

impl Requests {
    /// A table with no request.
    pub(super) fn new() -> Requests {
        Requests {
            questions: Vec::new(),
            places: HashMap::new(),
            taken: 0,
        }
    }

    /// Adds the question of `record_type` at `name`, a name in lookup form,
    /// unless the table holds it under a name that differs only in ASCII case
    /// (INV-001, DNS-007).
    pub(super) fn need(&mut self, record_type: QuestionType, name: &str) {
        let key = (record_type, name.to_ascii_lowercase());
        if self.places.contains_key(&key) {
            return;
        }
        self.places.insert(key, self.questions.len());
        self.questions.push(Entry {
            record_type,
            name: name.to_owned(),
            answer: WriteOnce::empty(),
        });
    }

    /// The requests that appeared since the last call, in the order they
    /// appeared. They move from Waiting to Taken.
    pub(super) fn take(&mut self) -> Vec<Request> {
        let mut requests = Vec::new();
        for (place, entry) in self.questions.iter().enumerate().skip(self.taken) {
            requests.push(Request::Question(Question {
                id: QuestionId::of(crate::trace::wide(place)),
                record_type: entry.record_type,
                name: entry.name.as_bytes().to_vec(),
            }));
        }
        self.taken = self.questions.len();
        requests
    }

    /// Checks `answer` for the question `id` by the rules VAL-120 to VAL-125,
    /// and keeps it. An answer whose record data and description go over
    /// `answer_size` octets stays as a temporary failure that names the limit.
    /// An error changes nothing.
    pub(super) fn answer(
        &mut self,
        id: QuestionId,
        answer: Answer,
        answer_size: u32,
    ) -> Result<(), CheckError> {
        let Some(entry) = self.handed_out(id) else {
            return Err(CheckError::UnknownQuestion);
        };
        if entry.answer.get().is_some() {
            return Err(CheckError::AlreadyAnswered);
        }
        let stored = checked(entry.record_type, answer, answer_size)?;
        match entry.answer.set(stored) {
            Ok(()) => Ok(()),
            Err(_) => Err(CheckError::AlreadyAnswered),
        }
    }

    /// The IDs of the requests without an answer, waiting or taken, in the
    /// order they appeared (CHK-002).
    pub(super) fn open(&self) -> Vec<QuestionId> {
        let mut open = Vec::new();
        for (place, entry) in self.questions.iter().enumerate() {
            if entry.answer.get().is_none() {
                open.push(QuestionId::of(crate::trace::wide(place)));
            }
        }
        open
    }

    /// The type and the name of the question `id`.
    pub(super) fn asked(&self, id: QuestionId) -> Option<(QuestionType, &str)> {
        let place = usize::try_from(id.number()).ok()?;
        let entry = self.questions.get(place)?;
        Some((entry.record_type, entry.name.as_str()))
    }

    /// What the check took for the question of `record_type` at `name`, once
    /// it has an answer. Names compare without regard to ASCII case (ADS-003).
    pub(super) fn answered(&self, record_type: QuestionType, name: &str) -> Option<Lookup<'_>> {
        let key = (record_type, name.to_ascii_lowercase());
        let place = *self.places.get(&key)?;
        let entry = self.questions.get(place)?;
        match entry.answer.get()? {
            Stored::Answer(answer) => Some(Lookup::Answer(answer)),
            Stored::Limited(limit) => Some(Lookup::Limited(*limit)),
        }
    }

    /// What the check took for the question `id`, once it has an answer.
    #[cfg(test)]
    pub(super) fn lookup(&self, id: QuestionId) -> Option<Lookup<'_>> {
        let place = usize::try_from(id.number()).ok()?;
        let entry = self.questions.get(place)?;
        match entry.answer.get()? {
            Stored::Answer(answer) => Some(Lookup::Answer(answer)),
            Stored::Limited(limit) => Some(Lookup::Limited(*limit)),
        }
    }

    /// The question `id`, when [`Requests::take`] has handed it out (VAL-120).
    fn handed_out(&mut self, id: QuestionId) -> Option<&mut Entry> {
        let place = usize::try_from(id.number()).ok()?;
        if place >= self.taken {
            return None;
        }
        self.questions.get_mut(place)
    }
}

/// `answer` checked for a question of `record_type`: its records of that type
/// (VAL-122), at least one (VAL-123), TXT strings of at most 255 octets
/// (VAL-124), and within `answer_size` (VAL-125).
fn checked(
    record_type: QuestionType,
    answer: Answer,
    answer_size: u32,
) -> Result<Stored, CheckError> {
    let (data, description) = match &answer {
        Answer::Records(records) => (data_size(record_type, records)?, 0),
        Answer::TemporaryFailure(Some(description)) => (0, description.len()),
        Answer::TemporaryFailure(None) | Answer::NameNotFound | Answer::NoRecords => (0, 0),
    };
    let size = data.saturating_add(description);
    match usize::try_from(answer_size) {
        Ok(limit) if size > limit => Ok(Stored::Limited(Limit::AnswerSize)),
        _ => Ok(Stored::Answer(answer)),
    }
}

/// The octets of record data in `records`, once every record is of the type
/// `record_type` (VAL-122), there is at least one (VAL-123) and each TXT
/// string holds at most 255 octets (VAL-124): the strings of a TXT record, 4
/// for an A record, 16 for an AAAA record, 2 and the exchange for an MX record,
/// and the name of a PTR record.
fn data_size(record_type: QuestionType, records: &[Record]) -> Result<usize, CheckError> {
    for record in records {
        if type_of(record) != record_type {
            return Err(CheckError::AnswerTypeMismatch);
        }
    }
    if records.is_empty() {
        return Err(CheckError::AnswerMalformed);
    }
    let mut size: usize = 0;
    for record in records {
        let octets = match record {
            Record::Txt(strings) => match txt_size(strings) {
                Some(octets) => octets,
                None => return Err(CheckError::AnswerMalformed),
            },
            Record::A(_) => 4,
            Record::Aaaa(_) => 16,
            Record::Mx { exchange, .. } => exchange.len().saturating_add(2),
            Record::Ptr(name) => name.len(),
        };
        size = size.saturating_add(octets);
    }
    Ok(size)
}

/// The octets of the character-strings of one TXT record, or `None` when a
/// string holds more than 255 (VAL-124).
fn txt_size(strings: &[Vec<u8>]) -> Option<usize> {
    let mut octets: usize = 0;
    for string in strings {
        if string.len() > TXT_STRING_SIZE {
            return None;
        }
        octets = octets.saturating_add(string.len());
    }
    Some(octets)
}

/// The question type whose answer holds `record`.
fn type_of(record: &Record) -> QuestionType {
    match record {
        Record::Txt(_) => QuestionType::Txt,
        Record::A(_) => QuestionType::A,
        Record::Aaaa(_) => QuestionType::Aaaa,
        Record::Mx { .. } => QuestionType::Mx,
        Record::Ptr(_) => QuestionType::Ptr,
    }
}
