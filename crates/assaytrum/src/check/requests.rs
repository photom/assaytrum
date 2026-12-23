//! The question table of a check: the DNS and public suffix questions that
//! the evaluations need, numbered in the order they appear, each with its
//! answer in a write-once slot (DNS-007, INV-001 to INV-003).

use super::{CheckError, Request};
use crate::dmarc::discovery::rfc7489::SuffixLookup;
use crate::dns::codes::Lookup;
use crate::limits::as_size;
use crate::write_once::WriteOnce;
use crate::{
    Answer, Limit, Question, QuestionId, QuestionType, Record, SuffixAnswer, SuffixQuestion,
};
use std::collections::HashMap;

/// The most octets of one TXT character-string (RFC 1035 §3.3).
const TXT_STRING_SIZE: usize = 255;

/// The most octets of a list name (VAL-133).
const LIST_NAME_SIZE: usize = 256;

/// The requests of a check, in the order they appeared. A request's ID is
/// its place in that order, from 0 (INV-002). DNS questions and public
/// suffix questions share one ID space (DMC-010).
#[derive(Debug)]
pub(super) struct Requests {
    questions: Vec<Entry>,
    /// The place of each question by what it asks.
    places: HashMap<Key, usize>,
    /// How many DNS questions the table holds (`dns_question_count`).
    dns_questions: usize,
    /// How many requests [`Requests::take`] has handed out. The ones before
    /// this place are Taken or Answered, and the rest are Waiting
    /// ([Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#requests)).
    taken: usize,
}

/// What a question asks, with its name in ASCII lowercase, since names
/// compare without regard to ASCII case (INV-001, ADS-003).
#[derive(Debug, PartialEq, Eq, Hash)]
enum Key {
    Dns(QuestionType, String),
    Suffix(String),
}

/// One question and what the check took for it. Each name is in lookup form,
/// as the first evaluation that needed it wrote it.
#[derive(Debug)]
enum Entry {
    Dns {
        record_type: QuestionType,
        name: String,
        answer: WriteOnce<Stored<Answer>>,
    },
    /// A public suffix question (DMC-010).
    Suffix {
        domain: String,
        answer: WriteOnce<Stored<SuffixAnswer>>,
    },
}

/// What the check took for one question (VAL-125, VAL-134).
#[derive(Debug)]
enum Stored<T> {
    /// The answer as the verifying caller gave it.
    Answer(T),
    /// The answer went over this limit, which the check takes as a temporary
    /// failure, or as no suffix available (GEN-005, SAF-004).
    Limited(Limit),
}

impl Entry {
    /// The request for the question, which stands at `place` in the table.
    fn request(&self, place: usize) -> Request {
        let id = QuestionId::of(crate::trace::wide(place));
        match self {
            Entry::Dns {
                record_type, name, ..
            } => Request::Question(Question {
                id,
                record_type: *record_type,
                name: name.as_bytes().to_vec(),
            }),
            Entry::Suffix { domain, .. } => Request::Suffix(SuffixQuestion {
                id,
                domain: domain.as_bytes().to_vec(),
            }),
        }
    }

    /// Whether the question has its answer.
    fn answered(&self) -> bool {
        match self {
            Entry::Dns { answer, .. } => answer.get().is_some(),
            Entry::Suffix { answer, .. } => answer.get().is_some(),
        }
    }
}

impl Requests {
    /// A table with no request.
    pub(super) fn new() -> Requests {
        Requests {
            questions: Vec::new(),
            places: HashMap::new(),
            dns_questions: 0,
            taken: 0,
        }
    }

    /// Adds the question of `record_type` at `name`, a name in lookup form,
    /// unless the table holds it under a name that differs only in ASCII case
    /// (INV-001, DNS-007), and says whether the table holds it. It refuses a
    /// new question once it holds `count` DNS questions (SAF-002).
    pub(super) fn need(&mut self, record_type: QuestionType, name: &str, count: u32) -> bool {
        let key = Key::Dns(record_type, name.to_ascii_lowercase());
        if self.places.contains_key(&key) {
            return true;
        }
        if self.dns_questions >= as_size(count) {
            return false;
        }
        self.dns_questions += 1;
        self.places.insert(key, self.questions.len());
        self.questions.push(Entry::Dns {
            record_type,
            name: name.to_owned(),
            answer: WriteOnce::empty(),
        });
        true
    }

    /// Adds the public suffix question for `domain`, in lookup form, as
    /// [`Requests::need`] adds a DNS question.
    pub(super) fn need_suffix(&mut self, domain: &str) {
        let key = Key::Suffix(domain.to_ascii_lowercase());
        if self.places.contains_key(&key) {
            return;
        }
        self.places.insert(key, self.questions.len());
        self.questions.push(Entry::Suffix {
            domain: domain.to_owned(),
            answer: WriteOnce::empty(),
        });
    }

    /// The requests that appeared since the last call, in the order they
    /// appeared. They move from Waiting to Taken.
    pub(super) fn take(&mut self) -> Vec<Request> {
        let mut requests = Vec::new();
        for (place, entry) in self.questions.iter().enumerate().skip(self.taken) {
            requests.push(entry.request(place));
        }
        self.taken = self.questions.len();
        requests
    }

    /// The requests without an answer, waiting or taken, in the order they appeared. They all are
    /// Taken after it.
    pub(super) fn take_open(&mut self) -> Vec<Request> {
        let mut requests = Vec::new();
        for (place, entry) in self.questions.iter().enumerate() {
            if !entry.answered() {
                requests.push(entry.request(place));
            }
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
        let Some(Entry::Dns {
            record_type,
            answer: slot,
            ..
        }) = self.handed_out(id)
        else {
            return Err(CheckError::UnknownQuestion);
        };
        if slot.get().is_some() {
            return Err(CheckError::AlreadyAnswered);
        }
        let stored = checked(*record_type, answer, answer_size)?;
        match slot.set(stored) {
            Ok(()) => Ok(()),
            Err(_) => Err(CheckError::AlreadyAnswered),
        }
    }

    /// Checks `answer` for the public suffix question `id` by the rules
    /// VAL-130 to VAL-134, and keeps it, as [`Requests::answer`] does. An
    /// error changes nothing.
    pub(super) fn answer_suffix(
        &mut self,
        id: QuestionId,
        answer: SuffixAnswer,
        answer_size: u32,
    ) -> Result<(), CheckError> {
        let Some(Entry::Suffix {
            domain,
            answer: slot,
        }) = self.handed_out(id)
        else {
            return Err(CheckError::UnknownQuestion);
        };
        if slot.get().is_some() {
            return Err(CheckError::AlreadyAnswered);
        }
        let stored = suffix_checked(domain, answer, answer_size)?;
        match slot.set(stored) {
            Ok(()) => Ok(()),
            Err(_) => Err(CheckError::AlreadyAnswered),
        }
    }

    /// The IDs of the requests without an answer, waiting or taken, in the
    /// order they appeared (CHK-002).
    pub(super) fn open(&self) -> Vec<QuestionId> {
        let mut open = Vec::new();
        for (place, entry) in self.questions.iter().enumerate() {
            if !entry.answered() {
                open.push(QuestionId::of(crate::trace::wide(place)));
            }
        }
        open
    }

    /// The type and the name of the question `id`.
    pub(super) fn asked(&self, id: QuestionId) -> Option<(QuestionType, &str)> {
        let place = usize::try_from(id.number()).ok()?;
        match self.questions.get(place)? {
            Entry::Dns {
                record_type, name, ..
            } => Some((*record_type, name.as_str())),
            Entry::Suffix { .. } => None,
        }
    }

    /// The domain of the public suffix question `id`.
    pub(super) fn suffix_asked(&self, id: QuestionId) -> Option<&str> {
        let place = usize::try_from(id.number()).ok()?;
        match self.questions.get(place)? {
            Entry::Suffix { domain, .. } => Some(domain.as_str()),
            Entry::Dns { .. } => None,
        }
    }

    /// What the check took for the question of `record_type` at `name`, once
    /// it has an answer. Names compare without regard to ASCII case (ADS-003).
    pub(super) fn answered(&self, record_type: QuestionType, name: &str) -> Option<Lookup<'_>> {
        let key = Key::Dns(record_type, name.to_ascii_lowercase());
        let place = *self.places.get(&key)?;
        let Entry::Dns { answer, .. } = self.questions.get(place)? else {
            return None;
        };
        match answer.get()? {
            Stored::Answer(answer) => Some(Lookup::Answer(answer)),
            Stored::Limited(limit) => Some(Lookup::Limited(*limit)),
        }
    }

    /// What the check took for the public suffix question for `domain`, once
    /// it has an answer, as [`Requests::answered`] gives a DNS answer.
    pub(super) fn suffix_answered(&self, domain: &str) -> Option<SuffixLookup<'_>> {
        let place = *self.places.get(&Key::Suffix(domain.to_ascii_lowercase()))?;
        let Entry::Suffix { answer, .. } = self.questions.get(place)? else {
            return None;
        };
        match answer.get()? {
            Stored::Answer(answer) => Some(SuffixLookup::Answer(answer)),
            Stored::Limited(limit) => Some(SuffixLookup::Limited(*limit)),
        }
    }

    /// What the check took for the question `id`, once it has an answer.
    #[cfg(test)]
    pub(super) fn lookup(&self, id: QuestionId) -> Option<Lookup<'_>> {
        let (record_type, name) = self.asked(id)?;
        self.answered(record_type, name)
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
) -> Result<Stored<Answer>, CheckError> {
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

/// `answer` checked for the public suffix question for `domain`: a suffix of
/// 1 to the number of labels of `domain` (VAL-132), a list name of 1 to 256
/// octets (VAL-133), and a description within `answer_size` (VAL-134).
fn suffix_checked(
    domain: &str,
    answer: SuffixAnswer,
    answer_size: u32,
) -> Result<Stored<SuffixAnswer>, CheckError> {
    let description = match &answer {
        SuffixAnswer::Suffix { labels, list } => {
            if *labels == 0 || usize::from(*labels) > domain.split('.').count() {
                return Err(CheckError::SuffixOutOfRange);
            }
            if let Some(list) = list
                && (list.is_empty() || list.len() > LIST_NAME_SIZE)
            {
                return Err(CheckError::ListNameInvalid);
            }
            0
        }
        SuffixAnswer::Unavailable(Some(description)) => description.len(),
        SuffixAnswer::Unavailable(None) => 0,
    };
    match usize::try_from(answer_size) {
        Ok(limit) if description > limit => Ok(Stored::Limited(Limit::AnswerSize)),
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
