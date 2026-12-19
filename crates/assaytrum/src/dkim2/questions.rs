//! The DNS questions of a DKIM2 evaluation: the key name of each selector (draft-09 §14.5,
//! dns-03 §3), by ascending `i=` and in `s=` order within a signature, then the policy names of
//! the From check by ascending version (dns-03 §5), each name once (DNS-007). The evaluation
//! keeps no answer: the check keeps them, and hands them over once every question has one.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use super::fields::set::Fields;
use super::keys::key_name;
use super::signatures::algorithm;
use crate::dns::codes::Lookup;
use crate::tags::groups::SignatureValue;

/// One question.
struct Question {
    /// The key name or policy name in lookup form, as the first signature or From field that
    /// asks it writes it.
    name: String,
    /// Whether the check has the answer.
    answered: bool,
}

/// The questions of an evaluation, in the order it asks them.
pub(crate) struct Questions {
    /// The questions, in the order of the trace.
    asked: Vec<Question>,
    /// The place in `asked` of each name, in ASCII lowercase (DNS-007, ADS-003).
    places: BTreeMap<String, usize>,
}

/// The answers to the questions of an evaluation, which the check hands over from its
/// question table once each question has one (DNS-007).
pub(crate) struct Answers<'a> {
    /// The questions.
    questions: &'a Questions,
    /// The answer to each question, in the order of the questions.
    lookups: &'a [Lookup<'a>],
}

impl<'a> Answers<'a> {
    /// The name as the evaluation asked it and the answer to its question, for the key name or
    /// policy name `name`, without regard to ASCII case (ADS-003). `None` for a name that the evaluation
    /// didn't ask, or that has no answer among the lookups.
    pub(crate) fn lookup(&self, name: &str) -> Option<(&'a str, &'a Lookup<'a>)> {
        let place = *self.questions.places.get(&name.to_ascii_lowercase())?;
        let question = self.questions.asked.get(place)?;
        Some((question.name.as_str(), self.lookups.get(place)?))
    }

    /// Whether every question has its answer among the lookups.
    pub(crate) fn complete(&self) -> bool {
        self.lookups.len() >= self.questions.asked.len()
    }
}

/// The key questions of the signatures of `fields`, read from the header section `raw`, by
/// ascending `i=` and in `s=` order within a signature. A sig-set whose sig-name names no
/// algorithm of draft-09 §3 needs no key, and a key name with no lookup form asks nothing (ADR
/// 0089).
pub(crate) fn asked(raw: &[u8], fields: &Fields) -> Questions {
    let mut questions = Questions {
        asked: Vec::new(),
        places: BTreeMap::new(),
    };
    for at in &fields.signature_order {
        let Some(placed) = fields.signatures.get(*at) else {
            continue;
        };
        let Some(field) = raw.get(placed.value.clone()) else {
            continue;
        };
        for sets in &placed.field.signatures {
            for set in sets {
                questions.ask(field, set, &placed.field.domain.value);
            }
        }
    }
    questions
}

impl Questions {
    /// Asks for the key of `set`, a sig-set of `field` that signs for `domain`, unless an
    /// earlier set asked for the same key name.
    fn ask(&mut self, field: &[u8], set: &SignatureValue, domain: &[u8]) {
        if algorithm(field, set).is_none() {
            return;
        }
        let Some(selector) = field.get(set.selector.clone()) else {
            return;
        };
        let Some(name) = key_name(selector, domain) else {
            return;
        };
        self.add(name);
    }

    /// Asks the policy questions `names`, after the key questions and in their order, each name
    /// once (DNS-005, DNS-007).
    pub(crate) fn ask_policies(&mut self, names: Vec<String>) {
        for name in names {
            self.add(name);
        }
    }

    /// Asks about `name`, in lookup form, unless an earlier question asked the same name without
    /// regard to ASCII case (DNS-007, ADS-003).
    fn add(&mut self, name: String) {
        match self.places.entry(name.to_ascii_lowercase()) {
            Entry::Vacant(place) => {
                place.insert(self.asked.len());
                let answered = false;
                self.asked.push(Question { name, answered });
            }
            Entry::Occupied(_) => {}
        }
    }

    /// The answers in `lookups`, one for each question in the order the evaluation asked them.
    pub(crate) fn answers<'a>(&'a self, lookups: &'a [Lookup<'a>]) -> Answers<'a> {
        Answers {
            questions: self,
            lookups,
        }
    }

    /// Every key name and policy name, in lookup form, in the order the evaluation asked them.
    pub(crate) fn names(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for question in &self.asked {
            names.push(question.name.as_str());
        }
        names
    }

    /// The names, in lookup form, that have no answer yet.
    pub(crate) fn open(&self) -> Vec<&str> {
        let mut open = Vec::new();
        for question in &self.asked {
            if !question.answered {
                open.push(question.name.as_str());
            }
        }
        open
    }

    /// Notes that the check has the answer to the question `name`. A name that wasn't asked
    /// changes nothing.
    pub(crate) fn answered(&mut self, name: &str) {
        let Some(place) = self.places.get(&name.to_ascii_lowercase()) else {
            return;
        };
        if let Some(question) = self.asked.get_mut(*place) {
            question.answered = true;
        }
    }
}
