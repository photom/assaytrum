//! The key questions of a DKIM2 evaluation (draft-09 §14.5, dns-03 §3): the key name of each
//! selector, by ascending `i=` and in `s=` order within a signature, each once (DNS-007). The
//! evaluation keeps no answer: the check keeps them, and hands them over once every question has
//! one.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use super::fields::set::Fields;
use super::keys::key_name;
use super::signatures::algorithm;
use crate::tags::groups::SignatureValue;

/// One key question.
struct Question {
    /// The key name in lookup form, as the first signature that asks it writes it.
    name: String,
    /// Whether the check has the answer.
    answered: bool,
}

/// The key questions of an evaluation, in the order it asks them.
pub(crate) struct Questions {
    /// The questions, in the order of the trace.
    asked: Vec<Question>,
    /// The place in `asked` of each key name, in ASCII lowercase (DNS-007, ADS-003).
    places: BTreeMap<String, usize>,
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
        match self.places.entry(name.to_ascii_lowercase()) {
            Entry::Vacant(place) => {
                place.insert(self.asked.len());
                let answered = false;
                self.asked.push(Question { name, answered });
            }
            Entry::Occupied(_) => {}
        }
    }

    /// The key names, in lookup form, that have no answer yet.
    pub(crate) fn open(&self) -> Vec<&str> {
        let mut open = Vec::new();
        for question in &self.asked {
            if !question.answered {
                open.push(question.name.as_str());
            }
        }
        open
    }

    /// Notes that the check has the answer to the key question `name`. A name that wasn't asked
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
