//! The fuzz entry point of the header fields of earlier DKIM2 versions.

use super::body_versions::{Choices, Step, Steps, write_steps};
use crate::base64;
use crate::canonical::header::write_relaxed;
use crate::crypto::{Digest, HashAlgorithm, HashState};
use crate::dkim2::bodies::{BodyHashes, Reading};
use crate::dkim2::digests::{Section, computed, instance_hashes};
use crate::dkim2::fields::set::read;
use crate::dkim2::hashes::Version;
use crate::dkim2::header_sets::HeaderSet;
use crate::dkim2::recipe::{BrokenStep, Recipe};
use crate::header::section::{LineKind, split};
use crate::json::separate;
use crate::{Limits, trace::wide};

/// The names that a header recipe can have.
const NAMES: [&str; 3] = ["from", "subject", "to"];

/// The current body.
const BODY: &[u8] = b"A\r\nB\r\n";

/// The octets of each line of [`BODY`].
const LINE: usize = 3;

/// What the recipes of one Message-Instance say.
struct Change {
    /// `h`: each name with its steps.
    header: Vec<(&'static str, Steps<'static>)>,
    /// `b`: the last of the lines that its one `c` step copies, which starts at line 1.
    body: Option<usize>,
}

/// The name, lowercase, and the value of each header field, from the top down.
type Fields = Vec<(Vec<u8>, Vec<u8>)>;

/// One version of the message.
struct Message {
    /// Its header fields.
    fields: Fields,
    /// How many lines of [`BODY`] it has.
    lines: usize,
}

impl Change {
    /// The recipes that `choices` draw: `h` starts with any of the names.
    fn new(choices: &mut Choices) -> Change {
        let first = choices.below(3);
        let mut header = Vec::new();
        for name in NAMES.iter().cycle().skip(first).take(NAMES.len()) {
            if let Some(steps) = choices.steps(1) {
                header.push((*name, steps));
            }
        }
        let body = match choices.below(8) {
            last @ 1..=3 => Some(last),
            _ => None,
        };
        Change { header, body }
    }

    /// Appends the Message-Instance `number` with these recipes to `raw`.
    fn write(&self, number: usize, raw: &mut Vec<u8>) {
        let start = format!("Message-Instance: m={number}; h=sha256:AAAA:AAAA");
        raw.extend_from_slice(start.as_bytes());
        let mut json = b"{".to_vec();
        for (at, (name, steps)) in self.header.iter().enumerate() {
            json.extend_from_slice(if at == 0 { b"\"h\":{" } else { b"," });
            json.extend_from_slice(format!("\"{name}\":").as_bytes());
            write_steps(steps, &mut json);
        }
        if !self.header.is_empty() {
            json.push(b'}');
        }
        if let Some(last) = self.body {
            separate(self.header.len(), &mut json);
            json.extend_from_slice(b"\"b\":");
            write_steps(&vec![Step::Copy(1, last)], &mut json);
        }
        json.push(b'}');
        if json.len() > 2 {
            raw.extend_from_slice(b"; r=");
            base64::encode(&json, raw);
        }
        raw.extend_from_slice(b"\r\n");
    }

    /// The version before `above`, or the first step that copies a field or a line past the end.
    fn earlier(&self, above: &Message) -> Result<Message, BrokenStep> {
        let mut fields = above.fields.clone();
        for (at, (name, steps)) in self.header.iter().enumerate() {
            fields = match recreated(&fields, name, steps) {
                Ok(recreated) => recreated,
                Err(step) => {
                    let recipe = Recipe::Header(at);
                    return Err(BrokenStep { recipe, step });
                }
            };
        }
        let lines = match self.body {
            Some(last) => last,
            None => above.lines,
        };
        if lines > above.lines {
            let recipe = Recipe::Body;
            return Err(BrokenStep { recipe, step: 0 });
        }
        Ok(Message { fields, lines })
    }
}

/// `fields` with what `steps` emit in place of the fields of `name`, or the place of the step that
/// copies a field past the end.
fn recreated(fields: &Fields, name: &str, steps: &Steps) -> Result<Fields, usize> {
    let numbered = values(fields, name);
    let mut emitted = Vec::new();
    for (place, step) in steps.iter().enumerate() {
        match step {
            Step::Copy(start, end) => match numbered.get(start - 1..*end) {
                Some(copied) => emitted.extend_from_slice(copied),
                None => return Err(place),
            },
            Step::Lines(_, lines) => {
                for line in lines {
                    emitted.push(line.as_bytes());
                }
            }
        }
    }
    let mut recreated = Vec::new();
    // A field that a step emits later stands above those emitted before.
    for value in emitted.into_iter().rev() {
        recreated.push((name.as_bytes().to_vec(), value.to_vec()));
    }
    for field in fields {
        if field.0 != name.as_bytes() {
            recreated.push(field.clone());
        }
    }
    Ok(recreated)
}

/// The values of the fields of `name` from the bottom up, as a `c` step counts them.
fn values<'f>(fields: &'f Fields, name: &str) -> Vec<&'f [u8]> {
    let mut values = Vec::new();
    for (other, value) in fields.iter().rev() {
        if other == name.as_bytes() {
            values.push(value.as_slice());
        }
    }
    values
}

impl Message {
    /// The header fields of `raw`, split into `lines`, above the whole of [`BODY`].
    fn new((raw, lines): Section) -> Option<Message> {
        let mut fields = Vec::new();
        for line in lines {
            if let LineKind::Field { name, value } = &line.kind {
                let name = raw.get(name.clone())?.to_ascii_lowercase();
                fields.push((name, raw.get(value.clone())?.to_vec()));
            }
        }
        let lines = BODY.len() / LINE;
        Some(Message { fields, lines })
    }

    /// Whether `version`, built from `section`, holds this version, and names `broken`.
    fn is(&self, version: &Version, section: Section, broken: Option<BrokenStep>) -> Option<bool> {
        let Version::Built {
            computed: digests,
            header,
            octets,
            broken: named,
        } = version
        else {
            return Some(false);
        };
        let mut raw = Vec::new();
        for (name, value) in &self.fields {
            raw.extend_from_slice(&[name, &b":"[..], value, b"\r\n"].concat());
        }
        let written = split(&raw);
        let body = BODY.get(..self.lines * LINE)?;
        let hashes = BodyHashes {
            sha256: digest(HashAlgorithm::Sha256, body),
            sha512: digest(HashAlgorithm::Sha512, body),
            octets: wide(body.len()),
        };
        let set = HeaderSet::current(&raw, written.lines())?;
        let expected = computed(&set, (&raw, written.lines()), hashes)?;
        let mut same = **digests == expected && *octets == hashes.octets && *named == broken;
        // The From check reads the values of one name, and their `relaxed` forms.
        for name in NAMES {
            let values = values(&self.fields, name);
            let mut relaxed = Vec::new();
            for value in &values {
                let mut form = Vec::new();
                write_relaxed(name.as_bytes(), value, &mut form);
                relaxed.push(form);
            }
            same &= header.values(name.as_bytes(), section.0, section.1)? == values;
            same &= header.relaxed(name.as_bytes(), section.0, section.1)? == relaxed;
        }
        Some(same)
    }
}

/// The `algorithm` digest of `octets`.
fn digest(algorithm: HashAlgorithm, octets: &[u8]) -> Digest {
    let mut state = HashState::new(algorithm);
    state.update(octets);
    state.finish()
}

/// Rebuilds the header fields of each version of a message from the recipes of three
/// Message-Instance fields (CAN-367). The first octets of `input` choose the recipes, and the rest
/// is the header section below the DKIM2 fields. Returns whether each version has the digests, the
/// values and the broken step that come from writing the versions out one after the other.
pub fn header_versions(input: &[u8]) -> bool {
    run(input).is_some()
}

/// How many versions of `input` are built, or `None` when one of them is wrong. A header section
/// whose DKIM2 fields aren't valid has none.
fn run(input: &[u8]) -> Option<usize> {
    let mut choices = Choices(input);
    let changes = [
        Change::new(&mut choices),
        Change::new(&mut choices),
        Change::new(&mut choices),
    ];
    let mut raw = Vec::new();
    for (change, number) in changes.iter().zip(1..) {
        change.write(number, &mut raw);
    }
    raw.extend_from_slice(b"DKIM2-Signature: i=1; m=3; t=1; d=void.test; s=a:ed25519-sha256:AAAA;");
    raw.extend_from_slice(b" mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n");
    raw.extend_from_slice(choices.0);
    let section = split(&raw);
    let Ok(Some(fields)) = read(&raw, &section, &Limits::default()) else {
        return Some(0);
    };
    // The rest of `input` can hold a Message-Instance of its own.
    if fields.instances.len() != changes.len() {
        return Some(0);
    }
    let mut reading = Reading::new(&fields, None);
    reading.body(BODY);
    let section = (raw.as_slice(), section.lines());
    let hashes = instance_hashes(section, &fields, &reading.finish())?;
    let mut version = Some(Message::new(section)?);
    let mut built = 0;
    for ((hashes, change), number) in hashes.iter().zip(changes.iter().rev()).zip((1..=3).rev()) {
        let Some(message) = version else {
            if hashes.version != Version::NotBuilt {
                return None;
            }
            continue;
        };
        // No version comes before `m=1`, so its recipes change nothing (§9.2).
        let (below, broken) = match change.earlier(&message) {
            _ if number == 1 => (None, None),
            Ok(below) => (Some(below), None),
            Err(step) => (None, Some(step)),
        };
        if hashes.number != number || !message.is(&hashes.version, section, broken)? {
            return None;
        }
        built += 1;
        version = below;
    }
    Some(built)
}

#[cfg(test)]
mod tests {
    use super::run;
    use crate::random::Random;

    /// DK2-006, DK2-007, HCN-005, ADR 0096, draft-09 §5.1, §6.2 and §9.2.
    #[test]
    fn can_367_any_header_section_and_any_recipes() {
        let names = ["From:", "FROM: ", "Subject:\t", "subject:", "To: ", "tO:"];
        let values = ["a", "B ", "é", "\t", "\r\n ", "\r", ":"];
        let mut random = Random::new(0x1f83_d9ab_fb41_bd6b);
        let mut built = [0; 4];
        for _ in 0..2_000 {
            let mut input = Vec::new();
            for _ in 0..random.below(80) {
                input.push(u8::try_from(random.below(256)).unwrap());
            }
            let mut fields = String::new();
            for _ in 0..random.below(24) {
                fields.push_str(&random.text(&names, 1));
                let count = random.below(4);
                fields.push_str(&random.text(&values, count));
                fields.push_str("\r\n");
            }
            input.extend_from_slice(fields.as_bytes());
            let Some(versions) = run(&input) else {
                panic!("{}", input.escape_ascii());
            };
            built[versions] += 1;
        }
        // A recipe stops the versions at each place, and some cases have all three.
        assert!(
            built[1] > 100 && built[2] > 100 && built[3] > 100,
            "{built:?}"
        );
    }
}
