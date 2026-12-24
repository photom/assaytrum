//! The public suffixes of a check by RFC 7489, from a copy of the Public Suffix List (DEM-009, ADR
//! 0132).

use assaytrum::SuffixAnswer;

use crate::page::CheckFailure;

#[cfg(test)]
mod tests;

/// The start of the comment that gives the version of the list.
const VERSION: &str = "// VERSION: ";
/// The prefix of an A-label (RFC 5890 §2.3.2.5).
const ACE_PREFIX: &str = "xn--";

/// A copy of the Public Suffix List.
#[derive(Debug, Clone)]
pub struct SuffixList {
    /// The file, which has one rule per line.
    text: String,
    /// The version, such as `2026-12-23_14-22-00_UTC`.
    pub version: String,
}

impl SuffixList {
    /// Reads the file `bytes`, which has to give its version.
    pub fn parse(bytes: &[u8]) -> Result<SuffixList, CheckFailure> {
        let Ok(text) = core::str::from_utf8(bytes) else {
            return Err(failure("the list isn't UTF-8 text"));
        };
        for line in text.lines() {
            if let Some(version) = line.strip_prefix(VERSION) {
                return Ok(SuffixList {
                    text: text.to_owned(),
                    version: version.to_owned(),
                });
            }
        }
        Err(failure("the list has no version"))
    }

    /// The public suffix of `domain`, which is in lookup form, by the algorithm in the format of the
    /// list: an exception comes before any other rule, and then the rule with the most labels.
    pub fn answer(&self, domain: &[u8]) -> SuffixAnswer {
        let mut labels = Vec::new();
        for label in String::from_utf8_lossy(domain).rsplit('.') {
            labels.push(unicode(label));
        }
        // Without a matching rule, the rule is `*`, which stands for the last label.
        let mut suffix = 1;
        for line in self.text.lines() {
            // A rule ends at the first space of its line.
            let Some(rule) = line.split([' ', '\t']).next() else {
                continue;
            };
            let (rule, exception) = match rule.strip_prefix('!') {
                Some(rule) => (rule, true),
                None => (rule, false),
            };
            match matched(rule, &labels) {
                Some(count) if exception => {
                    suffix = count.saturating_sub(1);
                    break;
                }
                Some(count) => suffix = suffix.max(count),
                None => {}
            }
        }
        match u8::try_from(suffix) {
            Ok(labels) => SuffixAnswer::Suffix {
                labels,
                list: Some(format!("Public Suffix List {}", self.version)),
            },
            // The 255 octets of a name hold at most 127 labels (RFC 1035 §3.1), so none comes here.
            Err(_) => SuffixAnswer::Unavailable(None),
        }
    }
}

fn failure(reason: &str) -> CheckFailure {
    CheckFailure::new("demo.suffix_list", format!("demo.suffix_list: {reason}"))
}

/// The number of labels of `rule` when it matches the domain whose `labels` start with the last one.
/// A comment and an empty line match no domain.
fn matched(rule: &str, labels: &[String]) -> Option<usize> {
    let mut count = 0;
    for part in rule.rsplit('.') {
        let label = labels.get(count)?;
        if part != "*" && part != label {
            return None;
        }
        count += 1;
    }
    Some(count)
}

/// `label` in Unicode, as the list has it. A label that is no A-label stays as it is.
fn unicode(label: &str) -> String {
    if let Some(encoded) = label.strip_prefix(ACE_PREFIX)
        && let Some(text) = decoded(encoded)
    {
        return text;
    }
    label.to_owned()
}

/// The text of `encoded`, which is in lowercase, by the decoder of RFC 3492 §6.2.
fn decoded(encoded: &str) -> Option<String> {
    let (basic, numbers) = match encoded.rsplit_once('-') {
        Some(parts) => parts,
        None => ("", encoded),
    };
    let mut output = Vec::from_iter(basic.chars());
    let (mut code, mut place, mut bias) = (128_usize, 0_usize, 72);
    let (mut start, mut weight, mut base) = (0, 1_usize, 36_usize);
    for octet in numbers.bytes() {
        let digit = usize::from(match octet {
            b'a'..=b'z' => octet - b'a',
            b'0'..=b'9' => octet - b'0' + 26,
            _ => return None,
        });
        place = place.checked_add(digit.checked_mul(weight)?)?;
        let threshold = base.saturating_sub(bias).clamp(1, 26);
        if digit >= threshold {
            weight = weight.checked_mul(36 - threshold)?;
            base += 36;
            continue;
        }
        let count = output.len() + 1;
        bias = adapted(place - start, count, start == 0);
        code = code.checked_add(place / count)?;
        place %= count;
        output.insert(place, char::from_u32(u32::try_from(code).ok()?)?);
        place += 1;
        (start, weight, base) = (place, 1, 36);
    }
    // Any other weight means that the last number breaks off.
    match weight {
        1 => Some(String::from_iter(output)),
        _ => None,
    }
}

/// The bias for the next number (RFC 3492 §6.1).
fn adapted(delta: usize, count: usize, first: bool) -> usize {
    let mut delta = match first {
        true => delta / 700,
        false => delta / 2,
    };
    delta += delta / count;
    let mut bias = 0;
    while delta > 35 * 26 / 2 {
        delta /= 35;
        bias += 36;
    }
    bias + 36 * delta / (delta + 38)
}
