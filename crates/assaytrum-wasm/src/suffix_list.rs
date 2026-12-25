//! The public suffixes of a check by RFC 7489, from a copy of the Public Suffix List (DEM-009, ADR
//! 0136).

use assaytrum::{SuffixAnswer, lookup_form};

use crate::page::CheckFailure;

#[cfg(test)]
mod tests;

/// The start of the comment that gives the version of the list.
const VERSION: &str = "// VERSION: ";

/// A copy of the Public Suffix List.
#[derive(Debug, Clone)]
pub struct SuffixList {
    rules: Vec<Rule>,
    /// The version, such as `2026-12-23_14-22-00_UTC`.
    pub version: String,
}

/// A rule of the list.
#[derive(Debug, Clone)]
struct Rule {
    /// The domain of the rule in lookup form, where the label `*` stands for any label.
    domain: String,
    /// Whether the rule is an exception, which has a `!` in the list.
    exception: bool,
}

impl SuffixList {
    /// Reads the file `bytes`, which has to give its version. Each rule needs a lookup form, the form
    /// that the domain of a question has.
    pub fn parse(bytes: &[u8]) -> Result<SuffixList, CheckFailure> {
        let Ok(text) = core::str::from_utf8(bytes) else {
            return Err(failure("the list isn't UTF-8 text"));
        };
        let mut rules = Vec::new();
        let mut version = None;
        for (index, line) in text.lines().enumerate() {
            if version.is_none() {
                version = line.strip_prefix(VERSION);
            }
            // A rule ends at the first space of its line.
            let rule = match line.split_once([' ', '\t']) {
                Some((rule, _)) => rule,
                None => line,
            };
            if rule.is_empty() || rule.starts_with("//") {
                continue;
            }
            let (domain, exception) = match rule.strip_prefix('!') {
                Some(domain) => (domain, true),
                None => (rule, false),
            };
            let number = index + 1;
            match lookup_form(domain) {
                // The suffix of an exception is the rest of it after the first label.
                Ok(domain) if exception && !domain.contains('.') => {
                    return Err(failure(&format!(
                        "the rule in line {number}: an exception needs two labels or more"
                    )));
                }
                Ok(domain) => rules.push(Rule { domain, exception }),
                Err(error) => {
                    return Err(failure(&format!("the rule in line {number}: {error}")));
                }
            }
        }
        let Some(version) = version else {
            return Err(failure("the list has no version"));
        };
        let version = version.to_owned();
        Ok(SuffixList { rules, version })
    }

    /// The public suffix of `domain`, which is in lookup form, by the algorithm in the format of the
    /// list: an exception comes before any other rule, and then the rule with the most labels.
    pub fn answer(&self, domain: &[u8]) -> SuffixAnswer {
        let domain = String::from_utf8_lossy(domain);
        let labels = Vec::from_iter(domain.rsplit('.'));
        // Without a matching rule, the rule is `*`, which stands for the last label.
        let mut suffix = 1;
        for rule in &self.rules {
            match matched(&rule.domain, &labels) {
                Some(count) if rule.exception => {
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

/// The number of labels of `rule` when it matches the domain whose `labels` start with the last one,
/// without regard to ASCII case (ADS-003).
fn matched(rule: &str, labels: &[&str]) -> Option<usize> {
    let mut count = 0;
    for part in rule.rsplit('.') {
        let label = labels.get(count)?;
        if part != "*" && !part.eq_ignore_ascii_case(label) {
            return None;
        }
        count += 1;
    }
    Some(count)
}
