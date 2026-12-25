//! The code of the how-to guide "Answer public suffix questions from a list".

use assaytrum::{
    Check, DriveError, Resolver, SuffixAnswer, SuffixQuestion, SuffixSource, drive_check,
    lookup_form,
};

/// A rule of the list.
struct Rule {
    /// The domain of the rule in lookup form. The label `*` stands for any label.
    domain: String,
    /// Whether the rule is an exception, which has a `!` in the list.
    exception: bool,
}

/// A list of public suffixes.
pub struct SuffixList {
    /// The name of the list, which the trace shows.
    name: String,
    rules: Vec<Rule>,
}

impl SuffixList {
    /// Reads `text`, which has the format of the Public Suffix List.
    pub fn parse(name: &str, text: &str) -> Result<SuffixList, String> {
        let mut rules = Vec::new();
        for (index, line) in text.lines().enumerate() {
            // A rule ends at the first space of its line.
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if rule.starts_with("//") {
                continue;
            }
            let (domain, exception) = match rule.strip_prefix('!') {
                Some(domain) => (domain, true),
                None => (rule, false),
            };
            match lookup_form(domain) {
                Ok(domain) => rules.push(Rule { domain, exception }),
                Err(error) => return Err(format!("line {}: {error}", index + 1)),
            }
        }
        let name = name.to_owned();
        Ok(SuffixList { name, rules })
    }
}

/// The number of labels of `rule` when it matches `domain`. Both are in lookup form.
fn matched(rule: &str, domain: &str) -> Option<usize> {
    let mut labels = domain.rsplit('.');
    let mut count = 0;
    for part in rule.rsplit('.') {
        let label = labels.next()?;
        if part != "*" && !part.eq_ignore_ascii_case(label) {
            return None;
        }
        count += 1;
    }
    Some(count)
}

impl SuffixList {
    /// The number of labels in the public suffix of `domain`.
    fn labels(&self, domain: &str) -> usize {
        // Without a matching rule, the last label is the public suffix.
        let mut most = 1;
        for rule in &self.rules {
            match matched(&rule.domain, domain) {
                // An exception counts before any other rule, and its first label isn't part of the
                // public suffix.
                Some(count) if rule.exception => return count - 1,
                Some(count) => most = most.max(count),
                None => {}
            }
        }
        most
    }
}

impl SuffixSource for SuffixList {
    async fn suffix(&self, question: SuffixQuestion) -> SuffixAnswer {
        let domain = String::from_utf8_lossy(&question.domain);
        match u8::try_from(self.labels(&domain)) {
            Ok(labels) => SuffixAnswer::Suffix {
                labels,
                list: Some(self.name.clone()),
            },
            Err(error) => SuffixAnswer::Unavailable(Some(error.to_string().into_bytes())),
        }
    }
}

/// Runs `check` until it has no open question.
pub async fn run(
    check: &mut Check,
    resolver: &impl Resolver,
    list: &SuffixList,
) -> Result<(), DriveError> {
    drive_check(check, resolver, Some(list), 16).await
}
