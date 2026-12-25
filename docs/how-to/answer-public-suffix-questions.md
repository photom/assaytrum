# Answer public suffix questions from a list

Use this guide when your program checks DMARC by RFC 7489. In that mode, a check needs the public suffix of a domain, such as `co.test` for `mail.void.co.test`, to find the organizational domain `void.co.test`. It asks your program, because RFC 7489 §3.2 leaves the choice of the list to the receiver ([ADR 0077](../adr/0077-the-caller-answers-public-suffix-questions-in-rfc-7489-mode-and-relaxed-alignment-asks-only-about-identifiers-that-can-align.md)). `drive_check` takes the answers from a `SuffixSource`.

A check by RFC 9989, the default, asks no such question.

## Contents

- [Choose a list](#choose-a-list)
- [Read the list](#read-the-list)
- [Find the public suffix](#find-the-public-suffix)
- [Answer the questions](#answer-the-questions)
- [Run the check](#run-the-check)
- [Related](#related)

## Choose a list

RFC 7489 Appendix A.6.1 calls the [Public Suffix List](https://publicsuffix.org/list/) the most common one, and warns that receivers with different lists get different results. The code below reads its format.

- Keep a copy with your program, and replace it on a schedule. publicsuffix.org asks for no more than one download a day.
- Decide which rules count. The section ICANN DOMAINS holds the suffixes of registries, and PRIVATE DOMAINS those that companies added, such as the names under which a hosting provider gives each customer a domain. Without the second section, two customers of one provider share an organizational domain. The code uses both sections.
- The list has the Mozilla Public License 2.0. Keep its notice when you pass the file on.

## Read the list

```rust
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
```

A question holds a domain in lookup form, with `xn--eqr` for the label `名`, while the list writes such labels in Unicode. `lookup_form` gives a rule the form that the question has.

A rule with no lookup form is an error here. When a new copy of the list gives one, keep the copy that you have.

## Find the public suffix

```rust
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
```

Compare without regard to ASCII case, as `matched` does. The question keeps the case that the sender wrote, such as `Void.CO.Test`, and the list is in lowercase.

## Answer the questions

| Your program has | Answer |
|---|---|
| A rule that matches the domain | The number of its labels, or one fewer for an exception |
| A list, but no rule that matches | 1, for the last label |
| No list, for example because its file is missing | `SuffixAnswer::Unavailable` with the reason |

```rust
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
```

Put the date or the version of your copy into the name of the list, which can have up to 256 octets. The trace shows it, so you can tell later which copy gave a result.

Don't guess a suffix when your program has no list. With `Unavailable`, DMARC gives `temperror` if the result depends on the suffix, and [Handle DMARC temporary errors](handle-dmarc-temporary-errors.md) shows what to do with the message.

## Run the check

Set `CheckOptions::dmarc_mode` to `DmarcMode::Rfc7489`, and pass the envelope and the message to the check. Then await this function in your async runtime, with the resolver that [asks your DNS client](answer-dns-questions.md):

```rust
/// Runs `check` until it has no open question.
pub async fn run(
    check: &mut Check,
    resolver: &impl Resolver,
    list: &SuffixList,
) -> Result<(), DriveError> {
    drive_check(check, resolver, Some(list), 16).await
}
```

At the full level, the trace has a `dmarc.suffix` step under each step that read an answer, with the number of labels, the organizational domain and the name of the list.

## Related

- [`SuffixSource`](https://photom.github.io/assaytrum/api/assaytrum/trait.SuffixSource.html), [`SuffixAnswer`](https://photom.github.io/assaytrum/api/assaytrum/enum.SuffixAnswer.html) and [`lookup_form`](https://photom.github.io/assaytrum/api/assaytrum/fn.lookup_form.html) in the API reference
- [Requirements: DMARC](../reference/requirements.md#dmarc), DMC-010 and DMC-011
- [Trace codes](../reference/trace-codes.md#dmarcsuffix), `dmarc.suffix`
- [Format of the Public Suffix List](https://github.com/publicsuffix/list/wiki/Format)
- [ADR 0136](../adr/0136-the-demo-serves-a-copy-of-the-public-suffix-list-as-a-file-of-its-own-and-compares-all-of-its-rules-in-lookup-form.md), how the demo uses the list
- [RFC 7489 §3.2](https://www.rfc-editor.org/rfc/rfc7489.html#section-3.2) and [Appendix A.6.1](https://www.rfc-editor.org/rfc/rfc7489.html#appendix-A.6.1)
