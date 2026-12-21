//! The value of a DKIM-Signature field that DKIM signing writes: its tags in a fixed order,
//! folded at 78 characters
//! ([ADR 0106](https://github.com/photom/assaytrum/blob/main/docs/adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md)),
//! the form of its `d=` and `s=`
//! ([ADR 0104](https://github.com/photom/assaytrum/blob/main/docs/adr/0104-dkim-signing-writes-d-and-s-in-u-labels-only-when-the-header-section-already-holds-utf-8.md)),
//! and its header hash input (HCN-003).

use crate::base64::encode;
use crate::dkim::field::SigningAlgorithm;
use crate::dkim::header_hash::created_input;
use crate::header::section::HeaderLine;
use crate::tags::canon::Algorithm;
use crate::{FieldForm, LeadingSpace, LineBreak};

/// The most characters a line holds, without its line break (RFC 5322 §2.1.1).
const LINE: usize = 78;

/// The characters of `DKIM-Signature: `, which start the first line in the message whether
/// or not the value holds the leading space (STR-009).
const FIRST_COLUMN: usize = 16;

/// The values of the tags of a DKIM-Signature field to write.
#[derive(Debug)]
pub(crate) struct FieldTags<'a> {
    /// `a=`.
    pub(crate) algorithm: SigningAlgorithm,
    /// `c=`: the header canonicalization, then the body canonicalization.
    pub(crate) canonicalization: (Algorithm, Algorithm),
    /// `d=`, in the form that ADR 0104 gives.
    pub(crate) domain: &'a str,
    /// `s=`, in the form of `domain`.
    pub(crate) selector: &'a str,
    /// `t=`, in seconds.
    pub(crate) timestamp: u64,
    /// `x=`, in seconds, when the field expires.
    pub(crate) expiration: Option<u64>,
    /// The names of `h=`, each in ASCII lowercase.
    pub(crate) names: &'a [String],
    /// The digest that `bh=` carries: both algorithms of DKIM signing hash with SHA-256
    /// (RFC 6376 §3.3, RFC 8463 §3).
    pub(crate) body_hash: &'a [u8; 32],
}

/// `d=` and `s=` of a field to write, as the signing caller gave them and in lookup form
/// (ADR 0104).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyNames {
    /// `d=` and `s=` as the signing caller gave them, in A-labels or U-labels (RFC 8616 §5).
    pub(crate) given: (String, String),
    /// `d=` and `s=` in lookup form, which together name the key record (DNS-008).
    pub(crate) lookup: (String, String),
}

impl KeyNames {
    /// `d=` and `s=` in `form`.
    pub(crate) fn in_form(&self, form: NameForm) -> (&str, &str) {
        let (domain, selector) = match form {
            NameForm::Given => &self.given,
            NameForm::ALabels => &self.lookup,
        };
        (domain, selector)
    }
}

/// The tag values that one entry of the options fixes for its field, as `Signing::new` checked
/// them (VAL-220 to VAL-228).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryTags {
    /// `a=`.
    pub(crate) algorithm: SigningAlgorithm,
    /// `c=`: the header canonicalization, then the body canonicalization.
    pub(crate) canonicalization: (Algorithm, Algorithm),
    /// `d=` and `s=`.
    pub(crate) names: KeyNames,
    /// `t=`: the signing time, in seconds.
    pub(crate) timestamp: u64,
    /// `x=`, in seconds, when the field expires: `timestamp` plus an expiration of at least
    /// one second, so greater than `timestamp`, as RFC 6376 §3.5 asks.
    pub(crate) expiration: Option<u64>,
    /// The size of each signature that the stated key gives, in octets: the octets of the
    /// RSA modulus (RFC 8017 §8.2.1), or 64 for Ed25519 (RFC 8032 §5.1.6).
    pub(crate) signature_size: usize,
    /// Whether each signature has to verify with the stated key before its field is written
    /// (VAL-143, SGN-006).
    pub(crate) verify: bool,
}

/// The form of `d=` and `s=` in the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameForm {
    /// As the signing caller gave them (RFC 8616 §5).
    Given,
    /// In A-labels, their lookup form (RFC 6376 §3.5).
    ALabels,
}

/// The form of `d=` and `s=` for the header section `header`, which doesn't hold the field
/// being written: any octet outside ASCII makes it an internationalized one.
pub(crate) fn name_form(header: &[u8]) -> NameForm {
    if header.is_ascii() {
        NameForm::ALabels
    } else {
        NameForm::Given
    }
}

/// The header hash input of the field that `tags` describe, over the header section `input`
/// split into `lines`: the fields that its names select, then the field with `b=` empty as the
/// message will hold it, `DKIM-Signature: ` and CRLF folds, whatever form the signing caller
/// asks for (STR-008, HCN-003). The field goes above every field of `input` (RFC 6376 §3.5),
/// so no name selects it: below a DKIM-Signature field that a `dkim-signature` name selects
/// here, it would be selected itself at verification (ADR 0028). `None` only when a part of a
/// field lies outside `input`, which one split of it doesn't give.
pub(crate) fn header_hash_input(
    tags: &FieldTags<'_>,
    (input, lines): (&[u8], &[HeaderLine]),
) -> Option<Vec<u8>> {
    let value = write_value(tags, &[], FieldForm::default());
    let created = [b"DKIM-Signature:".as_slice(), &value, b"\r\n"].concat();
    let mut names = Vec::with_capacity(tags.names.len());
    for name in tags.names {
        names.push(name.as_bytes());
    }
    let (header, _) = tags.canonicalization;
    created_input((input, lines), &names, &created, header)
}

/// The value of the field that `tags` and `signature` give, in `form`, without the line
/// break that ends the field. An empty `signature` gives the field that the header hash
/// takes, with `b=` empty (RFC 6376 §3.7).
pub(crate) fn write_value(tags: &FieldTags<'_>, signature: &[u8], form: FieldForm) -> Vec<u8> {
    let mut lines = Lines::new(form);
    lines.push(b"v=1;");
    let algorithm: &[u8] = match tags.algorithm {
        SigningAlgorithm::RsaSha256 => b"rsa-sha256",
        SigningAlgorithm::Ed25519Sha256 => b"ed25519-sha256",
    };
    lines.tag(&[b"a=", algorithm, b";"]);
    let (header, body) = tags.canonicalization;
    let (header, body) = (canonicalization(header), canonicalization(body));
    lines.tag(&[b"c=", header, b"/", body, b";"]);
    lines.tag(&[b"d=", tags.domain.as_bytes(), b";"]);
    lines.tag(&[b"s=", tags.selector.as_bytes(), b";"]);
    let timestamp = tags.timestamp.to_string();
    lines.tag(&[b"t=", timestamp.as_bytes(), b";"]);
    if let Some(expiration) = tags.expiration {
        let expiration = expiration.to_string();
        lines.tag(&[b"x=", expiration.as_bytes(), b";"]);
    }
    lines.names(tags.names);
    // 44 characters of base64, so `bh=` fits on a line of its own and never breaks.
    let mut body_hash = Vec::new();
    encode(tags.body_hash, &mut body_hash);
    lines.tag(&[b"bh=", &body_hash, b";"]);
    // `b=` starts where ` b=` fits, so its value doesn't move what comes before it.
    let mut value = Vec::new();
    encode(signature, &mut value);
    lines.start(2);
    lines.push(b"b=");
    lines.fill(&value);
    lines.value
}

/// The name of `algorithm` in `c=`.
fn canonicalization(algorithm: Algorithm) -> &'static [u8] {
    match algorithm {
        Algorithm::Simple => b"simple",
        Algorithm::Relaxed => b"relaxed",
    }
}

/// The characters of `text`, which is UTF-8: each octet but a continuation octet starts one
/// (RFC 3629 §3).
fn width(text: &[u8]) -> usize {
    let mut characters: usize = 0;
    for octet in text {
        if !matches!(octet, 0x80..=0xBF) {
            characters = characters.saturating_add(1);
        }
    }
    characters
}

/// A value being written, line by line.
struct Lines {
    /// The value so far.
    value: Vec<u8>,
    /// The characters of the current line so far.
    column: usize,
    /// A fold: the line break of the form, then one tab.
    fold: &'static [u8],
}

impl Lines {
    /// An empty value in `form`, which holds the leading space when `form` keeps it.
    fn new(form: FieldForm) -> Lines {
        let mut value = Vec::new();
        match form.leading_space {
            LeadingSpace::Kept => value.push(b' '),
            LeadingSpace::Removed => {}
        }
        let fold: &'static [u8] = match form.folds {
            LineBreak::Crlf => b"\r\n\t",
            LineBreak::Lf => b"\n\t",
        };
        Lines {
            value,
            column: FIRST_COLUMN,
            fold,
        }
    }

    /// Appends `text` to the current line.
    fn push(&mut self, text: &[u8]) {
        self.value.extend_from_slice(text);
        self.column = self.column.saturating_add(width(text));
    }

    /// Ends the current line with a fold.
    fn fold(&mut self) {
        self.value.extend_from_slice(self.fold);
        self.column = 1;
    }

    /// Whether `characters` more fit on the current line.
    fn fits(&self, characters: usize) -> bool {
        self.column.saturating_add(characters) <= LINE
    }

    /// Starts a tag of `characters`: after one space when it fits on the current line, and
    /// after a fold otherwise.
    fn start(&mut self, characters: usize) {
        if self.fits(characters.saturating_add(1)) {
            self.push(b" ");
        } else {
            self.fold();
        }
    }

    /// Appends the tag whose text is `parts`, which never breaks.
    fn tag(&mut self, parts: &[&[u8]]) {
        let mut characters: usize = 0;
        for part in parts {
            characters = characters.saturating_add(width(part));
        }
        self.start(characters);
        for part in parts {
            self.push(part);
        }
    }

    /// Appends `h=` with `names`, folding after a colon before a name that doesn't fit with
    /// the `:` or `;` after it (RFC 6376 §3.5). A name never breaks.
    fn names(&mut self, names: &[String]) {
        // `h=`, each name with the `:` or `;` after it.
        let mut characters: usize = 2;
        for name in names {
            characters = characters.saturating_add(width(name.as_bytes()).saturating_add(1));
        }
        self.start(characters);
        self.push(b"h=");
        for (index, name) in names.iter().enumerate() {
            let name = name.as_bytes();
            if index > 0 {
                self.push(b":");
            }
            if index > 0 && !self.fits(width(name).saturating_add(1)) {
                self.fold();
            }
            self.push(name);
        }
        self.push(b";");
    }

    /// Appends `symbols` one by one, folding before one that doesn't fit, as RFC 6376 §3.5
    /// allows in the value of `b=`.
    fn fill(&mut self, symbols: &[u8]) {
        for symbol in symbols {
            if !self.fits(1) {
                self.fold();
            }
            self.push(core::slice::from_ref(symbol));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FieldTags, NameForm, header_hash_input, name_form, write_value};
    use crate::base64::decode;
    use crate::dkim::field::SigningAlgorithm;
    use crate::dkim::header_hash::Pick;
    use crate::dkim::header_hash::tests::run;
    use crate::header::section::split;
    use crate::tags::canon::Algorithm;
    use crate::{FieldForm, LeadingSpace, LineBreak};

    /// The `bh=` of RFC 8463 Appendix A.3.
    const BODY_HASH: &str = "2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=";

    /// The `b=` of the Ed25519 signature of RFC 8463 Appendix A.3.
    const ED25519_B: &str = concat!(
        "/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus",
        "Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
    );

    /// The field of SIGN-049.
    const SIGN_049: &str = concat!(
        " v=1; a=ed25519-sha256; c=simple/simple; d=void.test; s=sel;\r\n",
        "\tt=1700000000; h=from:subject;\r\n",
        "\tbh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=/gCrinpcQOoIfuHNQIbq4pgh9k\r\n",
        "\tyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
    );

    /// The 19 default names of RFC 6376 §5.4.1, with the five oversigned ones twice.
    const NAMES_24: &str = concat!(
        "from:from:reply-to:reply-to:subject:subject:date:to:to:cc:cc:resent-date:resent-from:",
        "resent-to:resent-cc:in-reply-to:references:list-id:list-help:list-unsubscribe:",
        "list-subscribe:list-post:list-owner:list-archive",
    );

    /// The names of `list`, which colons separate.
    fn owned(list: &str) -> Vec<String> {
        let mut names = Vec::new();
        for name in list.split(':') {
            names.push(name.to_owned());
        }
        names
    }

    /// The digest of [`BODY_HASH`].
    fn body_hash() -> [u8; 32] {
        decode(BODY_HASH.as_bytes()).unwrap().try_into().unwrap()
    }

    /// The tags of SIGN-049 with `names` and `body_hash`.
    fn tags<'a>(names: &'a [String], body_hash: &'a [u8; 32]) -> FieldTags<'a> {
        FieldTags {
            algorithm: SigningAlgorithm::Ed25519Sha256,
            canonicalization: (Algorithm::Simple, Algorithm::Simple),
            domain: "void.test",
            selector: "sel",
            timestamp: 1_700_000_000,
            expiration: None,
            names,
            body_hash,
        }
    }

    /// The value written in the default form, as text.
    fn written(tags: &FieldTags<'_>, signature: &[u8]) -> String {
        let value = write_value(tags, signature, FieldForm::default());
        String::from_utf8(value).unwrap()
    }

    /// The field of SIGN-051 with `signature`, in `form`.
    fn rsa_field(signature: &[u8], form: FieldForm) -> String {
        let names = owned(NAMES_24);
        let body_hash = body_hash();
        let mut tags = tags(&names, &body_hash);
        tags.algorithm = SigningAlgorithm::RsaSha256;
        tags.canonicalization = (Algorithm::Relaxed, Algorithm::Relaxed);
        String::from_utf8(write_value(&tags, signature, form)).unwrap()
    }

    /// SIGN-049, SIGN-050: the tags in the order of ADR 0106, `c=` written though it holds
    /// the default, the folds where the next tag doesn't fit, and `x=` after `t=`.
    #[test]
    fn sign_049_050_the_field_holds_its_tags_in_a_fixed_order() {
        let names = owned("from:subject");
        let body_hash = body_hash();
        let signature = decode(ED25519_B.as_bytes()).unwrap();
        let mut tags = tags(&names, &body_hash);
        assert_eq!(written(&tags, &signature), SIGN_049);
        tags.expiration = Some(1_700_003_600);
        let expected = SIGN_049.replace("t=1700000000;", "t=1700000000; x=1700003600;");
        assert_eq!(written(&tags, &signature), expected);
    }

    /// SIGN-051: `h=` starts a line and folds after a colon, `b=` fills its lines, no line
    /// passes 78 characters, and the field with an empty signature is the field written up to
    /// `b=` (RFC 6376 §3.7).
    #[test]
    fn sign_051_the_field_folds_at_78_characters() {
        let signature: Vec<u8> = (0..=255).collect();
        let value = rsa_field(&signature, FieldForm::default());
        let expected = concat!(
            " v=1; a=rsa-sha256; c=relaxed/relaxed; d=void.test; s=sel;\r\n",
            "\tt=1700000000;\r\n",
            "\th=from:from:reply-to:reply-to:subject:subject:date:to:to:cc:cc:resent-date:\r\n",
            "\tresent-from:resent-to:resent-cc:in-reply-to:references:list-id:list-help:\r\n",
            "\tlist-unsubscribe:list-subscribe:list-post:list-owner:list-archive;\r\n",
            "\tbh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=AAECAwQFBgcICQoLDA0ODxAREh\r\n",
            "\tMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0x\r\n",
            "\tNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWG\r\n",
            "\th4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/w\r\n",
            "\tMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+f\r\n",
            "\tr7/P3+/w==",
        );
        assert_eq!(value, expected);
        for line in format!("DKIM-Signature:{value}").split("\r\n") {
            assert!(line.chars().count() <= 78, "{line}");
        }
        let (before, _) = expected.split_once(" b=").unwrap();
        assert_eq!(rsa_field(&[], FieldForm::default()), format!("{before} b="));
    }

    /// SIGN-052: LF folds and no leading space leave the folds where they stand, because the
    /// first line counts the space that the receiving side adds.
    #[test]
    fn sign_052_the_form_changes_only_the_line_breaks_and_the_leading_space() {
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let signature: Vec<u8> = (0..=255).collect();
        let default = rsa_field(&signature, FieldForm::default());
        let expected = default.strip_prefix(' ').unwrap().replace("\r\n", "\n");
        assert_eq!(rsa_field(&signature, form), expected);
    }

    /// SIGN-054: a line counts characters, so a U-label character counts once (RFC 6532 §3.4).
    #[test]
    fn sign_054_a_line_counts_characters() {
        let names = owned("from");
        let body_hash = body_hash();
        let domain = format!("{}.test", "ü".repeat(13));
        let mut tags = tags(&names, &body_hash);
        tags.canonicalization = (Algorithm::Relaxed, Algorithm::Simple);
        tags.domain = &domain;
        let first = format!("v=1; a=ed25519-sha256; c=relaxed/simple; d={domain};");
        let second = format!("s=sel; t=1700000000; h=from; bh={BODY_HASH};");
        let expected = format!(" {first}\r\n\t{second}\r\n\tb=");
        assert_eq!(written(&tags, &[]), expected);
        let first = format!("DKIM-Signature: {first}");
        assert_eq!((first.chars().count(), first.len()), (78, 91));
    }

    /// SIGN-053, SIGN-055: what ends a line at 78 characters stays on it, what would pass
    /// them comes after a fold, and a name longer than a line stays whole after `h=`.
    #[test]
    fn sign_053_055_a_line_ends_at_78_characters() {
        let body_hash = body_hash();
        let start = " v=1; a=ed25519-sha256; c=simple/simple; d=";
        let first = format!("{start}void.test; s=sel;\r\n\tt=1700000000;");
        let end = format!("bh={BODY_HASH}; b=");
        let nine = "from:to:cc:subject:date:message-id:reply-to:in-reply-to:sender";
        let long = format!("x-{}", "a".repeat(68));
        let rest = "s=sel; t=1700000000; h=from:subject;";
        let bcc = format!("{first} h=from:bcc; {end}");
        let date = format!("{first} h=from:date; bh={BODY_HASH};\r\n\tb=");
        let abc = format!("{start}abc.void.test;\r\n\t{rest}\r\n\t{end}");
        let nine_names = format!("{first}\r\n\th={nine};\r\n\t{end}");
        let long_list = format!("from:{long}");
        let long_name = format!("{first}\r\n\th=from:\r\n\t{long};\r\n\t{end}");
        let x90 = format!("x-{}", "a".repeat(88));
        let x90_list = format!("{x90}:from:subject");
        let x90_first = format!("{first}\r\n\th={x90}:\r\n\tfrom:subject; {end}");
        let cases = [
            ("void.test", "from:bcc", bcc),
            ("void.test", "from:date", date),
            ("abc.void.test", "from:subject", abc),
            ("void.test", nine, nine_names),
            ("void.test", long_list.as_str(), long_name),
            ("void.test", x90_list.as_str(), x90_first),
        ];
        for (domain, list, expected) in &cases {
            let names = owned(list);
            let mut tags = tags(&names, &body_hash);
            tags.domain = domain;
            assert_eq!(written(&tags, &[]), *expected, "{list}");
        }
    }

    /// SIGN-056: any octet outside ASCII in the header section keeps the form the signing
    /// caller gave.
    #[test]
    fn sign_056_an_octet_outside_ascii_keeps_the_given_form() {
        assert_eq!(name_form(b"From: a@void.test\r\n"), NameForm::ALabels);
        let utf8 = "From: a@void.test\r\nSubject: ü\r\n";
        assert_eq!(name_form(utf8.as_bytes()), NameForm::Given);
        let lone = b"From: a@void.test\r\nX: \x80\r\n";
        assert_eq!(name_form(lone), NameForm::Given);
    }

    /// SIGN-057: the header hash input of the field being written is the input that
    /// verification builds from the field written, under both header canonicalizations.
    #[test]
    fn sign_057_signing_hashes_what_verification_hashes() {
        let older =
            "DKIM-Signature: v=1; a=ed25519-sha256; d=void.test; s=old; h=from; bh=; b=\r\n";
        let header = format!("{older}From: a@void.test\r\nSubject: Hi\r\nSubject: Again\r\n");
        let header = header.as_bytes();
        let names = owned("from:subject:subject:subject:dkim-signature");
        let body_hash = body_hash();
        let signature: Vec<u8> = (0..=255).collect();
        for mode in [Algorithm::Simple, Algorithm::Relaxed] {
            let mut tags = tags(&names, &body_hash);
            tags.canonicalization = (mode, Algorithm::Relaxed);
            let section = split(header);
            let signing = header_hash_input(&tags, (header, section.lines())).unwrap();
            let written = write_value(&tags, &signature, FieldForm::default());
            let message = [b"DKIM-Signature:".as_slice(), &written, b"\r\n", header].concat();
            let mut verifying = Vec::new();
            let picks = run(&message, 0, message.len(), &mut verifying).unwrap();
            assert_eq!(signing, verifying, "{mode:?}");
            assert_eq!(picks.last(), Some(&Pick::Field(1)));
        }
    }
}
