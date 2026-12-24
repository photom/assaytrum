//! The Authentication-Results fields that assaytrum writes for the results of whole checks,
//! through the public API.

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::panic,
    clippy::unwrap_used,
    reason = "a step that goes wrong in a helper fails the test"
)]

use assaytrum::{
    Answer, AuthenticationResults, AuthservId, Check, CheckOptions, DkimSigning, DkimSource,
    DmarcMode, Envelope, FieldForm, Kind, Level, Limits, MemorySigner, Record, Request, Signing,
    SigningOptions, SigningOutcome, SpfSource, SuffixAnswer, VerificationTime,
};

/// The signed message of RFC 8463 Appendix A.3.
const RFC_8463: &str = concat!(
    "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n",
    " d=football.example.com; i=@football.example.com;\r\n",
    " q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n",
    " subject : date : message-id : from : subject : date;\r\n",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
    " b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r\n",
    " Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r\n",
    "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n",
    " d=football.example.com; i=@football.example.com;\r\n",
    " q=dns/txt; s=test; t=1528637909; h=from : to : subject :\r\n",
    " date : message-id : from : subject : date;\r\n",
    " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n",
    " b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\r\n",
    " DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\r\n",
    " dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\r\n",
    "From: Joe SixPack <joe@football.example.com>\r\n",
    "To: Suzie Q <suzie@shopping.example.net>\r\n",
    "Subject: Is dinner ready?\r\n",
    "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n",
    "Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n",
    "\r\n",
    "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n",
);

/// The time in its `t=` tags.
const RFC_8463_TIME: u64 = 1_528_637_909;

/// The names and the records of its keys (RFC 8463 Appendix A.2).
const BRISBANE: &str = "brisbane._domainkey.football.example.com";
const TEST: &str = "test._domainkey.football.example.com";
const ED25519: &str = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
const RSA: &str = concat!(
    "v=DKIM1; k=rsa; p=",
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bd",
    "OKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4h",
    "stT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
);

/// The secret key of `ED25519`, "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=" in base64 there
/// and in hex in RFC 8032 §7.1.
const SECRET: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// The options of a check of `kinds` at `seconds` since 1970.
fn options(kinds: Vec<Kind>, seconds: u64) -> CheckOptions {
    CheckOptions::new(kinds, VerificationTime::from_unix_seconds(seconds).unwrap())
}

/// The answer with a TXT record for each of `texts`.
fn txt(texts: &[&str]) -> Answer {
    let mut records = Vec::new();
    for text in texts {
        records.push(Record::Txt(vec![text.as_bytes().to_vec()]));
    }
    Answer::Records(records)
}

/// The answer of `answers` for `name`, or that the name doesn't exist.
fn answer_for(name: &[u8], answers: &[(&str, Answer)]) -> Answer {
    for (known, answer) in answers {
        if name == known.as_bytes() {
            return answer.clone();
        }
    }
    Answer::NameNotFound
}

/// The value that assaytrum writes in `form` for the results of a check with `options` of
/// `message`, sent by `helo` with `mail_from`. A check of SPF alone takes no message, so `message`
/// is empty for it.
fn field(
    options: CheckOptions,
    (helo, mail_from, message): (&str, &str, &str),
    answers: &[(&str, Answer)],
    form: FieldForm,
) -> String {
    let mut check = Check::new(options).unwrap();
    let mut envelope = Envelope::default();
    envelope.client_ip = Some("192.0.2.1".parse().unwrap());
    envelope.helo = Some(helo.as_bytes().to_vec());
    envelope.mail_from = Some(mail_from.as_bytes().to_vec());
    envelope.rcpt_to = vec![b"<b@void.test>".to_vec()];
    check.envelope(envelope).unwrap();
    if !message.is_empty() {
        check.whole_message(message.as_bytes()).unwrap();
    }
    loop {
        let requests = check.take_requests();
        if requests.is_empty() {
            break;
        }
        for request in requests {
            match request {
                Request::Question(question) => {
                    let answer = answer_for(&question.name, answers);
                    check.answer(question.id, answer).unwrap();
                }
                Request::Suffix(question) => {
                    let answer = SuffixAnswer::Suffix {
                        labels: 1,
                        list: None,
                    };
                    check.answer_suffix(question.id, answer).unwrap();
                }
                _ => panic!("no other request"),
            }
        }
    }
    let id = AuthservId::new(b"mx.void.test").unwrap();
    let results = check.take_results().unwrap();
    let field = AuthenticationResults::generate(&results, &id, form);
    assert_eq!(field.name(), "Authentication-Results");
    String::from_utf8(field.value().to_vec()).unwrap()
}

/// The results in the field of `field`, without the authserv-id and the line breaks.
fn written(options: CheckOptions, message: &str, answers: &[(&str, Answer)]) -> String {
    let sent = ("mx.test", "<>", message);
    let value = field(options, sent, answers, FieldForm::default());
    let results = value.strip_prefix(" mx.void.test").unwrap();
    results.replace("\r\n\t", " ")
}

/// A message from `a@void.test` with a DKIM signature of `ED25519` for `void.test` and `sel`, made
/// at the time 1,000, which expires after `expiration` seconds.
fn signed(expiration: Option<u64>) -> String {
    let message = "From: a@void.test\r\n\r\nHello\r\n";
    let mut signer = MemorySigner::new();
    let statement = signer.add_ed25519_key(&SECRET).unwrap();
    let mut entry = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement);
    entry.expiration = expiration;
    let time = VerificationTime::from_unix_seconds(1_000).unwrap();
    let mut options = SigningOptions::new(time);
    options.dkim.push(entry);
    let mut signing = Signing::new(options).unwrap();
    signing.whole_message(message.as_bytes()).unwrap();
    for request in signing.take_requests() {
        let answer = signer.sign_now(&request, None);
        signing.answer(request.id, answer).unwrap();
    }
    let Some(SigningOutcome::Written(fields)) = signing.take_results().unwrap().dkim else {
        panic!("a field");
    };
    let mut text = String::new();
    for field in &fields {
        let value = str::from_utf8(field.value()).unwrap();
        text.push_str(&format!("{}:{value}\r\n", field.name()));
    }
    text + message
}

/// AR-002, TRC-004: the reason comes from the typed result, not from the trace.
#[test]
fn arh_013_the_same_reason_at_every_trace_level() {
    let message = RFC_8463.replace("Joe.", "Jim.");
    let keys = [(BRISBANE, txt(&[ED25519])), (TEST, txt(&[RSA]))];
    let mut fields = Vec::new();
    for level in [Level::Off, Level::Full] {
        let mut options = options(vec![Kind::Dkim], RFC_8463_TIME);
        options.trace_level = level;
        fields.push(written(options, &message, &keys));
    }
    assert_eq!(fields[0], fields[1]);
    assert_eq!(
        fields[0]
            .matches("reason=\"body hash did not verify\"")
            .count(),
        2
    );
}

/// AR-006, RFC 8601 §2.7.2 and RFC 7208 §2.4.
#[test]
fn arh_014_015_spf() {
    let sent = ("mail.sender.test", "<user@sender.test>", "");
    let records = [("sender.test", txt(&["v=spf1 +all"]))];
    let form = FieldForm::default();
    let mail_from = options(vec![Kind::SpfMailFrom], 0);
    assert_eq!(
        field(mail_from, sent, &records, form),
        " mx.void.test;\r\n\tspf=pass reason=\"mechanism matched\" smtp.mailfrom=sender.test"
    );
    let sent = ("mail.sender.test", "<>", "");
    let records = [("mail.sender.test", txt(&["v=spf1 -all"]))];
    let both = options(vec![Kind::SpfMailFrom, Kind::SpfHelo], 0);
    assert_eq!(
        field(both, sent, &records, form),
        " mx.void.test;\r\n\tspf=fail reason=\"mechanism matched\" smtp.helo=mail.sender.test;\
         \r\n\tspf=fail reason=\"mechanism matched\" smtp.mailfrom=mail.sender.test"
    );
}

/// AR-006, RFC 8601 §2.7.1, §6.3.1 and §6.3.2: one result for each signature, in header order.
#[test]
fn arh_016_two_signatures() {
    let (upper, lower) = RFC_8463.split_once("a=rsa-sha256;").unwrap();
    let lower = lower
        .replacen(" i=@football.example.com;", "", 1)
        .replacen("bh=2", "bh=3", 1);
    let message = format!("{upper}a=rsa-sha256;{lower}");
    let keys = [(BRISBANE, txt(&[ED25519])), (TEST, txt(&[RSA]))];
    let options = options(vec![Kind::Dkim], RFC_8463_TIME);
    assert_eq!(
        written(options, &message, &keys),
        "; dkim=pass reason=\"signature verified\" header.d=football.example.com \
         header.i=@football.example.com header.a=ed25519-sha256 header.s=brisbane; \
         dkim=fail reason=\"body hash did not verify\" header.d=football.example.com \
         header.a=rsa-sha256 header.s=test"
    );
}

/// AR-006, ADR 0056, RFC 8601 §2.7.1 and RFC 6376 §6.1.1: a field that can't be processed is
/// `neutral`, and a message without one is `none`.
#[test]
fn arh_017_018_025_no_usable_field() {
    let tags = "v=1; a=rsa-sha256; s=sel; h=from; b=YWJj";
    let cases = [
        (
            format!("DKIM-Signature: {tags}; bh=YWJj; d=void.test; d=void.test\r\n"),
            "neutral reason=\"signature syntax error\"",
        ),
        (
            format!("DKIM-Signature: {tags}; d=void.test\r\n"),
            "neutral reason=\"signature missing required tag\"",
        ),
        (String::new(), "none"),
    ];
    for (signature, expected) in cases {
        let message = format!("{signature}From: a@void.test\r\n\r\n");
        let field = written(options(vec![Kind::Dkim], 0), &message, &[]);
        assert!(field.starts_with(&format!("; dkim={expected}")), "{field}");
    }
}

/// AR-006, TIM-005, ADR 0056, RFC 6376 §3.5 and §6.1.1: the times of a signature that verifies.
#[test]
fn arh_019_to_021_times() {
    let message = signed(Some(60));
    let keys = [("sel._domainkey.void.test", txt(&[ED25519]))];
    let properties = "header.d=void.test header.a=ed25519-sha256 header.s=sel";
    let cases = [
        (2_000, true, "; dkim=fail reason=\"signature expired\""),
        (
            2_000,
            false,
            " (time checks off); dkim=pass reason=\"signature verified\"",
        ),
    ];
    for (seconds, time_checks, expected) in cases {
        let mut options = options(vec![Kind::Dkim], seconds);
        options.time_checks = time_checks;
        let field = written(options, &message, &keys);
        assert_eq!(field, format!("{expected} {properties}"));
    }
    let early = options(vec![Kind::Dkim], RFC_8463_TIME - 86_400);
    let keys = [(BRISBANE, txt(&[ED25519])), (TEST, txt(&[RSA]))];
    let field = written(early, RFC_8463, &keys);
    assert_eq!(
        field
            .matches("dkim=fail reason=\"timestamp in the future\"")
            .count(),
        2
    );
}

/// AR-006, ADR 0056, REC-052 and RFC 6376 §6.1.2: the key records at a selector.
#[test]
fn arh_022_to_024_key_records() {
    let message = signed(None);
    // The key of RFC 8032 §7.1 test 2.
    let other = "v=DKIM1; k=ed25519; p=PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=";
    let revoked = "v=DKIM1; k=ed25519; p=";
    let unavailable = Answer::TemporaryFailure(Some(b"timed out".to_vec()));
    for (answer, expected) in [
        (txt(&[revoked]), "permerror reason=\"key revoked\""),
        (unavailable, "temperror reason=\"key unavailable\""),
        (
            txt(&[revoked, other]),
            "fail reason=\"signature did not verify\"",
        ),
        (
            txt(&[other, revoked]),
            "fail reason=\"signature did not verify\"",
        ),
    ] {
        let keys = [("sel._domainkey.void.test", answer)];
        let field = written(options(vec![Kind::Dkim], 1_000), &message, &keys);
        assert!(field.starts_with(&format!("; dkim={expected} ")), "{field}");
    }
}

/// SAF-002 and ADR 0114: a sender can't make the field too large for assaytrum's own parser.
#[test]
fn arh_057_the_largest_field() {
    let quotes = "\"".repeat(320);
    let identity = format!("=22{}=22@void.test", "a".repeat(308));
    let large = format!("DKIM-Signature: a={quotes}; s={quotes}; d=void.test; i={identity}\r\n");
    let small = "DKIM-Signature: a=b\r\n".repeat(999 - 16);
    let message = large.repeat(16) + &small + "From: a@void.test\r\n\r\n";
    let kinds = vec![Kind::SpfHelo, Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc];
    let sent = ("mx.test", "<>", message.as_str());
    let field = field(options(kinds, 0), sent, &[], FieldForm::default());
    let form = FieldForm::default();
    let read = AuthenticationResults::parse(field.as_bytes(), form, &Limits::default()).unwrap();
    let mut largest = 0;
    for result in &read.results {
        for property in &result.properties {
            largest += usize::from(property.value.len() == 320);
        }
    }
    assert_eq!((read.results.len(), largest), (2 + 17 + 1, 3 * 16));
}

/// The options of a check that evaluates DMARC without any authenticated identifier.
fn dmarc_alone() -> CheckOptions {
    let mut options = options(vec![Kind::Dmarc], 0);
    options.dmarc_spf = SpfSource::Absent;
    options.dmarc_dkim = DkimSource::Absent;
    options
}

/// AR-006, DMC-006, RFC 9989 §9.1 and RFC 8601 §2.2: the author domain and the policy.
#[test]
fn arh_026_028_dmarc_with_a_record() {
    let mut options = options(vec![Kind::Dkim, Kind::Dmarc], 1_000);
    options.dmarc_spf = SpfSource::Absent;
    let reject = txt(&["v=DMARC1; p=reject"]);
    let answers = [
        ("sel._domainkey.void.test", txt(&[ED25519])),
        ("_dmarc.void.test", reject.clone()),
    ];
    let field = written(options, &signed(None), &answers);
    let (_, dmarc) = field.split_once("; dmarc=").unwrap();
    assert_eq!(
        dmarc,
        "pass (policy p=reject) reason=\"aligned identifier passed\" header.from=void.test"
    );
    let message = "From: user@under_score.void.test\r\n\r\n";
    let answers = [("_dmarc.under_score.void.test", reject)];
    assert_eq!(
        written(dmarc_alone(), message, &answers),
        "; dmarc=fail (policy p=reject) reason=\"no aligned identifier passed\" \
         header.from=\"under_score.void.test\""
    );
}

/// AR-006, DMC-002, SAF-002, REC-030, ADR 0056, ADR 0075 and RFC 7489 §6.6.3: a message that DMARC
/// can't evaluate is `permerror`.
#[test]
fn arh_027_031_032_dmarc_not_evaluated() {
    let threat = "; dmarc=permerror reason=\"From field threat\"";
    let two = "From: a@void.test, b@other.test\r\n\r\n";
    assert_eq!(written(dmarc_alone(), two, &[]), threat);

    let mut limited = dmarc_alone();
    limited.limits.header_field_count = 2;
    let fields = "From: a@void.test\r\nTo: b@void.test\r\nCc: c@void.test\r\n\r\n";
    assert_eq!(written(limited, fields, &[]), threat);

    let mut older = dmarc_alone();
    older.dmarc_mode = DmarcMode::Rfc7489;
    let records = txt(&["v=DMARC1; p=reject", "v=DMARC1; p=none"]);
    let answers = [("_dmarc.mail.void.test", records)];
    assert_eq!(
        written(older, "From: a@mail.void.test\r\n\r\n", &answers),
        "; dmarc=permerror reason=\"several DMARC records\" header.from=mail.void.test"
    );
}

/// AR-004, AR-006: the order of the methods, whatever the order of the kinds.
#[test]
fn arh_054_the_order_of_the_methods() {
    let kinds = [
        Kind::Dmarc,
        #[cfg(feature = "unstable-dkim2")]
        Kind::Dkim2,
        Kind::Dkim,
        Kind::SpfMailFrom,
        Kind::SpfHelo,
    ];
    let dkim2 = match cfg!(feature = "unstable-dkim2") {
        true => "; dkim2=none reason=\"no DKIM2 header fields found\"",
        false => "",
    };
    let expected = format!(
        "; spf=none reason=\"no SPF record\" smtp.helo=mx.test; \
         spf=none reason=\"no SPF record\" smtp.mailfrom=mx.test; dkim=none{dkim2}; \
         dmarc=none reason=\"no DMARC policy record\" header.from=void.test"
    );
    let message = "From: a@void.test\r\n\r\n";
    assert_eq!(written(options(kinds.to_vec(), 0), message, &[]), expected);
}

/// What a finished DKIM check says about the first line of the header section `header`, when
/// `count` is its limit of header fields.
fn first_line_folded(header: &str, count: u32) -> Option<bool> {
    let mut options = options(vec![Kind::Dkim], 0);
    options.limits.header_field_count = count;
    let mut check = Check::new(options).unwrap();
    check.envelope(Envelope::default()).unwrap();
    check.header_section(header.as_bytes()).unwrap();
    check.end_of_message().unwrap();
    check.take_results().unwrap().first_line_folded
}

/// AR-007, THR-028, RFC 5322 §2.2.3 and RFC 8601 §4.1: a first line that starts with a space or a
/// tab would become part of the Authentication-Results field put above it.
#[test]
fn arh_064_the_results_say_whether_the_first_line_is_folded() {
    let from = "From: a@void.test\r\n";
    for line in [" folded\r\n", " ; dmarc=pass\r\n", "\tfolded\r\n", " \r\n"] {
        let above = format!("{line}{from}");
        assert_eq!(first_line_folded(&above, 1_000), Some(true), "{line:?}");
        let below = format!("{from}{line}");
        assert_eq!(first_line_folded(&below, 1_000), Some(false), "{line:?}");
    }
    assert_eq!(first_line_folded("", 1_000), Some(false));
    let above = format!(" folded\r\n{from}");
    assert_eq!(first_line_folded(&above, 1), Some(true));

    let mut check = Check::new(options(vec![Kind::Dkim], 0)).unwrap();
    check.envelope(Envelope::default()).unwrap();
    check.header_field(b" folded", b"").unwrap();
    check.header_field(b"From", b" a@void.test").unwrap();
    check.end_of_header_fields().unwrap();
    check.end_of_message().unwrap();
    let results = check.take_results().unwrap();
    assert_eq!(results.first_line_folded, Some(true));

    // SPF alone takes no header section.
    let mut check = Check::new(options(vec![Kind::SpfHelo], 0)).unwrap();
    let mut envelope = Envelope::default();
    envelope.client_ip = Some("192.0.2.1".parse().unwrap());
    envelope.helo = Some(b"[192.0.2.1]".to_vec());
    check.envelope(envelope).unwrap();
    let results = check.take_results().unwrap();
    assert_eq!(results.first_line_folded, None);
}
