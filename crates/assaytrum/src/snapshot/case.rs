//! Demo cases: what a replay of a check from the demo needs, as one document (DEM-004, ADR 0131).

use super::{
    DocumentError, Snapshot, bytes_of, check_head, data, data_value, invalid, keyword, list,
    optional_data, read_document,
};
use crate::json::{self, Json};
use crate::trace::{VERSIONED, count, member};
use crate::{
    CheckOptions, Data, DkimSource, DmarcMode, DocumentLimits, Envelope, Kind, Parties, SpfSource,
    VerificationTime,
};

/// The keyword of each kind of check, in the order in which a case lists them.
const KINDS: [(&str, Kind); if cfg!(feature = "unstable-dkim2") {
    5
} else {
    4
}] = [
    ("spf_helo", Kind::SpfHelo),
    ("spf_mail_from", Kind::SpfMailFrom),
    ("dkim", Kind::Dkim),
    #[cfg(feature = "unstable-dkim2")]
    ("dkim2", Kind::Dkim2),
    ("dmarc", Kind::Dmarc),
];

/// Everything that a replay of a check from the demo needs (DEM-004): the
/// message, the envelope, the options that decide the result, and the DNS
/// answers.
///
/// [`DemoCase::new`] makes a case from a check, [`DemoCase::to_bytes`] writes
/// it out, and [`DemoCase::parse`] reads it back. A case has no member for a
/// private key (SEC-002).
/// [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#demo-cases)
/// defines its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DemoCase {
    /// The message as the user gave it.
    pub message: Vec<u8>,
    /// What the demo did to the line endings of the message before the check.
    pub line_endings: LineEndings,
    /// The envelope of the check (GEN-002).
    pub envelope: Envelope,
    /// The kinds of check that ran (GEN-001).
    pub kinds: Vec<Kind>,
    /// The verification time (TIM-001).
    pub time: VerificationTime,
    /// Whether the check compared the times of signatures with `time`
    /// (TIM-002).
    pub time_checks: bool,
    /// The DMARC specification of the check (DMC-001).
    pub dmarc_mode: DmarcMode,
    /// The DNS answers of the check (DNS-004).
    pub snapshot: Snapshot,
    /// The names of the options that [`DemoCase::parse`] doesn't know. It
    /// leaves them out of the case, so the result of a replay can differ
    /// ([ADR 0131](https://github.com/photom/assaytrum/blob/main/docs/adr/0131-a-demo-case-holds-the-options-that-decide-its-result-and-goes-from-user-to-user-as-a-file.md)).
    pub unknown_options: Vec<String>,
}

/// What the demo did to the line endings of a message before the check
/// (DEM-008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LineEndings {
    /// The check got the message as it is.
    Crlf,
    /// The check got the message with a CR before each LF that had none.
    Lf,
}

impl DemoCase {
    /// Makes the case of a check.
    ///
    /// The case takes the kinds, the time, `time_checks` and `dmarc_mode` from
    /// `options`, and no other option. The function checks nothing:
    /// [`Check::new`](crate::Check::new) and
    /// [`Check::envelope`](crate::Check::envelope) checked the options and the
    /// envelope, and a `Snapshot` is valid once built.
    ///
    /// # Parameters
    ///
    /// - `message`: the message as the user gave it.
    /// - `line_endings`: whether the check got the message with converted line
    ///   endings.
    /// - `envelope`: the envelope of the check.
    /// - `options`: the options of the check.
    /// - `snapshot`: the DNS answers, such as those that
    ///   [`Snapshot::from_trace`] takes from the trace of the check.
    ///
    /// Requirements: DEM-004.
    pub fn new(
        message: Vec<u8>,
        line_endings: LineEndings,
        envelope: Envelope,
        options: &CheckOptions,
        snapshot: Snapshot,
    ) -> DemoCase {
        DemoCase {
            message,
            line_endings,
            envelope,
            kinds: options.kinds.clone(),
            time: options.time,
            time_checks: options.time_checks,
            dmarc_mode: options.dmarc_mode,
            snapshot,
            unknown_options: Vec::new(),
        }
    }

    /// Reads one demo case.
    ///
    /// # Parameters
    ///
    /// - `bytes`: one case in the form of
    ///   [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#demo-cases).
    /// - `limits`: the size and depth limits of
    ///   [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-outside-a-check-or-a-signing).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-924 | `limits`, `bytes` | The rules VAL-900 to VAL-904 and VAL-913 of [`Snapshot::parse`] | The codes of those rules | PAR-004, SAF-004, PAR-001, PAR-005, TRC-007 | API-924 |
    /// | VAL-925 | `type` | `case` | [`document.type_mismatch`](DocumentError::TypeMismatch) | DEM-004 | API-925 |
    /// | VAL-926 | Each member but `options` and `snapshot` | Present when the format says so, and in the shape of [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#demo-cases) | [`document.member_invalid`](DocumentError::MemberInvalid), with the member | DEM-004 | API-926 |
    /// | VAL-927 | `options` | An object with `kinds`, `time_checks` and `dmarc_mode`. Each kind is one that this build of the library knows, each comes once, and they are in the order of the format | [`document.member_invalid`](DocumentError::MemberInvalid), with the member | DEM-004, GEN-001 | API-927 |
    /// | VAL-928 | `options` | No other member | Not an error: `unknown_options` lists the name | DEM-004, TRC-007 | API-928 |
    /// | VAL-929 | `snapshot` | A snapshot by the rules VAL-904 to VAL-908, VAL-913 and VAL-915 of [`Snapshot::parse`] | The codes of those rules, or [`document.member_invalid`](DocumentError::MemberInvalid) when there is no object | DNS-004 | API-929 |
    ///
    /// Requirements: DEM-004.
    pub fn parse(bytes: &[u8], limits: &DocumentLimits) -> Result<DemoCase, DocumentError> {
        let members = read_document(bytes, limits, "case")?;
        let message = data(&members, "message")?.bytes;
        let line_endings = match keyword(&members, "line_endings")? {
            "crlf" => LineEndings::Crlf,
            "lf" => LineEndings::Lf,
            _ => return Err(invalid("line_endings")),
        };
        let envelope = read_envelope(&members)?;
        let time = if let Some(seconds) = member(&members, "time")
            && let Some(seconds) = count(seconds)
            && let Ok(time) = VerificationTime::from_unix_seconds(seconds)
        {
            time
        } else {
            return Err(invalid("time"));
        };
        let Some(Json::Object(options)) = member(&members, "options") else {
            return Err(invalid("options"));
        };
        let kinds = read_kinds(options)?;
        let Some(Json::Bool(time_checks)) = member(options, "time_checks") else {
            return Err(invalid("time_checks"));
        };
        let dmarc_mode = match keyword(options, "dmarc_mode")? {
            "rfc9989" => DmarcMode::Rfc9989,
            "rfc7489" => DmarcMode::Rfc7489,
            _ => return Err(invalid("dmarc_mode")),
        };
        let mut unknown_options = Vec::new();
        for (name, _) in options {
            if !matches!(name.as_str(), "kinds" | "time_checks" | "dmarc_mode") {
                unknown_options.push(name.clone());
            }
        }
        let Some(Json::Object(snapshot)) = member(&members, "snapshot") else {
            return Err(invalid("snapshot"));
        };
        check_head(snapshot, "snapshot")?;
        Ok(DemoCase {
            message,
            line_endings,
            envelope,
            kinds,
            time,
            time_checks: *time_checks,
            dmarc_mode,
            snapshot: Snapshot::read(snapshot)?,
            unknown_options,
        })
    }

    /// Writes the case in the fixed form of its bytes, without `unknown_options`.
    ///
    /// The method takes no input, so it has no rule to check (RES-028, RES-052).
    ///
    /// Requirements: DEM-004, TRC-007.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VERSIONED);
        out.extend_from_slice(br#","type":"case","message":"#);
        write_data(&self.message, &mut out);
        out.extend_from_slice(match self.line_endings {
            LineEndings::Crlf => br#","line_endings":"crlf""#,
            LineEndings::Lf => br#","line_endings":"lf""#,
        });
        write_envelope(&self.envelope, &mut out);
        let time = self.time.unix_seconds();
        out.extend_from_slice(format!(r#","time":{time},"options":{{"kinds":["#).as_bytes());
        let mut written = 0;
        for (name, kind) in KINDS {
            if self.kinds.contains(&kind) {
                json::separate(written, &mut out);
                json::write_string(name, &mut out);
                written += 1;
            }
        }
        out.extend_from_slice(match self.time_checks {
            true => br#"],"time_checks":true"#,
            false => br#"],"time_checks":false"#,
        });
        out.extend_from_slice(match self.dmarc_mode {
            DmarcMode::Rfc9989 => br#","dmarc_mode":"rfc9989"}"#,
            DmarcMode::Rfc7489 => br#","dmarc_mode":"rfc7489"}"#,
        });
        out.extend_from_slice(br#","snapshot":"#);
        out.extend_from_slice(&self.snapshot.to_bytes());
        out.push(b'}');
        out
    }

    /// The options of a replay: those of the case, and every other one at its
    /// default. DMARC gets no SPF identifier when `kinds` lacks
    /// [`Kind::SpfMailFrom`], and no DKIM identifier when it lacks
    /// [`Kind::Dkim`].
    ///
    /// The method takes no input, so it has no rule to check (RES-050).
    ///
    /// Requirements: DEM-004, DMC-005.
    pub fn options(&self) -> CheckOptions {
        let mut options = CheckOptions::new(self.kinds.clone(), self.time);
        options.time_checks = self.time_checks;
        options.dmarc_mode = self.dmarc_mode;
        if !self.kinds.contains(&Kind::SpfMailFrom) {
            options.dmarc_spf = SpfSource::Absent;
        }
        if !self.kinds.contains(&Kind::Dkim) {
            options.dmarc_dkim = DkimSource::Absent;
        }
        options
    }

    /// The message as the check gets it: with [`LineEndings::Lf`], each LF
    /// without a CR before it is a CRLF (STR-011, DEM-008).
    ///
    /// The method takes no input, so it has no rule to check (RES-051).
    ///
    /// Requirements: DEM-004, STR-011.
    pub fn checked_message(&self) -> Vec<u8> {
        if self.line_endings == LineEndings::Crlf {
            return self.message.clone();
        }
        let mut message = Vec::with_capacity(self.message.len());
        for octet in &self.message {
            if *octet == b'\n' && message.last() != Some(&b'\r') {
                message.push(b'\r');
            }
            message.push(*octet);
        }
        message
    }
}

/// Reads the envelope of a case. A case can leave out each of its members.
fn read_envelope(members: &[(String, Json)]) -> Result<Envelope, DocumentError> {
    let client_ip = match member(members, "client_ip") {
        None => None,
        Some(Json::String(text)) => match text.parse() {
            Ok(address) => Some(address),
            Err(_) => return Err(invalid("client_ip")),
        },
        Some(_) => return Err(invalid("client_ip")),
    };
    let mut rcpt_to = Vec::new();
    for path in list(members, "rcpt_to")? {
        rcpt_to.push(data_value(path, "rcpt_to")?.bytes);
    }
    Ok(Envelope {
        client_ip,
        helo: bytes_of(optional_data(members, "helo")?),
        mail_from: bytes_of(optional_data(members, "mail_from")?),
        rcpt_to,
    })
}

/// Reads the kinds of check, each once and in the order of [`KINDS`].
fn read_kinds(options: &[(String, Json)]) -> Result<Vec<Kind>, DocumentError> {
    let Some(Json::Array(names)) = member(options, "kinds") else {
        return Err(invalid("kinds"));
    };
    let mut names = names.iter().peekable();
    let mut kinds = Vec::new();
    for (name, kind) in KINDS {
        if let Some(Json::String(next)) = names.peek()
            && next == name
        {
            kinds.push(kind);
            names.next();
        }
    }
    match names.next() {
        None => Ok(kinds),
        Some(_) => Err(invalid("kinds")),
    }
}

/// Appends the members of the envelope that have a value.
fn write_envelope(envelope: &Envelope, out: &mut Vec<u8>) {
    if let Some(address) = envelope.client_ip {
        out.extend_from_slice(format!(r#","client_ip":"{address}""#).as_bytes());
    }
    if let Some(helo) = &envelope.helo {
        out.extend_from_slice(br#","helo":"#);
        write_data(helo, out);
    }
    if let Some(mail_from) = &envelope.mail_from {
        out.extend_from_slice(br#","mail_from":"#);
        write_data(mail_from, out);
    }
    if !envelope.rcpt_to.is_empty() {
        out.extend_from_slice(br#","rcpt_to":["#);
        for (index, path) in envelope.rcpt_to.iter().enumerate() {
            json::separate(index, out);
            write_data(path, out);
        }
        out.push(b']');
    }
}

/// Appends `bytes` as a data value from the sender, who controls the message and the envelope.
fn write_data(bytes: &[u8], out: &mut Vec<u8>) {
    let value = Data {
        bytes: bytes.to_vec(),
        from: Parties {
            caller: false,
            dns: false,
            sender: true,
        },
    };
    value.write_json(out);
}

#[cfg(test)]
mod tests {
    use super::{DemoCase, LineEndings};
    use crate::snapshot::tests::FIXED;
    use crate::{
        CheckOptions, DkimSource, DmarcMode, DocumentError, DocumentLimits, Envelope, Kind,
        Snapshot, SpfSource, VerificationTime,
    };

    /// The default options of a check of `kinds` at the time 1,000.
    fn defaults(kinds: Vec<Kind>) -> CheckOptions {
        CheckOptions::new(kinds, VerificationTime::from_unix_seconds(1_000).unwrap())
    }

    /// The case of a check of `message` with `options`, without an envelope and a DNS answer.
    fn case(message: &[u8], line_endings: LineEndings, options: &CheckOptions) -> DemoCase {
        let empty = br#"{"v":[1,0],"type":"snapshot"}"#;
        let snapshot = Snapshot::parse(empty, &DocumentLimits::default()).unwrap();
        let envelope = Envelope::default();
        DemoCase::new(message.to_vec(), line_endings, envelope, options, snapshot)
    }

    /// DEM-004 and DMC-005: the options of a replay are those of the case, and DMARC gets no
    /// identifier from a kind that didn't run (RES-050).
    #[test]
    fn res_050_the_options_of_a_replay() {
        let mut options = defaults(vec![Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc]);
        options.time_checks = false;
        options.dmarc_mode = DmarcMode::Rfc7489;
        let both = case(b"", LineEndings::Crlf, &options);
        assert_eq!(both.options(), options);

        let mut options = defaults(vec![Kind::SpfHelo, Kind::Dmarc]);
        let neither = case(b"", LineEndings::Crlf, &options);
        options.dmarc_spf = SpfSource::Absent;
        options.dmarc_dkim = DkimSource::Absent;
        assert_eq!(neither.options(), options);
    }

    /// STR-011 and DEM-008: the check of a replay gets the octets that the first check got
    /// (RES-051).
    #[test]
    fn res_051_the_message_of_a_replay() {
        let given = b"A: b\nC: d\r\n\n\re\r\r\n\n";
        let options = defaults(vec![Kind::Dkim]);
        let kept = case(given, LineEndings::Crlf, &options);
        assert_eq!(kept.checked_message(), given);
        let converted = case(given, LineEndings::Lf, &options);
        assert_eq!(
            converted.checked_message(),
            b"A: b\r\nC: d\r\n\r\n\re\r\r\n\r\n"
        );
    }

    /// TRC-007: a case has the members of Trace format, Demo cases, in their order, and leaves out
    /// what the user didn't give (RES-052).
    #[test]
    fn res_052_cases_write_the_fixed_form() {
        let kinds = vec![Kind::Dmarc, Kind::Dkim, Kind::SpfMailFrom, Kind::SpfHelo];
        let mut options = defaults(kinds);
        options.dmarc_mode = DmarcMode::Rfc7489;
        let message = b"From: a@void.test\n\n\"\xff";
        let mut full = case(message, LineEndings::Lf, &options);
        full.envelope = Envelope {
            client_ip: Some("2001:DB8:0::1".parse().unwrap()),
            helo: Some(b"mx.void.test".to_vec()),
            mail_from: Some(b"<a@void.test>".to_vec()),
            rcpt_to: vec![b"<b@next.test>".to_vec(), b"<\xff@next.test>".to_vec()],
        };
        full.snapshot = Snapshot::parse(FIXED.as_bytes(), &DocumentLimits::default()).unwrap();
        let expected = [
            r#"{"v":[1,1],"type":"case","#,
            r#""message":{"base64url":"RnJvbTogYUB2b2lkLnRlc3QKCiL_","from":["sender"]},"#,
            r#""line_endings":"lf","client_ip":"2001:db8::1","#,
            r#""helo":{"text":"mx.void.test","from":["sender"]},"#,
            r#""mail_from":{"text":"<a@void.test>","from":["sender"]},"#,
            r#""rcpt_to":[{"text":"<b@next.test>","from":["sender"]},"#,
            r#"{"base64url":"PP9AbmV4dC50ZXN0Pg","from":["sender"]}],"time":1000,"#,
            r#""options":{"kinds":["spf_helo","spf_mail_from","dkim","dmarc"],"#,
            r#""time_checks":true,"dmarc_mode":"rfc7489"},"snapshot":"#,
            FIXED,
            "}",
        ]
        .concat();
        assert_eq!(String::from_utf8(full.to_bytes()).unwrap(), expected);

        let mut options = defaults(vec![Kind::Dkim]);
        options.time_checks = false;
        let least = case(b"\r\n", LineEndings::Crlf, &options);
        let expected = concat!(
            r#"{"v":[1,1],"type":"case","message":{"text":"\r\n","from":["sender"]},"#,
            r#""line_endings":"crlf","time":1000,"#,
            r#""options":{"kinds":["dkim"],"time_checks":false,"dmarc_mode":"rfc9989"},"#,
            r#""snapshot":{"v":[1,1],"type":"snapshot"}}"#,
        );
        assert_eq!(String::from_utf8(least.to_bytes()).unwrap(), expected);
    }

    /// A case with every member that a check without DKIM2 can give.
    const WHOLE: &str = concat!(
        r#"{"v":[1,1],"type":"case","message":{"text":"A: b\n","from":["sender"]},"#,
        r#""line_endings":"lf","client_ip":"192.0.2.1","#,
        r#""helo":{"text":"mx.void.test","from":["sender"]},"#,
        r#""mail_from":{"text":"<>","from":["sender"]},"#,
        r#""rcpt_to":[{"text":"<b@next.test>","from":["sender"]}],"time":1000,"#,
        r#""options":{"kinds":["spf_helo","spf_mail_from","dkim","dmarc"],"#,
        r#""time_checks":true,"dmarc_mode":"rfc9989"},"#,
        r#""snapshot":{"v":[1,1],"type":"snapshot"}}"#,
    );

    /// Reads `text` as a case with the default document limits.
    fn read(text: &str) -> Result<DemoCase, DocumentError> {
        DemoCase::parse(text.as_bytes(), &DocumentLimits::default())
    }

    /// The error of the case that has `to` in the place of `from` in [`WHOLE`].
    fn error(from: &str, to: &str) -> DocumentError {
        assert_eq!(WHOLE.matches(from).count(), 1, "{from}");
        read(&WHOLE.replacen(from, to, 1)).unwrap_err()
    }

    /// The error for a member that is missing or has another shape than its own.
    fn invalid(member: &str) -> DocumentError {
        DocumentError::MemberInvalid {
            member: member.to_owned(),
        }
    }

    /// PAR-004, SAF-004, PAR-001, PAR-005 and TRC-007: a case is a document as a snapshot is
    /// (API-924).
    #[test]
    fn api_924_the_rules_of_a_document() {
        let mut limits = DocumentLimits::default();
        for (size, depth, code) in [
            (0, 16, "document.limits_invalid"),
            (100, 16, "document.too_large"),
            (1_000, 2, "document.too_deep"),
        ] {
            (limits.document_size, limits.document_depth) = (size, depth);
            let error = DemoCase::parse(WHOLE.as_bytes(), &limits).unwrap_err();
            assert_eq!(error.code(), code);
        }
        let DocumentError::Syntax(syntax) = read(r#"{"v":[1,0],"#).unwrap_err() else {
            panic!("no syntax error");
        };
        assert_eq!((syntax.offset, syntax.input.as_str()), (11, "case"));
        let version = error(r#"{"v":[1,1],"type":"case""#, r#"{"v":[2,0],"type":"case""#);
        assert_eq!(version, DocumentError::VersionUnknown { major: 2 });
        let version = error(r#"{"v":[1,1],"type":"case""#, r#"{"type":"case""#);
        assert_eq!(version, invalid("v"));
    }

    /// DEM-004: a document of another type (API-925).
    #[test]
    fn api_925_a_document_of_another_type_is_refused() {
        assert_eq!(read(FIXED), Err(DocumentError::TypeMismatch));
    }

    /// DEM-004: a member that is missing or has another shape (API-926).
    #[test]
    fn api_926_members_have_the_shapes_of_the_format() {
        for (from, to, member) in [
            (r#""message":{"#, r#""text":{"#, "message"),
            (r#"{"text":"A: b\n""#, r#"{"base64url":"=""#, "message"),
            (r#""line_endings":"lf","#, "", "line_endings"),
            (r#""lf""#, r#""cr""#, "line_endings"),
            (r#""192.0.2.1""#, r#""192.0.2""#, "client_ip"),
            (r#""192.0.2.1""#, "1", "client_ip"),
            (r#""helo":{"#, r#""helo":7,"later":{"#, "helo"),
            (
                r#""mail_from":{"#,
                r#""mail_from":[],"later":{"#,
                "mail_from",
            ),
            (
                r#""rcpt_to":[{"#,
                r#""rcpt_to":["<b@next.test>",{"#,
                "rcpt_to",
            ),
            (r#""time":1000,"#, "", "time"),
            ("1000", "-1", "time"),
            ("1000", "1000000000000", "time"),
        ] {
            assert_eq!(error(from, to), invalid(member), "{to}");
        }
    }

    /// DEM-004 and GEN-001: the options that decide the result (API-927).
    #[test]
    fn api_927_a_case_names_its_options() {
        for (from, to, member) in [
            (r#""options":{"#, r#""later":{"#, "options"),
            (r#""kinds":["#, r#""later":["#, "kinds"),
            (r#""dkim","#, r#""arc","#, "kinds"),
            (r#""dkim","#, r#""dkim","dkim","#, "kinds"),
            (r#""dkim","dmarc""#, r#""dmarc","dkim""#, "kinds"),
            (r#""dkim","#, "1,", "kinds"),
            (r#""time_checks":true,"#, "", "time_checks"),
            ("true", "1", "time_checks"),
            (r#""rfc9989""#, r#""rfc9091""#, "dmarc_mode"),
            (r#","dmarc_mode":"rfc9989""#, "", "dmarc_mode"),
        ] {
            assert_eq!(error(from, to), invalid(member), "{to}");
        }
    }

    /// DEM-004 and TRC-007: a reader names an option that it doesn't know, and skips it and every
    /// other unknown member (API-928).
    #[test]
    fn api_928_unknown_options_are_named() {
        let known = read(WHOLE).unwrap();
        assert!(known.unknown_options.is_empty());
        let later = WHOLE
            .replacen(r#""options":{"#, r#""later":1,"options":{"limits":{},"#, 1)
            .replacen(r#""rfc9989"}"#, r#""rfc9989","trace_level":"full"}"#, 1);
        let mut read_again = read(&later).unwrap();
        assert_eq!(read_again.unknown_options, ["limits", "trace_level"]);
        assert_eq!(String::from_utf8(read_again.to_bytes()).unwrap(), WHOLE);
        read_again.unknown_options.clear();
        assert_eq!(read_again, known);
    }

    /// DNS-004: the snapshot inside a case keeps the rules of a snapshot (API-929).
    #[test]
    fn api_929_the_rules_of_a_snapshot() {
        let given = r#"{"v":[1,1],"type":"snapshot"}"#;
        for (to, expected) in [
            (r#"{"v":[2,0]}"#, DocumentError::VersionUnknown { major: 2 }),
            (r#"{"v":[1,1],"type":"case"}"#, DocumentError::TypeMismatch),
            ("[]", invalid("snapshot")),
            (r#"{"v":[1,1],"type":"snapshot","zone":1}"#, invalid("zone")),
        ] {
            assert_eq!(error(given, to), expected, "{to}");
        }
        let whole = read(&WHOLE.replacen(given, FIXED, 1)).unwrap();
        assert_eq!(whole.snapshot.to_bytes(), FIXED.as_bytes());
    }
}
