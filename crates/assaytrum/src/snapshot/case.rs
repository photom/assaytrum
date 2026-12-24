//! Demo cases: what a replay of a check from the demo needs, as one document (DEM-004, ADR 0131).

use super::Snapshot;
use crate::json;
use crate::{
    CheckOptions, Data, DkimSource, DmarcMode, Envelope, Kind, Parties, SpfSource, VerificationTime,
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
/// [`DemoCase::new`] makes a case from a check, and [`DemoCase::to_bytes`]
/// writes it out. A case has no member for a private key (SEC-002).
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
        }
    }

    /// Writes the case in the fixed form of its bytes.
    ///
    /// The method takes no input, so it has no rule to check (RES-052).
    ///
    /// Requirements: DEM-004, TRC-007.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(br#"{"v":[1,0],"type":"case","message":"#);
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
        CheckOptions, DkimSource, DmarcMode, DocumentLimits, Envelope, Kind, Snapshot, SpfSource,
        VerificationTime,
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
            r#"{"v":[1,0],"type":"case","#,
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
            r#"{"v":[1,0],"type":"case","message":{"text":"\r\n","from":["sender"]},"#,
            r#""line_endings":"crlf","time":1000,"#,
            r#""options":{"kinds":["dkim"],"time_checks":false,"dmarc_mode":"rfc9989"},"#,
            r#""snapshot":{"v":[1,0],"type":"snapshot"}}"#,
        );
        assert_eq!(String::from_utf8(least.to_bytes()).unwrap(), expected);
    }
}
