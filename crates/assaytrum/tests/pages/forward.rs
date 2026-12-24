//! The code of the how-to guide "Forward a changed message with DKIM2".

use std::error::Error;

use assaytrum::{
    BodyRevision, Dkim2Signer, Dkim2Signing, EarlierBody, EarlierLines, FieldForm, FieldRevision,
    Revision, RevisionError, Signer, Signing, SigningOptions, SigningOutcome, VerificationTime,
    drive_signing,
};

/// A message, in the parts that a milter gets.
pub struct Message {
    /// The header fields from the top down: each name, and the value after its colon.
    pub fields: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
}

/// The From field of each message that the list sends.
const FROM: &[u8] = b" News <news@lists.test>";

/// The text below each message.
const FOOTER: &[u8] = b"-- \r\nTo leave the list, write to <leave@lists.test>.\r\n";

/// Changes the From field, the Subject field and the body, and describes the changes.
pub fn edit(message: &mut Message) -> Revision {
    let mut revision = Revision::default();
    let mut authors = Vec::new();
    let mut subjects = Vec::new();
    for (name, value) in message.fields.iter_mut().rev() {
        if name.eq_ignore_ascii_case("From") {
            authors.push(std::mem::replace(value, FROM.into()));
        } else if name.eq_ignore_ascii_case("Subject") {
            subjects.push(value.clone());
            *value = [b" [news]", value.as_slice()].concat();
        }
    }
    if subjects.is_empty() {
        let subject = ("Subject".into(), b" [news]".into());
        message.fields.push(subject);
    }
    revision.header_fields = vec![
        FieldRevision::new("From".into(), authors),
        FieldRevision::new("Subject".into(), subjects),
    ];

    let body = &mut message.body;
    if !body.is_empty() && !body.ends_with(b"\r\n") {
        body.extend_from_slice(b"\r\n");
    }
    let mut last = 0;
    for pair in body.windows(2) {
        if pair == b"\r\n" {
            last += 1;
        }
    }
    let mut earlier_lines = Vec::new();
    if last > 0 {
        earlier_lines.push(EarlierLines::Unchanged { first: 1, last });
    }
    revision.body = Some(BodyRevision::Earlier(earlier_lines));
    body.extend_from_slice(FOOTER);
    revision
}

/// The message as one piece: the header section, the empty line and the body.
pub fn raw(message: &Message) -> Vec<u8> {
    let mut raw = Vec::new();
    for (name, value) in &message.fields {
        raw.extend_from_slice(name.as_bytes());
        raw.push(b':');
        raw.extend_from_slice(value);
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(&message.body);
    raw
}

/// Describes the changes from `original`, the message as it arrived, to `message`.
pub fn describe(original: &[u8], message: &Message) -> Result<Revision, RevisionError> {
    let form = FieldForm::default();
    Revision::between(original, &raw(message), EarlierBody::Lines, form)
}

/// The signature of `domain` for one SMTP transaction to the paths in `rcpt_to`.
pub fn outgoing(domain: &str, signer: Dkim2Signer, rcpt_to: Vec<Vec<u8>>) -> Dkim2Signing {
    let mut dkim2 = Dkim2Signing::new(domain.into(), vec![vec![signer]]);
    dkim2.mail_from = Some(format!("<news-bounces@{domain}>").into());
    dkim2.rcpt_to = rcpt_to;
    dkim2.flags.exploded = true;
    dkim2
}

/// Signs `message`, and puts the new fields at its top.
pub async fn sign(
    message: &mut Message,
    dkim2: Dkim2Signing,
    signer: &impl Signer,
    time: VerificationTime,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut options = SigningOptions::new(time);
    options.dkim2 = Some(dkim2);

    let mut signing = Signing::new(options)?;
    for (name, value) in &message.fields {
        signing.header_field(name.as_bytes(), value)?;
    }
    signing.end_of_header_fields()?;
    signing.body_chunk(&message.body)?;
    signing.end_of_message()?;
    drive_signing(&mut signing, signer, 4).await?;

    let added = match signing.take_results()?.dkim2 {
        Some(SigningOutcome::Written(added)) => added,
        Some(SigningOutcome::Stopped(error)) => return Err(error.into()),
        None => return Err("the options ask for no DKIM2 signature".into()),
    };
    let mut fields = Vec::new();
    for field in added {
        fields.push((field.name().into(), field.value().into()));
    }
    fields.append(&mut message.fields);
    message.fields = fields;
    Ok(())
}
