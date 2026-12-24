# Forward a changed message with DKIM2

Use this guide when your system receives a message, changes it and sends it on, for example as a mailing list that adds a footer. With DKIM2, a receiver can undo your changes and verify the signatures from before them. For that, you describe the changes and sign the message again.

DKIM2 is an IETF draft, [draft-ietf-dkim-dkim2-spec-12](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-12). The section numbers on this page are those of the draft. The API needs the feature `unstable-dkim2` and can change in any release.

In the examples, `void.test` sent a message to `news@lists.test`, and the list sends it to its subscribers.

## Contents

- [Check the message as it arrived](#check-the-message-as-it-arrived)
- [Describe your changes](#describe-your-changes)
- [Choose the domain and the envelope](#choose-the-domain-and-the-envelope)
- [Sign the message](#sign-the-message)
- [Sign outgoing mail at a gateway](#sign-outgoing-mail-at-a-gateway)
- [Handle an error](#handle-an-error)
- [Related](#related)

## Check the message as it arrived

Before you change the message, run a `Check` with `Kind::Dkim2` and the MAIL FROM and RCPT TO that it arrived with. [Answer DNS questions with your DNS client](answer-dns-questions.md) shows how the check gets the keys. Don't skip this step: signing asks no DNS question, so it doesn't verify the earlier signatures.

The state of the result tells you how to go on:

| State | What to do |
|---|---|
| `Pass` | Change the message and sign it |
| `None` | The message has no DKIM2 fields. Change it and sign it in the same way, but with `flags.exploded` false, because yours is the first signature (§12.5) |
| `Localpass` | This isn't a pass. A system before you replaced the body and says that nobody can rebuild the earlier one, so the author of the From field may never have seen this text. Refuse the message unless you trust the `domain` of every entry in `null_recipes`. Compare its `lookup` form with the domains you trust, without regard to case. Even then, sign it and send it on only if you have an arrangement with the next system (§12, §13.1) |
| `Fail`, `Permerror` | Don't sign the message (§12). Don't send it to another system either, unless you have an arrangement with that system (§13.1) |
| `Temperror` | The check couldn't get a DNS record. Answer the sender with a 4xx code (§13.2), or run the check again later |

## Describe your changes

Your code makes the changes, so describe them there. A `Revision` holds what a receiver needs to get the earlier version back:

- For each field name that you changed, all its earlier values, from the bottom of the header section up. A field that you added has none. Leave out names that DKIM2 doesn't sign, such as Received.
- For the body, the earlier lines from first to last. `EarlierLines::Unchanged` gives the numbers of lines that you kept, counted from 1 in the new body. `EarlierLines::Replaced` gives the text of lines that you removed or changed.

This function puts the address of the list in the From field, and adds a prefix to the Subject field and a footer to the body:

```rust
use std::error::Error;

use assaytrum::{
    BodyRevision, Dkim2Signer, Dkim2Signing, EarlierLines, FieldRevision, Revision, Signer,
    Signing, SigningOptions, SigningOutcome, VerificationTime, drive_signing,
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
```

A mail program shows the From address, so with the address of the list a reader doesn't take the footer for the author's words. DKIM2 requires the new address when you change the body of another domain's message (§11.2). Replies go to the list too. If they should go to the author, put the earlier From value in a Reply-To field and describe that change as well.

The footer suits a body of plain text. In a multipart or base64 body, it has to go into a part of its own, or into the encoded text.

If you can't give the earlier body, use `BodyRevision::NullRecipe`. A check then gives `Localpass` instead of `Pass` and names your domain, and a receiver that doesn't trust you with the whole body refuses the message (§13.1). Agree on it with your receivers first. Another system may refuse the message even then, when one of your receivers forwards it (§20).

## Choose the domain and the envelope

The signature records the MAIL FROM and RCPT TO of your SMTP transaction. If you send the message in several transactions, sign a copy for each.

- `mail_from`: its domain is the one that the message arrived for, `lists.test`, or a subdomain of it.
- `domain`: the domain of `mail_from`, or a parent of it. If you changed the From field or the body, as `edit` does, or yours is the first signature, it also has to be the From domain or a parent of it (§11.2, §12.4). A subdomain of the From domain is allowed too, unless the Domain Policy Record of the From domain has the `strict` flag. Signing doesn't look that record up (§3.9).
- `rcpt_to`: each RCPT TO of the transaction. Everyone who gets this copy can read the addresses, so sign a copy for each subscriber when the subscribers shouldn't see each other.
- `flags.exploded`: true when you send the message to more than one address, also in several transactions (§12.5).

```rust
/// The signature of `domain` for one SMTP transaction to the paths in `rcpt_to`.
pub fn outgoing(domain: &str, signer: Dkim2Signer, rcpt_to: Vec<Vec<u8>>) -> Dkim2Signing {
    let mut dkim2 = Dkim2Signing::new(domain.into(), vec![vec![signer]]);
    dkim2.mail_from = Some(format!("<news-bounces@{domain}>").into());
    dkim2.rcpt_to = rcpt_to;
    dkim2.flags.exploded = true;
    dkim2
}
```

Then set `revision` to the value that `edit` gave.

If you send from another domain, such as `mail.test`, sign the message twice. The first signature is for `lists.test`. It has the revision and `next_domain` with the value `mail.test`, and no `mail_from` and `rcpt_to`. The second one is for `mail.test`, with an envelope and no revision. You need a private key for each domain (§12.3).

## Sign the message

Sign after your last change. A later change of the body or of a signed field breaks the hashes that you signed.

```rust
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
```

Pass the current time as `time`. The `signer` can be a `MemorySigner`, or one that [signs with a key in a key service](sign-with-a-key-service.md).

The code expects header values with the space after the colon, and with CRLF in folded lines. If your milter library gives them in another form, set `options.field_form` to that form, and change `FROM` and ` [news]` to match.

## Sign outgoing mail at a gateway

A gateway that changes your own outgoing mail, for example to add a disclaimer, doesn't need a `Revision`. Make all its changes first, and then add the first signature (`i=1`), with a key for the From domain (§12.4) and `flags.exploded` false. A receiver then checks the message with the disclaimer as the original one.

This works only when no system in front of the gateway signs with DKIM2. If one does, move the signing to the gateway.

Don't sign first and let the gateway record its change with a null body recipe. Receivers that don't know the system that changed the message may refuse it, also when someone forwards it further (§20).

## Handle an error

When DKIM2 signing stops, this code adds no field and gives a `SignatureError`:

| Error | Cause |
|---|---|
| `Dkim2FieldsInvalid` | The DKIM2 fields of the message break a rule. The check gave `Permerror` |
| `RevisionMismatch` | The message didn't have the hashes that its last signer signed, so the check gave `Fail`. Or the revision leaves out a change |
| `CustodyBroken` | The domain of `mail_from` isn't the one that the message arrived for, or a subdomain of it. After a signature with `next_domain`, `domain` isn't the one that it names |
| `FromNotAuthentic` | You changed the From field, or the message had no DKIM2 signature, and `domain` doesn't match the From domain |
| `FromUnchanged` | You changed the body and kept the From field, and `domain` doesn't match the From domain. Change the From field too, or sign with a domain that matches it. A null body recipe is the last choice, because receivers that don't know your domain may refuse `Localpass` |
| `ExplodedFirstSignature` | `flags.exploded` is true for a message that had no DKIM2 signature |
| `Limit` | A new field goes over one of the `Limits`, for example because the revision replaces a long body |

[Sign with a key in a key service](sign-with-a-key-service.md#handle-a-failure) lists the errors that come from the signer.

## Related

- [Sign a message and check it](../tutorials/sign-and-check-a-message.md), the tutorial
- [`Dkim2Signing`](https://photom.github.io/assaytrum/api/assaytrum/struct.Dkim2Signing.html), [`Revision`](https://photom.github.io/assaytrum/api/assaytrum/struct.Revision.html) and [`Dkim2State`](https://photom.github.io/assaytrum/api/assaytrum/enum.Dkim2State.html) in the API reference
- [DKIM2: Signing](../reference/design/dkim2.md#signing)
