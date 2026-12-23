//! Signs a message with DKIM and writes it to the file `message.eml`.

use std::error::Error;

use assaytrum::{
    DkimSigning, MemorySigner, Signing, SigningOptions, SigningOutcome, VerificationTime,
};

/// The example key of RFC 8463 Appendix A.1. Everyone knows it, so sign no real mail with it.
const KEY: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// The message to sign.
const MESSAGE: &str = "From: Alice <alice@void.test>\r\n\
                       To: Bob <bob@next.test>\r\n\
                       Subject: Lunch\r\n\
                       \r\n\
                       See you at noon.\r\n";

/// Signs the message, and gives it with the DKIM-Signature field at the top.
pub fn sign() -> Result<String, Box<dyn Error>> {
    let mut signer = MemorySigner::new();
    let key = signer.add_ed25519_key(&KEY)?;

    let time = VerificationTime::from_unix_seconds(1_800_000_000)?;
    let mut options = SigningOptions::new(time);
    options.dkim = vec![DkimSigning::new("void.test".into(), b"lunch".into(), key)];

    let mut signing = Signing::new(options)?;
    signing.whole_message(MESSAGE.as_bytes())?;
    for request in signing.take_requests() {
        let signature = signer.sign_now(&request, None);
        signing.answer(request.id, signature)?;
    }

    let mut signed = String::new();
    match signing.take_results()?.dkim {
        Some(SigningOutcome::Written(fields)) => {
            for field in fields {
                let value = str::from_utf8(field.value())?;
                signed.push_str(&format!("{}:{value}\r\n", field.name()));
            }
        }
        Some(SigningOutcome::Stopped(error)) => return Err(error.into()),
        None => return Err("the options ask for no DKIM signature".into()),
    }
    signed.push_str(MESSAGE);
    Ok(signed)
}

fn main() -> Result<(), Box<dyn Error>> {
    let signed = sign()?;
    print!("{signed}");
    std::fs::write("message.eml", signed)?;
    Ok(())
}
