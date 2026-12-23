# Sign with a key in a key service

Use this guide when your private key stays in a key service or a hardware security module. Your program sends the service what to sign, and gets a signature back. assaytrum makes the data and the header field, and asks a `Signer` that you write for the signature.

The code compiles as it is. Its trait `KeyService` stands for the client of your service, so replace it with calls to the client that you use.

## Contents

- [State the public key](#state-the-public-key)
- [Implement the signer](#implement-the-signer)
- [Sign a message](#sign-a-message)
- [Handle a failure](#handle-a-failure)
- [Related](#related)

## State the public key

Get the public key from the service when your program starts, and make a `SignerStatement` with it. The form of the key depends on the algorithm, and so does what the service has to do:

| Algorithm | Public key | What the service does |
|---|---|---|
| `Algorithm::RsaSha256` | An RSAPublicKey or a SubjectPublicKeyInfo, in DER | It signs with RSASSA-PKCS1-v1_5. The data is a SHA-256 hash already, so the service must not hash it again |
| `Algorithm::Ed25519Sha256` | The 32 octets of the key | It signs the data as a message with Ed25519, not with Ed25519ph (RFC 8463 §3) |
| `Algorithm::Nistp384Sha384`, with the feature `unstable-dkim2` | The 97 octets of the key: 0x04, then x and y of 48 octets each | It signs with ECDSA on the curve P-384. The data is a SHA-384 hash already, so the service must not hash it again. The signature is r and then s, each a big-endian number of 48 octets |
| `Algorithm::Mldsa44`, with the feature `unstable-dkim2` | The 1,312 octets of the key | It signs the data as a message with ML-DSA-44 and the context string `DKIM2` |

Some devices take a DigestInfo for RSASSA-PKCS1-v1_5, where the hash comes after 19 fixed octets. Note 1 of RFC 8017 §9.2 gives these octets for SHA-256.

For a P-384 key, a service may use the DER forms of RFC 5480, which you have to convert:

- A public key comes in a SubjectPublicKeyInfo. Take its last 97 octets, after you check that the first of them is 0x04 (RFC 5480 §2.2).
- A signature comes as an ECDSA-Sig-Value, which holds r and s as INTEGERs (RFC 5480 Appendix A). Drop the zero octet that DER puts before a number whose first bit is set, and fill up a shorter number with zeros in front until it has 48 octets.

```rust
use std::error::Error;
use std::io;
use std::time::{Duration, Instant};

use assaytrum::{
    Algorithm, DkimSigning, Signature, Signer, SignerFailure, SignerStatement, Signing,
    SigningOptions, SigningOutcome, SigningRequest, VerificationTime, drive_signing,
};

/// Stands for the client of your key service.
pub trait KeyService: Send + Sync {
    /// Signs `data` with the key that the service calls `key`, and gives up after `limit` at the
    /// latest.
    fn sign(
        &self,
        key: &str,
        algorithm: Algorithm,
        data: Vec<u8>,
        limit: Duration,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}

/// A key that the service holds.
pub struct ServiceKey {
    /// The name that the service gives the key.
    pub name: String,
    /// The algorithm and the public key.
    pub statement: SignerStatement,
}
```

## Implement the signer

A request holds the statement of its key, so one signer can serve several keys:

```rust
/// Signs the requests of one signing with the keys of a service.
pub struct ServiceSigner<'s, S> {
    /// The service.
    pub service: &'s S,
    /// The keys that the service holds.
    pub keys: &'s [ServiceKey],
    /// The time after which the signer sends no more requests.
    pub deadline: Instant,
}

impl<S> ServiceSigner<'_, S> {
    /// The service's name for the key of `statement`.
    fn name(&self, statement: &SignerStatement) -> Option<&str> {
        for key in self.keys {
            if key.statement == *statement {
                return Some(&key.name);
            }
        }
        None
    }
}

impl<S: KeyService> Signer for ServiceSigner<'_, S> {
    async fn sign(&self, request: SigningRequest) -> Result<Signature, SignerFailure> {
        let Some(name) = self.name(&request.statement) else {
            return Err(SignerFailure::new("no such key".into()));
        };
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(SignerFailure::new("no time left to sign".into()));
        }
        let algorithm = request.statement.algorithm;
        match self.service.sign(name, algorithm, request.data, left).await {
            Ok(bytes) => Ok(Signature::new(bytes)),
            Err(error) => Err(SignerFailure::new(format!("{name}: {error}"))),
        }
    }
}
```

assaytrum reads no clock, so the signer needs a deadline of its own. If you sign while the SMTP client waits for your reply to the message, stay well below the 10 minutes that RFC 5321 §4.5.3.2.6 gives the client.

## Sign a message

This function signs as `void.test` with the selector `mail-2027`. Await it in your async runtime:

```rust
/// Signs `message` for `void.test` with the key of `statement`, and gives it with the
/// DKIM-Signature field at its top.
pub async fn sign_message(
    message: &[u8],
    statement: SignerStatement,
    signer: &impl Signer,
    time: VerificationTime,
) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let mut signature = DkimSigning::new("void.test".into(), b"mail-2027".into(), statement);
    signature.verify = true;
    let mut options = SigningOptions::new(time);
    options.dkim = vec![signature];

    let mut signing = Signing::new(options)?;
    signing.whole_message(message)?;
    drive_signing(&mut signing, signer, 4).await?;

    let fields = match signing.take_results()?.dkim {
        Some(SigningOutcome::Written(fields)) => fields,
        Some(SigningOutcome::Stopped(error)) => return Err(error.into()),
        None => return Err("the options ask for no DKIM signature".into()),
    };
    let mut signed = Vec::new();
    for field in fields {
        signed.extend_from_slice(field.name().as_bytes());
        signed.push(b':');
        signed.extend_from_slice(field.value());
        signed.extend_from_slice(b"\r\n");
    }
    signed.extend_from_slice(message);
    Ok(signed)
}
```

With `verify`, assaytrum checks the signature with the public key of the statement before it writes the field. This finds a service that signs with another key, for example after a key change. Without `verify`, assaytrum checks only the size.

`drive_signing` waits for up to 4 signatures at a time here. A message needs several when `options.dkim` has several entries, such as one for RSA and one for Ed25519.

DKIM2 signing uses the same signer. Each `Dkim2Signer` in its options takes a `SignerStatement` too.

## Handle a failure

When a signature is missing or wrong, signing stops with a `SignatureError` and writes no DKIM-Signature field:

| Error | Cause |
|---|---|
| `SignatureError::SignerFailed` | Your signer gave a `SignerFailure`. The error holds its description, and the trace doesn't. Write it to your log, and keep credentials out of it |
| `SignatureError::WrongSize` | The signature doesn't have the size that the key gives, for example because the service encoded it in base64, or in DER for a P-384 key |
| `SignatureError::NotVerified` | The service used another key, or hashed the data again |

Your program then decides about the message. It can send the message without a signature, or keep it and sign it later with a new `Signing`.

## Related

- [Sign a message and check it](../tutorials/sign-and-check-a-message.md), the tutorial, which signs with a key in memory
- [`Signer`](https://photom.github.io/assaytrum/api/assaytrum/trait.Signer.html), [`SigningRequest`](https://photom.github.io/assaytrum/api/assaytrum/struct.SigningRequest.html), [`drive_signing`](https://photom.github.io/assaytrum/api/assaytrum/fn.drive_signing.html) and [`SignatureError`](https://photom.github.io/assaytrum/api/assaytrum/enum.SignatureError.html) in the API reference
- [Requirements: Signers](../reference/requirements.md#signers)
