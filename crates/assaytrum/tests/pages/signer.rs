//! The code of the how-to guide "Sign with a key in a key service".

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
