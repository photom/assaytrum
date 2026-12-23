//! The hashes that DKIM and DKIM2 compute: SHA-256 for both (RFC 6376 §3.3, draft-12 §3.1),
//! and SHA-512 for DKIM2 (draft-12 §3.1, DK2-009). The protocol contexts feed a hash state the
//! bytes they hash in order, in as many calls as they like, and take the digest at the end.
//! SHA-384 has one use, the hash that `nistp384-sha384` signs (draft-12 §3.4).

pub(crate) mod ed25519;
#[cfg(feature = "unstable-dkim2")]
pub(crate) mod mldsa;
#[cfg(feature = "unstable-dkim2")]
pub(crate) mod nistp384;
pub(crate) mod rsa;

use sha2::{Digest as _, Sha256};
#[cfg(feature = "unstable-dkim2")]
use sha2::{Sha384, Sha512};

/// A hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashAlgorithm {
    /// SHA-256 (FIPS 180-4), the hash of `rsa-sha256` and `ed25519-sha256` (RFC 6376 §3.3,
    /// RFC 8463 §3) and DKIM2's `sha256` (draft-12 §3.1).
    Sha256,
    /// SHA-512 (FIPS 180-4), DKIM2's `sha512` (draft-12 §3.1).
    #[cfg(feature = "unstable-dkim2")]
    Sha512,
}

/// A hash in progress.
#[derive(Debug, Clone)]
pub(crate) enum HashState {
    /// SHA-256.
    Sha256(Sha256),
    /// SHA-512.
    #[cfg(feature = "unstable-dkim2")]
    Sha512(Sha512),
}

/// The digest of a finished hash, as long as its algorithm gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Digest {
    /// 32 octets of SHA-256.
    Sha256([u8; 32]),
    /// 64 octets of SHA-512.
    #[cfg(feature = "unstable-dkim2")]
    Sha512([u8; 64]),
}

impl HashState {
    /// Starts a hash of no bytes.
    pub(crate) fn new(algorithm: HashAlgorithm) -> Self {
        match algorithm {
            HashAlgorithm::Sha256 => Self::Sha256(Sha256::new()),
            #[cfg(feature = "unstable-dkim2")]
            HashAlgorithm::Sha512 => Self::Sha512(Sha512::new()),
        }
    }

    /// Adds `bytes` to the hashed bytes.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(state) => state.update(bytes),
            #[cfg(feature = "unstable-dkim2")]
            Self::Sha512(state) => state.update(bytes),
        }
    }

    /// The digest of every byte added.
    pub(crate) fn finish(self) -> Digest {
        match self {
            Self::Sha256(state) => Digest::Sha256(state.finalize().into()),
            #[cfg(feature = "unstable-dkim2")]
            Self::Sha512(state) => Digest::Sha512(state.finalize().into()),
        }
    }
}

impl Digest {
    /// The octets of the digest.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(bytes) => bytes,
            #[cfg(feature = "unstable-dkim2")]
            Self::Sha512(bytes) => bytes,
        }
    }
}

/// The SHA-256 digest of `bytes` (FIPS 180-4), which `rsa-sha256` and `ed25519-sha256` sign in
/// DKIM and in DKIM2 (RFC 6376 §3.7, RFC 8463 §3, draft-12 §3.2, §3.3).
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The SHA-384 digest of `bytes` (FIPS 180-4), which `nistp384-sha384` signs (draft-12 §3.4).
#[cfg(feature = "unstable-dkim2")]
pub(crate) fn sha384(bytes: &[u8]) -> [u8; 48] {
    Sha384::digest(bytes).into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Digest, HashAlgorithm, HashState};
    use crate::base64;
    use std::process::Command;

    /// The environment variable that marks a process that [`alone`] starts.
    const ALONE: &str = "ASSAYTRUM_TEST_ALONE";

    /// Whether the test `name` runs alone in this process. If it doesn't, this runs it in a
    /// process of its own and checks that it passes there.
    ///
    /// A test that limits the stack of a thread needs this: glibc can give a new thread the
    /// stack of one that has ended, which can be larger than the new thread asks for.
    pub(crate) fn alone(name: &str) -> bool {
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let mut test = Command::new(std::env::current_exe().unwrap());
        test.args([name, "--exact"]).env(ALONE, "1");
        let output = test.output().unwrap();
        let shown = String::from_utf8_lossy(&output.stdout);
        // A process that ran no test ends with success too.
        assert!(
            output.status.success() && shown.contains("1 passed"),
            "{name}: {}\n{shown}{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
        false
    }

    /// The digest of `chunks` hashed in order.
    fn hash(algorithm: HashAlgorithm, chunks: &[&[u8]]) -> Digest {
        let mut state = HashState::new(algorithm);
        for chunk in chunks {
            state.update(chunk);
        }
        state.finish()
    }

    /// Checks that `bytes`, hashed whole, split at each point and one octet at a time, give the
    /// digest that `expected` writes in base64, as in a `bh=` tag.
    fn check(algorithm: HashAlgorithm, bytes: &[u8], expected: &str) {
        let expected = base64::decode(expected.as_bytes()).unwrap();
        assert_eq!(hash(algorithm, &[bytes]).as_bytes(), expected);
        for at in 0..=bytes.len() {
            let (head, tail) = bytes.split_at(at);
            assert_eq!(hash(algorithm, &[head, tail]).as_bytes(), expected);
        }
        let mut state = HashState::new(algorithm);
        for octet in bytes.chunks(1) {
            state.update(octet);
        }
        assert_eq!(state.finish().as_bytes(), expected);
    }

    /// Canonical bodies and the base64 of their SHA-256 hashes, as the scenarios give them.
    const SHA_256: [(&[u8], &str); 8] = [
        (b"\r\n", "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY="),
        (b"A\r\n", "Jv/ViGJTkGo2p+oPbiYFb8NkcmJstIlLyxAKNNxp0ds="),
        (
            b" C \r\nD \t E\r\n",
            "NOeivbQlDH9TmNKJUw7D53wZfsk8YMZ/hTuVVwTgi8s=",
        ),
        (
            b"A\r\n \r\n",
            "adXGnu3YW3C6mKacx6CE6hT93Qd9XD8aPqMt5llEnh8=",
        ),
        (b"", "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="),
        (
            b" C\r\nD E\r\n",
            "unak6JHq0wL+Q1HP7dW1tjBx9FLA6DffoZ0qrLwbbpo=",
        ),
        (b" C\r\nD", "lXbMuizzz61KKfSrf4wavTUrzVz/yI6aAWKyhRpIQiM="),
        (
            b"A\r\nB\r\n",
            "ezWbUow9BnIDjUkzjpmIcGNQYA7F9lFM7Vd4TVv6a9o=",
        ),
    ];

    /// The SHA-256 hashes of the canonical bodies of DKIM (RFC 6376 §3.4.3, §3.4.4, §3.7), of
    /// the first octets that `l=` leaves (§3.5), of a body cut short after signing, and of
    /// DKIM2's body (draft-12 §3.1, §6.1), which is the `simple` body. Of CAN-120 to CAN-122
    /// this checks the hashes only: the count of unsigned octets, the comparison with `bh=`
    /// and the trace come with DKIM verification.
    #[test]
    fn can_001_002_004_006_020_021_026_040_041_120_to_122_the_sha_256_of_canonical_bodies() {
        for (body, expected) in SHA_256 {
            check(HashAlgorithm::Sha256, body, expected);
        }
    }

    /// The DKIM2 body hash with `sha512` (draft-12 §3.1, §6.1).
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn can_042_the_dkim2_body_hash_with_sha_512() {
        let expected = concat!(
            "GzAqLx5iSl+1rZTdxOX4v9dNJvo3US0OX6zjA9jEDu4ND/o2SfXaQ/Q5kU0SgWbLbEd0p8qjsXTXU1RR62l7XQ",
            "==",
        );
        check(HashAlgorithm::Sha512, b"\r\n", expected);
    }
}
