//! Verifying a DKIM signature with each key that passed its key checks (RFC 6376 §6.1.3,
//! REC-052, ADR 0025). When the body hash matched, each key verifies the signature over the
//! header hash or doesn't, and the signature passes if any key does. When it didn't match, no
//! key is tried, and each fails for the body hash.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use super::key_check::VerifyingKey;
use super::key_lookup::{Checked, KeyLookup};
use super::key_steps::Unverified;

/// Whether the computed body hash equals `bh=` (RFC 6376 §6.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyHash {
    /// They are equal.
    Matched,
    /// They differ.
    Mismatched,
}

/// What one key that passed its key checks gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The key verified the signature.
    Verified,
    /// The key didn't verify it, and why.
    Failed(Unverified),
}

/// What the signature gave, from the verdicts of its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureOutcome {
    /// A key verified the signature: the first that did, at `index` among the records, and
    /// whether any key that did has `t=y` (DKV-009, REC-052).
    Verified {
        /// The place of that record among the records of the answer.
        index: usize,
        /// A key that verified the signature has `t=y`.
        testing: bool,
    },
    /// No key verified it: the signature takes the reason of the first record that passed its
    /// key checks, at `index` among the records (ADR 0056).
    Failed {
        /// The place of that record among the records of the answer.
        index: usize,
        /// Why that key didn't verify the signature.
        why: Unverified,
    },
}

/// The verdict of each key that passed its key checks, and what the signature gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verification {
    /// Each record that passed, by its place among the records, with its verdict, in the order
    /// of the records.
    pub(crate) verdicts: Vec<(usize, Verdict)>,
    /// What the signature gave.
    pub(crate) outcome: SignatureOutcome,
}

/// Verifies `signature` with each key of `found` that passed its key checks, against `digest`,
/// the SHA-256 hash of the header hash input. `None` when no key passed, since the lookup then
/// gave the signature its reason.
pub(crate) fn verify_signature(
    found: &KeyLookup,
    body: BodyHash,
    digest: &[u8; 32],
    signature: &[u8],
) -> Option<Verification> {
    let KeyLookup::Records(records) = found else {
        return None;
    };
    let mut verdicts = Vec::new();
    let mut first_verified = None;
    let mut first_failure = None;
    let mut testing = false;
    for (index, answered) in records.iter().enumerate() {
        let Checked::Passed(record, key) = &answered.checked else {
            continue;
        };
        let verdict = match body {
            BodyHash::Mismatched => Verdict::Failed(Unverified::BodyHash),
            BodyHash::Matched if key.verifies(digest, signature) => Verdict::Verified,
            BodyHash::Matched => Verdict::Failed(Unverified::Signature),
        };
        match verdict {
            Verdict::Verified => {
                testing = testing || record.testing;
                if first_verified.is_none() {
                    first_verified = Some(index);
                }
            }
            Verdict::Failed(why) => {
                if first_failure.is_none() {
                    first_failure = Some((index, why));
                }
            }
        }
        verdicts.push((index, verdict));
    }
    let outcome = match (first_verified, first_failure) {
        (Some(index), _) => SignatureOutcome::Verified { index, testing },
        (None, Some((index, why))) => SignatureOutcome::Failed { index, why },
        (None, None) => return None,
    };
    Some(Verification { verdicts, outcome })
}

impl VerifyingKey {
    /// Whether this key verifies `signature` over `digest`, the SHA-256 hash of the header hash
    /// input: RSASSA-PKCS1-v1_5 for `rsa-sha256` (RFC 6376 §3.3.1), and Ed25519 with the digest
    /// as the message for `ed25519-sha256` (RFC 8463 §3).
    pub(crate) fn verifies(&self, digest: &[u8; 32], signature: &[u8]) -> bool {
        match self {
            VerifyingKey::Rsa(key, _) => key.verify_sha256(digest, signature),
            VerifyingKey::Ed25519(key) => key.verify(digest, signature),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BodyHash, SignatureOutcome, Verdict, Verification, verify_signature};
    use crate::crypto::ed25519::SecretKey;
    use crate::crypto::rsa::{self, KeyData};
    use crate::dkim::field::{Field, check_field};
    use crate::dkim::header_hash::tests::{RFC_8463_RSA_B, rfc_8463_digest};
    use crate::dkim::key_check::{RsaFacts, VerifyingKey};
    use crate::dkim::key_lookup::{Checked, KeyLookup, look_up_key};
    use crate::dkim::key_steps::Unverified;
    use crate::dkim::values::decode_values;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::tags::{Grammar, TagList};
    use crate::{Limits, base64};

    /// The tags of an `ed25519-sha256` signature that passes every field check.
    const ED25519: &str = "v=1; a=ed25519-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The secret keys of TEST 1 and TEST 2 of RFC 8032 §7.1, in base64. The first is the
    /// Ed25519 secret key of RFC 8463 Appendix A.1.
    const SECRETS: [&str; 2] = [
        "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=",
        "TM0Imyj/ltqdtsNG7BFOD1uKMZ81q6Yk2oz27U+4pvs=",
    ];

    /// The digest that the signatures of these tests sign.
    const DIGEST: [u8; 32] = [7; 32];

    /// The secret key of `SECRETS[which]`.
    fn secret(which: usize) -> SecretKey {
        let octets = base64::decode(SECRETS[which].as_bytes()).unwrap();
        SecretKey::from_bytes(&octets.try_into().unwrap())
    }

    /// The key record of the public key of `SECRETS[which]`, with `tags` before `p=`.
    fn record(which: usize, tags: &str) -> String {
        let mut encoded = Vec::new();
        base64::encode(&secret(which).public_key().to_bytes(), &mut encoded);
        let key = String::from_utf8(encoded).unwrap();
        format!("v=DKIM1; k=ed25519; {tags}p={key}")
    }

    /// The signature `ED25519`, checked.
    fn field() -> Field {
        let list = TagList::parse(ED25519.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(ED25519.as_bytes(), &list, Grammar::Dkim).unwrap();
        check_field(ED25519.as_bytes(), values).unwrap()
    }

    /// The key lookup of `ED25519` in an answer of the TXT records `texts`.
    fn lookup(texts: &[&str]) -> KeyLookup {
        let mut records = Vec::new();
        for text in texts {
            records.push(Record::Txt(vec![text.as_bytes().to_vec()]));
        }
        let answer = Answer::Records(records);
        look_up_key(&Lookup::Answer(&answer), &field(), &Limits::default())
    }

    /// What the signature of `SECRETS[1]` over `DIGEST` gives with the records `texts`.
    fn verify(texts: &[&str], body: BodyHash) -> Option<Verification> {
        let signature = secret(1).sign(&DIGEST);
        verify_signature(&lookup(texts), body, &DIGEST, &signature)
    }

    /// RFC 6376 §6.1.3, REC-052, ADR 0025: each key that passed its key checks verifies the
    /// signature or doesn't, and the signature passes if any does, in either order of the
    /// records. The records sort by their octets, so `p=` comes before `t=n; p=` (the verdict
    /// part of KEY-030; the lookup steps test its caution).
    #[test]
    fn key_030_a_selector_passes_if_any_key_verifies() {
        let (old, new) = (record(0, ""), record(1, "t=n; "));
        for texts in [[&old, &new], [&new, &old]] {
            let checked = verify(&[texts[0], texts[1]], BodyHash::Matched).unwrap();
            let failed = Verdict::Failed(Unverified::Signature);
            assert_eq!(checked.verdicts, [(0, failed), (1, Verdict::Verified)]);
            let outcome = SignatureOutcome::Verified {
                index: 1,
                testing: false,
            };
            assert_eq!(checked.outcome, outcome);
        }
    }

    /// REC-052, DKV-009: when several keys verify the signature, each gets `verified`, the
    /// first decides, and the signature counts as testing if any of them has `t=y`. A key with
    /// `t=y` that fails leaves the flag off (the verdict part of KEY-033).
    #[test]
    fn key_033_a_verifying_key_with_t_y_marks_the_signature_as_testing() {
        let checked = verify(&[&record(1, ""), &record(1, "t=y; ")], BodyHash::Matched).unwrap();
        let verified = [(0, Verdict::Verified), (1, Verdict::Verified)];
        assert_eq!(checked.verdicts, verified);
        let outcome = SignatureOutcome::Verified {
            index: 0,
            testing: true,
        };
        assert_eq!(checked.outcome, outcome);
        let testing_key_fails =
            verify(&[&record(1, ""), &record(0, "t=y; ")], BodyHash::Matched).unwrap();
        let outcome = SignatureOutcome::Verified {
            index: 0,
            testing: false,
        };
        assert_eq!(testing_key_fails.outcome, outcome);
    }

    /// RFC 6376 §6.1.3, ADR 0056: when no key verifies the signature, it takes the reason of
    /// the first record that passed its key checks. A record that failed them gets no verdict,
    /// and with none left the lookup already gave the reason (KEY-031).
    #[test]
    fn key_031_with_no_verifying_key_the_first_passed_record_decides() {
        let revoked = "v=DKIM1; k=ed25519; p=";
        let checked = verify(&[revoked, &record(0, "")], BodyHash::Matched).unwrap();
        let failed = Verdict::Failed(Unverified::Signature);
        assert_eq!(checked.verdicts, [(1, failed)]);
        let outcome = SignatureOutcome::Failed {
            index: 1,
            why: Unverified::Signature,
        };
        assert_eq!(checked.outcome, outcome);
        assert_eq!(verify(&[revoked], BodyHash::Matched), None);
    }

    /// RFC 6376 §6.1.3 step 3, DKV-001: a body hash that didn't match fails every key for the
    /// body hash, and no signature is checked, so the key that would verify fails too (VER-018).
    #[test]
    fn ver_018_a_body_hash_mismatch_fails_every_key() {
        let checked = verify(&[&record(0, ""), &record(1, "")], BodyHash::Mismatched).unwrap();
        let failed = Verdict::Failed(Unverified::BodyHash);
        assert_eq!(checked.verdicts, [(0, failed), (1, failed)]);
        let outcome = SignatureOutcome::Failed {
            index: 0,
            why: Unverified::BodyHash,
        };
        assert_eq!(checked.outcome, outcome);
    }

    /// RFC 8463 §3: an Ed25519 key verifies a signature of the digest itself, and no signature
    /// of another digest (KEY-026).
    #[test]
    fn key_026_an_ed25519_key_verifies_a_signature_of_the_digest() {
        let found = lookup(&[&record(0, "")]);
        let KeyLookup::Records(records) = &found else {
            panic!("{found:?}");
        };
        let Checked::Passed(_, key) = &records[0].checked else {
            panic!("{records:?}");
        };
        let signature = secret(0).sign(&DIGEST);
        assert!(key.verifies(&DIGEST, &signature));
        assert!(!key.verifies(&[8; 32], &signature));
        assert!(!key.verifies(&DIGEST, &signature[1..]));
    }

    /// RFC 6376 §3.3.1, RFC 8463 Appendix A: `VerifyingKey::verifies` hands an RSA key to
    /// RSASSA-PKCS1-v1_5, so the key verifies the signature of A.3 over the SHA-256 hash of its
    /// header hash input, and not over another. The header hash tests check that signature
    /// itself (KEY-048).
    #[test]
    fn key_048_an_rsa_key_verifies_the_signature_of_rfc_8463() {
        let der = base64::decode(rsa::tests::RFC_8463.as_bytes()).unwrap();
        let data = KeyData::decode(&der).unwrap();
        let facts = RsaFacts {
            form: data.form(),
            bits: data.modulus_bits(),
        };
        let key = VerifyingKey::Rsa(rsa::PublicKey::new(&data).unwrap(), facts);
        let signature = base64::decode(RFC_8463_RSA_B.as_bytes()).unwrap();
        assert!(key.verifies(&rfc_8463_digest(1), &signature));
        assert!(!key.verifies(&rfc_8463_digest(0), &signature));
    }
}
