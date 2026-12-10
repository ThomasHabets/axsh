//! Experimental ML-DSA-44-ES256 from draft-ietf-jose-pq-composite-sigs-07.

use std::ptr::{NonNull, null, null_mut};

use anyhow::{Context, Result, ensure};
use aws_lc_rs::{
    rand::{SystemRandom, generate},
    signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        ML_DSA_44_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
    },
};
use aws_lc_sys as ffi;

use crate::{
    identity::{PUBLIC_LEN, SIGNATURE_LEN},
    sha256_bytes,
};

const LABEL: &[u8] = b"COMPSIG-MLDSA44-ECDSA-P256-SHA256";
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
pub(crate) const KEY_TAG: u8 = 4;
pub(crate) const KEY_KIND: &str = "axsh-mldsa44-es256-draft07";
pub(crate) const PUBLIC_KEY_LEN: usize = PUBLIC_LEN + 65;
pub(crate) const SIGNATURE_LENGTHS: std::ops::RangeInclusive<usize> =
    SIGNATURE_LEN + 8..=SIGNATURE_LEN + 72;

pub(crate) struct SoftwareKey {
    seed: [u8; 32],
    p256_pkcs8: Vec<u8>,
    p256: EcdsaKeyPair,
}

impl SoftwareKey {
    pub(crate) fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let seed = generate::<[u8; 32]>(&rng)?.expose();
        let p256 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)?;
        Self::from_parts(seed, p256.as_ref())
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (seed, p256) = bytes
            .split_first_chunk::<32>()
            .context("truncated composite private key")?;
        Self::from_parts(*seed, p256)
    }

    fn from_parts(seed: [u8; 32], p256_pkcs8: &[u8]) -> Result<Self> {
        let p256 = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_pkcs8)?;
        Ok(Self {
            seed,
            p256_pkcs8: p256_pkcs8.to_vec(),
            p256,
        })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        [self.seed.as_slice(), &self.p256_pkcs8].concat()
    }

    pub(crate) fn public_key(&self) -> Result<Vec<u8>> {
        let pq = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &self.seed)?;
        Ok([pq.public_key().as_ref(), self.p256.public_key().as_ref()].concat())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let representative = representative(message);
        let pq_key = MlDsaKey::new(&self.seed, true)?;
        let mut proof = vec![0; SIGNATURE_LEN];
        pq_key.sign(&representative, &mut proof)?;
        let classical = self.p256.sign(&SystemRandom::new(), &representative)?;
        proof.extend_from_slice(classical.as_ref());
        Ok(proof)
    }
}

pub(crate) fn verify(key: &[u8], message: &[u8], proof: &[u8]) -> Result<()> {
    ensure!(
        key.len() == PUBLIC_KEY_LEN && key[PUBLIC_LEN] == 4,
        "invalid composite public key"
    );
    ensure!(
        SIGNATURE_LENGTHS.contains(&proof.len()),
        "invalid composite signature length"
    );
    let (pq_key, p256_key) = key.split_at(PUBLIC_LEN);
    let (pq_signature, p256_signature) = proof.split_at(SIGNATURE_LEN);
    let representative = representative(message);
    MlDsaKey::new(pq_key, false)?.verify(&representative, pq_signature)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, p256_key)
        .verify(&representative, p256_signature)?;
    Ok(())
}

fn representative(message: &[u8]) -> Vec<u8> {
    [PREFIX, LABEL, &[0], &sha256_bytes(message)].concat()
}

// The safe AWS-LC API currently exposes only the empty ML-DSA context.
// Keep the contextual FFI local and own both C objects with RAII.
struct MlDsaKey(NonNull<ffi::EVP_PKEY>);
struct DigestContext(NonNull<ffi::EVP_MD_CTX>);

impl Drop for MlDsaKey {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the sole reference returned by the constructor.
        unsafe { ffi::EVP_PKEY_free(self.0.as_ptr()) };
    }
}

impl Drop for DigestContext {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the context, including the PKEY context set by init.
        unsafe { ffi::EVP_MD_CTX_free(self.0.as_ptr()) };
    }
}

impl MlDsaKey {
    fn new(bytes: &[u8], private: bool) -> Result<Self> {
        let constructor = if private {
            ffi::EVP_PKEY_pqdsa_new_raw_private_key
        } else {
            ffi::EVP_PKEY_pqdsa_new_raw_public_key
        };
        // SAFETY: The input slice is live for the call. AWS-LC copies the key.
        NonNull::new(unsafe { constructor(ffi::NID_MLDSA44, bytes.as_ptr(), bytes.len()) })
            .map(Self)
            .context("invalid ML-DSA-44 component key")
    }

    fn context(&self, sign: bool) -> Result<DigestContext> {
        // SAFETY: Allocation takes no arguments. The wrapper frees the result.
        let context = DigestContext(
            NonNull::new(unsafe { ffi::EVP_MD_CTX_new() })
                .context("could not allocate ML-DSA context")?,
        );
        let mut pkey_context = null_mut();
        let init = if sign {
            ffi::EVP_DigestSignInit
        } else {
            ffi::EVP_DigestVerifyInit
        };
        // SAFETY: Both owned objects are live and pkey_context is a writable out pointer.
        // Pure ML-DSA takes no external digest or engine.
        let initialized = unsafe {
            init(
                context.0.as_ptr(),
                &raw mut pkey_context,
                null(),
                null_mut(),
                self.0.as_ptr(),
            )
        };
        ensure!(
            initialized == 1 && !pkey_context.is_null(),
            "could not initialize ML-DSA context"
        );
        // SAFETY: Successful init installed a live PKEY context. The label is static.
        let configured = unsafe {
            ffi::EVP_PKEY_CTX_set1_signature_context_string(
                pkey_context,
                LABEL.as_ptr(),
                LABEL.len(),
            )
        };
        ensure!(configured == 1, "could not set ML-DSA signature context");
        Ok(context)
    }

    fn sign(&self, message: &[u8], output: &mut [u8]) -> Result<()> {
        let context = self.context(true)?;
        let mut length = output.len();
        // SAFETY: The initialized context and both buffers are live, and length
        // gives AWS-LC the output capacity.
        let signed = unsafe {
            ffi::EVP_DigestSign(
                context.0.as_ptr(),
                output.as_mut_ptr(),
                &raw mut length,
                message.as_ptr(),
                message.len(),
            )
        };
        ensure!(
            signed == 1 && length == SIGNATURE_LEN,
            "ML-DSA component signing failed"
        );
        Ok(())
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let context = self.context(false)?;
        // SAFETY: The initialized context and the exact-length input slices are live.
        let verified = unsafe {
            ffi::EVP_DigestVerify(
                context.0.as_ptr(),
                signature.as_ptr(),
                signature.len(),
                message.as_ptr(),
                message.len(),
            )
        };
        ensure!(
            verified == 1,
            "ML-DSA component signature verification failed"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_published_cose_vector() -> Result<()> {
        fn hex(data: &str) -> Vec<u8> {
            let compact: String = data.split_whitespace().collect();
            (0..compact.len())
                .step_by(2)
                .map(|start| u8::from_str_radix(&compact[start..start + 2], 16).unwrap())
                .collect()
        }
        let (_, vector) = include_str!("../tests/vectors/mldsa44-es256-draft07.txt")
            .split_once('\n')
            .unwrap();
        let (key, signature) = vector.split_once("\n\n").unwrap();
        let key = hex(key);
        let signature = hex(signature);
        // ["Signature1", bstr({1: -54, 4: kid}), bstr(""), bstr(payload)]
        let message = [
            hex("846a5369676e6174757265314ea2013835044808e7acdb81ec1e3e40581d"),
            b"hello post quantum signatures".to_vec(),
        ]
        .concat();
        verify(&key, &message, &signature)?;
        for byte in [0, signature.len() - 1] {
            let mut altered = signature.clone();
            altered[byte] ^= 1;
            assert!(verify(&key, &message, &altered).is_err());
        }
        Ok(())
    }
}
