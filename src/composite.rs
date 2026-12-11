//! Experimental composite signatures from draft-ietf-jose-pq-composite-sigs-07.

use std::ptr::{NonNull, null, null_mut};

use anyhow::{Context, Result, ensure};
use aws_lc_rs::{
    digest,
    rand::{SystemRandom, generate},
    signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, PqdsaKeyPair},
};
use aws_lc_sys as ffi;

use crate::Algorithm;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

#[derive(Clone, Copy)]
pub(crate) struct Suite {
    pq: Algorithm,
    classical: Algorithm,
    label: &'static [u8],
    prehash: &'static digest::Algorithm,
}

impl Suite {
    pub(crate) fn from_algorithm(algorithm: Algorithm) -> Option<Self> {
        let (pq, classical, label, prehash): (_, _, &[u8], _) = match algorithm {
            Algorithm::Mldsa44Es256 => (
                Algorithm::Mldsa44,
                Algorithm::Es256,
                b"COMPSIG-MLDSA44-ECDSA-P256-SHA256",
                &digest::SHA256,
            ),
            Algorithm::Mldsa65Es256 => (
                Algorithm::Mldsa65,
                Algorithm::Es256,
                b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
                &digest::SHA512,
            ),
            Algorithm::Mldsa65Es384 => (
                Algorithm::Mldsa65,
                Algorithm::Es384,
                b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
                &digest::SHA512,
            ),
            Algorithm::Mldsa87Es384 => (
                Algorithm::Mldsa87,
                Algorithm::Es384,
                b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
                &digest::SHA512,
            ),
            Algorithm::Mldsa44Ed25519 => (
                Algorithm::Mldsa44,
                Algorithm::Eddsa,
                b"COMPSIG-MLDSA44-Ed25519-SHA512",
                &digest::SHA512,
            ),
            _ => return None,
        };
        Some(Self {
            pq,
            classical,
            label,
            prehash,
        })
    }

    pub(crate) fn public_len(self) -> usize {
        self.pq.public_len() + self.classical.public_len()
    }

    fn pq_signature_len(self) -> usize {
        self.pq
            .pq_signer()
            .expect("composite ML-DSA component")
            .signature_len()
    }

    pub(crate) fn valid_signature_len(self, len: usize) -> bool {
        len.checked_sub(self.pq_signature_len())
            .is_some_and(|length| self.classical.valid_signature_len(length))
    }

    fn nid(self) -> std::ffi::c_int {
        match self.pq {
            Algorithm::Mldsa44 => ffi::NID_MLDSA44,
            Algorithm::Mldsa65 => ffi::NID_MLDSA65,
            Algorithm::Mldsa87 => ffi::NID_MLDSA87,
            _ => unreachable!("composite ML-DSA component"),
        }
    }

    fn representative(self, message: &[u8]) -> Vec<u8> {
        [
            PREFIX,
            self.label,
            &[0],
            digest::digest(self.prehash, message).as_ref(),
        ]
        .concat()
    }

    pub(crate) fn verify(self, key: &[u8], message: &[u8], proof: &[u8]) -> Result<()> {
        ensure!(
            key.len() == self.public_len(),
            "invalid composite public key length"
        );
        ensure!(
            self.valid_signature_len(proof.len()),
            "invalid composite signature length"
        );
        let (pq_key, classical_key) = key.split_at(self.pq.public_len());
        ensure!(
            self.classical == Algorithm::Eddsa || classical_key.first() == Some(&4),
            "expected uncompressed ECDSA public key"
        );
        let (pq_signature, classical_signature) = proof.split_at(self.pq_signature_len());
        let representative = self.representative(message);
        MlDsaKey::new(self, pq_key, false)?.verify(&representative, pq_signature)?;
        ensure!(
            self.classical
                .verify(classical_key, &representative, classical_signature),
            "classical component verification failed"
        );
        Ok(())
    }
}

enum ClassicalKey {
    Ec(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
}

pub(crate) struct SoftwareKey {
    suite: Suite,
    seed: [u8; 32],
    classical: ClassicalKey,
}

impl SoftwareKey {
    pub(crate) fn generate(suite: Suite) -> Result<Self> {
        let rng = SystemRandom::new();
        let seed = generate::<[u8; 32]>(&rng)?.expose();
        let classical = if let Some(ec) = suite.classical.ec_signer() {
            ClassicalKey::Ec(EcdsaKeyPair::generate(ec)?)
        } else {
            ClassicalKey::Ed(Ed25519KeyPair::generate()?)
        };
        Ok(Self {
            suite,
            seed,
            classical,
        })
    }

    pub(crate) fn from_bytes(suite: Suite, bytes: &[u8]) -> Result<Self> {
        let (seed, classical) = bytes
            .split_first_chunk::<32>()
            .context("truncated composite private key")?;
        let classical = if let Some(ec) = suite.classical.ec_signer() {
            ClassicalKey::Ec(EcdsaKeyPair::from_pkcs8(ec, classical)?)
        } else {
            ClassicalKey::Ed(Ed25519KeyPair::from_pkcs8(classical)?)
        };
        Ok(Self {
            suite,
            seed: *seed,
            classical,
        })
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let document = match &self.classical {
            ClassicalKey::Ec(key) => key.to_pkcs8v1()?,
            ClassicalKey::Ed(key) => key.to_pkcs8v1()?,
        };
        Ok([self.seed.as_slice(), document.as_ref()].concat())
    }

    pub(crate) fn public_key(&self) -> Result<Vec<u8>> {
        let pq = PqdsaKeyPair::from_seed(
            self.suite
                .pq
                .pq_signer()
                .expect("composite ML-DSA component"),
            &self.seed,
        )?;
        let classical = match &self.classical {
            ClassicalKey::Ec(key) => key.public_key().as_ref(),
            ClassicalKey::Ed(key) => key.public_key().as_ref(),
        };
        Ok([pq.public_key().as_ref(), classical].concat())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let representative = self.suite.representative(message);
        let pq_key = MlDsaKey::new(self.suite, &self.seed, true)?;
        let mut proof = vec![0; self.suite.pq_signature_len()];
        pq_key.sign(&representative, &mut proof)?;
        let classical = match &self.classical {
            ClassicalKey::Ec(key) => key.sign(&SystemRandom::new(), &representative)?,
            ClassicalKey::Ed(key) => key.sign(&representative),
        };
        proof.extend_from_slice(classical.as_ref());
        Ok(proof)
    }
}

// The safe AWS-LC API currently exposes only the empty ML-DSA context.
// Keep the contextual FFI local and own both C objects with RAII.
struct MlDsaKey(NonNull<ffi::EVP_PKEY>, Suite);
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
    fn new(suite: Suite, bytes: &[u8], private: bool) -> Result<Self> {
        let constructor = if private {
            ffi::EVP_PKEY_pqdsa_new_raw_private_key
        } else {
            ffi::EVP_PKEY_pqdsa_new_raw_public_key
        };
        // SAFETY: The input slice is live for the call. AWS-LC copies the key.
        NonNull::new(unsafe { constructor(suite.nid(), bytes.as_ptr(), bytes.len()) })
            .map(|key| Self(key, suite))
            .context("invalid ML-DSA component key")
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
                self.1.label.as_ptr(),
                self.1.label.len(),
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
            signed == 1 && length == output.len(),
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
    fn verifies_published_cose_vectors() -> Result<()> {
        let vectors = [
            (
                Algorithm::Mldsa44Es256,
                53,
                "08e7acdb81ec1e3e",
                include_str!("../tests/vectors/mldsa44-es256-draft07.txt"),
            ),
            (
                Algorithm::Mldsa65Es256,
                54,
                "65c28ec7cdef33cd",
                include_str!("../tests/vectors/mldsa65-es256-draft07.txt"),
            ),
            (
                Algorithm::Mldsa65Es384,
                55,
                "61ef765a64534160",
                include_str!("../tests/vectors/mldsa65-es384-draft07.txt"),
            ),
            (
                Algorithm::Mldsa87Es384,
                56,
                "10da59a01e274d3d",
                include_str!("../tests/vectors/mldsa87-es384-draft07.txt"),
            ),
            (
                Algorithm::Mldsa44Ed25519,
                57,
                "b930f85dd9be4a04",
                include_str!("../tests/vectors/mldsa44-ed25519-draft07.txt"),
            ),
        ];
        for (algorithm, cose_value, kid, vector) in vectors {
            verify_vector(algorithm, cose_value, kid, vector)
                .with_context(|| format!("published vector for {algorithm:?}"))?;
        }
        Ok(())
    }

    fn verify_vector(algorithm: Algorithm, cose_value: u8, kid: &str, vector: &str) -> Result<()> {
        fn hex(data: &str) -> Vec<u8> {
            let compact: String = data.split_whitespace().collect();
            (0..compact.len())
                .step_by(2)
                .map(|start| u8::from_str_radix(&compact[start..start + 2], 16).unwrap())
                .collect()
        }
        let (_, vector) = vector.split_once('\n').unwrap();
        let (key, signature) = vector.split_once("\n\n").unwrap();
        let key = hex(key);
        let signature = hex(signature);
        // ["Signature1", bstr({1: alg, 4: kid}), bstr(""), bstr(payload)]
        let message = [
            hex("846a5369676e6174757265314ea20138"),
            vec![cose_value, 4, 0x48],
            hex(kid),
            vec![0x40, 0x58, 29],
            b"hello post quantum signatures".to_vec(),
        ]
        .concat();
        let suite = Suite::from_algorithm(algorithm).unwrap();
        suite.verify(&key, &message, &signature)?;
        for byte in [0, signature.len() - 1] {
            let mut altered = signature.clone();
            altered[byte] ^= 1;
            assert!(suite.verify(&key, &message, &altered).is_err());
        }
        Ok(())
    }
}
