use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, ML_DSA_44_SIGNING,
        PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey, VerificationAlgorithm,
    },
};

use crate::{composite, fido2, sha256_bytes};

const MAGIC: &[u8] = b"AXSHCK03";
pub(crate) const ML_DSA_44_PUBLIC_LEN: usize = 1312;
pub(crate) const ML_DSA_44_SIGNATURE_LEN: usize = 2420;

/// The connection signature algorithm to request at key generation.
///
/// Anything with `Mldsa` in the name is quantum resistant. The rest are not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
#[repr(u8)]
pub enum Algorithm {
    #[default]
    Mldsa44 = 0,
    Mldsa44Es256 = 1,
    Mldsa65 = 2,
    Mldsa87 = 3,
    Es256 = 4,
    Es384 = 5,
    Es512 = 6,
    #[value(alias = "ed25519")]
    Eddsa = 7,
    Mldsa65Es256 = 8,
    Mldsa65Es384 = 9,
    Mldsa87Es384 = 10,
    Mldsa44Ed25519 = 11,
}

impl Algorithm {
    pub(crate) const ALL: [Self; 12] = [
        Self::Mldsa44,
        Self::Mldsa44Es256,
        Self::Mldsa65,
        Self::Mldsa87,
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::Eddsa,
        Self::Mldsa65Es256,
        Self::Mldsa65Es384,
        Self::Mldsa87Es384,
        Self::Mldsa44Ed25519,
    ];

    /// Signed COSE algorithm ID. The composite ID follows draft revision 07.
    #[must_use]
    pub(crate) fn cose_id(self) -> i64 {
        match self {
            Self::Mldsa44 => -48,
            Self::Mldsa44Es256 => -54,
            Self::Mldsa65 => -49,
            Self::Mldsa87 => -50,
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Es512 => -36,
            Self::Eddsa => -8,
            Self::Mldsa65Es256 => -55,
            Self::Mldsa65Es384 => -56,
            Self::Mldsa87Es384 => -57,
            Self::Mldsa44Ed25519 => -58,
        }
    }

    /// Look up an algorithm by its signed COSE identifier.
    #[must_use]
    pub fn from_cose_id(id: i128) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| i128::from(algorithm.cose_id()) == id)
    }

    #[must_use]
    pub(crate) fn public_len(self) -> usize {
        match self {
            Self::Mldsa44 => ML_DSA_44_PUBLIC_LEN,

            Self::Mldsa65 => 1952,
            Self::Mldsa87 => 2592,
            Self::Es256 => 65,
            Self::Es384 => 97,
            Self::Es512 => 133,
            Self::Eddsa => 32,
            _ => composite::Suite::from_algorithm(self)
                .expect("composite algorithm")
                .public_len(),
        }
    }

    #[must_use]
    pub(crate) fn valid_signature_len(self, len: usize) -> bool {
        match self {
            Self::Mldsa44 => len == ML_DSA_44_SIGNATURE_LEN,

            Self::Mldsa65 => len == 3309,
            Self::Mldsa87 => len == 4627,
            Self::Es256 => (8..=72).contains(&len),
            Self::Es384 => (8..=104).contains(&len),
            Self::Es512 => (8..=139).contains(&len),
            Self::Eddsa => len == 64,
            _ => composite::Suite::from_algorithm(self)
                .expect("composite algorithm")
                .valid_signature_len(len),
        }
    }

    #[must_use]
    pub(crate) fn verify(self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let verifier: &dyn VerificationAlgorithm = match self {
            Self::Mldsa44 => &signature::ML_DSA_44,
            Self::Mldsa65 => &signature::ML_DSA_65,
            Self::Mldsa87 => &signature::ML_DSA_87,
            Self::Es256 => &signature::ECDSA_P256_SHA256_ASN1,
            Self::Es384 => &signature::ECDSA_P384_SHA384_ASN1,
            Self::Es512 => &signature::ECDSA_P521_SHA512_ASN1,
            Self::Eddsa => &signature::ED25519,
            _ => {
                return composite::Suite::from_algorithm(self)
                    .expect("composite algorithm")
                    .verify(key, message, signature)
                    .is_ok();
            }
        };
        UnparsedPublicKey::new(verifier, key)
            .verify(message, signature)
            .is_ok()
    }

    #[must_use]
    pub(crate) fn pq_signer(self) -> Option<&'static PqdsaSigningAlgorithm> {
        match self {
            Self::Mldsa44 => Some(&ML_DSA_44_SIGNING),
            Self::Mldsa65 => Some(&signature::ML_DSA_65_SIGNING),
            Self::Mldsa87 => Some(&signature::ML_DSA_87_SIGNING),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn ec_signer(self) -> Option<&'static EcdsaSigningAlgorithm> {
        match self {
            Self::Es256 => Some(&signature::ECDSA_P256_SHA256_ASN1_SIGNING),
            Self::Es384 => Some(&signature::ECDSA_P384_SHA384_ASN1_SIGNING),
            Self::Es512 => Some(&signature::ECDSA_P521_SHA512_ASN1_SIGNING),
            _ => None,
        }
    }

    #[must_use]
    fn software_tag(self) -> u8 {
        (self as u8) * 4
    }
}

const AUTH_DATA_LEN: usize = 37;

#[must_use]
pub(crate) fn tagged_algorithm(tag: u8) -> Option<Algorithm> {
    Algorithm::ALL.get(usize::from(tag / 4)).copied()
}

#[must_use]
fn token_tag(algorithm: Algorithm, role: Role, require_uv: bool) -> u8 {
    algorithm.software_tag() + if require_uv { 3 } else { role.tag() }
}

#[must_use]
fn token_policy(tag: u8) -> Option<(Algorithm, Role, bool)> {
    let (role, require_uv) = match tag % 4 {
        1 => (Role::Client, false),
        2 => (Role::Server, false),
        3 => (Role::Client, true),
        _ => return None,
    };
    Some((tagged_algorithm(tag)?, role, require_uv))
}

#[must_use]
pub(crate) fn valid_proof_len(len: usize) -> bool {
    Algorithm::ALL.into_iter().any(|algorithm| {
        algorithm.valid_signature_len(len)
            || len
                .checked_sub(AUTH_DATA_LEN)
                .is_some_and(|size| algorithm.valid_signature_len(size))
    })
}

/// Connection Signer key role.
///
/// Basically it's neater if the key can only be used for one purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    fn tag(self) -> u8 {
        match self {
            Self::Client => 1,
            Self::Server => 2,
        }
    }
    pub(crate) fn rp(self) -> &'static str {
        match self {
            Self::Client => "client.axsh.invalid",
            Self::Server => "server.axsh.invalid",
        }
    }
    fn challenge(self, message: &[u8]) -> [u8; 32] {
        sha256_bytes(&[b"axsh handshake v1\0".as_slice(), &[self.tag()], message].concat())
    }
}

/// Connection Signer. Used during handshake and thus needed to handshake a stream.
pub struct ConnSign {
    backend: Backend,
    device: Option<PathBuf>,
}
enum Backend {
    #[cfg(test)]
    Simulated(Role, PqdsaKeyPair),
    Software(Algorithm, Box<SoftwareKey>),
    Token {
        algorithm: Algorithm,
        role: Role,
        require_uv: bool,
        public: Vec<u8>,
        credential: Vec<u8>,
    },
}

enum SoftwareKey {
    Pq(PqdsaKeyPair),
    Ec(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
    Composite(composite::SoftwareKey),
}

impl SoftwareKey {
    fn generate(algorithm: Algorithm) -> Result<Self> {
        if let Some(pq) = algorithm.pq_signer() {
            return Ok(Self::Pq(PqdsaKeyPair::generate(pq)?));
        }
        if let Some(ec) = algorithm.ec_signer() {
            return Ok(Self::Ec(EcdsaKeyPair::generate(ec)?));
        }
        if algorithm == Algorithm::Eddsa {
            return Ok(Self::Ed(Ed25519KeyPair::generate()?));
        }
        Ok(Self::Composite(composite::SoftwareKey::generate(
            composite::Suite::from_algorithm(algorithm).expect("composite algorithm"),
        )?))
    }

    fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self> {
        if let Some(pq) = algorithm.pq_signer() {
            return Ok(Self::Pq(PqdsaKeyPair::from_pkcs8(pq, bytes)?));
        }
        if let Some(ec) = algorithm.ec_signer() {
            return Ok(Self::Ec(EcdsaKeyPair::from_pkcs8(ec, bytes)?));
        }
        if algorithm == Algorithm::Eddsa {
            return Ok(Self::Ed(Ed25519KeyPair::from_pkcs8(bytes)?));
        }
        Ok(Self::Composite(composite::SoftwareKey::from_bytes(
            composite::Suite::from_algorithm(algorithm).expect("composite algorithm"),
            bytes,
        )?))
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Pq(key) => key.to_pkcs8v1()?.as_ref().to_vec(),
            Self::Ec(key) => key.to_pkcs8v1()?.as_ref().to_vec(),
            Self::Ed(key) => key.to_pkcs8v1()?.as_ref().to_vec(),
            Self::Composite(key) => key.to_bytes()?,
        })
    }

    fn public_key(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Pq(key) => key.public_key().as_ref().to_vec(),
            Self::Ec(key) => key.public_key().as_ref().to_vec(),
            Self::Ed(key) => key.public_key().as_ref().to_vec(),
            Self::Composite(key) => key.public_key()?,
        })
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Pq(key) => {
                let mut proof = vec![0; key.algorithm().signature_len()];
                key.sign(message, &mut proof)?;
                Ok(proof)
            }
            Self::Ec(key) => Ok(key.sign(&SystemRandom::new(), message)?.as_ref().to_vec()),
            Self::Ed(key) => Ok(key.sign(message).as_ref().to_vec()),
            Self::Composite(key) => key.sign(message),
        }
    }
}

impl ConnSign {
    #[cfg(test)]
    pub(crate) fn simulated(role: Role) -> Result<Self> {
        Ok(Self {
            backend: Backend::Simulated(role, PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?),
            device: None,
        })
    }

    /// Generate a new software based connection signer with the default algorithm.
    pub fn new() -> Result<Self> {
        Self::new_with_algorithm(Algorithm::default())
    }

    /// Generate a new software identity with the requested algorithm.
    pub fn new_with_algorithm(algorithm: Algorithm) -> Result<Self> {
        Ok(Self {
            backend: Backend::Software(algorithm, Box::new(SoftwareKey::generate(algorithm)?)),
            device: None,
        })
    }

    /// Enroll a hardware identity with the requested signature algorithm.
    pub async fn enroll_with_algorithm(
        role: Role,
        device: Option<String>,
        algorithm: Algorithm,
    ) -> Result<Self> {
        let device: Option<PathBuf> = device.map(PathBuf::from);
        let enrolled = tokio::time::timeout(
            Duration::from_secs(120),
            fido2::run(device.as_ref(), move |token| token.enroll(role, algorithm)),
        )
        .await??;
        let identity = Self {
            backend: Backend::Token {
                algorithm,
                role,
                require_uv: enrolled.require_uv,
                public: enrolled.public_key,
                credential: enrolled.credential,
            },
            device,
        };
        let challenge =
            aws_lc_rs::rand::generate::<[u8; 32]>(&aws_lc_rs::rand::SystemRandom::new())?.expose();
        tokio::time::timeout(Duration::from_secs(60), identity.prove(role, &challenge))
            .await
            .context("credential check timed out; server credentials must work unattended")?
            .context("credential could not sign with the required presence policy")?;
        Ok(identity)
    }

    /// Load a Connection Signer private key by file name.
    ///
    /// Can be a software or hardware key.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_bytes(
            &std::fs::read(path.as_ref())
                .with_context(|| format!("reading {:?}", path.as_ref()))?,
        )
    }

    /// Load a Connection Signer private key by its bytes.
    ///
    /// Can be a software or hardware key.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let (&tag, bytes) = data
            .strip_prefix(MAGIC)
            .and_then(|x| x.split_first())
            .context(
                "unsupported identity; re-enroll with axsh-keygen and replace trust entries",
            )?;
        let algorithm = tagged_algorithm(tag).context("unknown identity type")?;
        let backend = if let Some((_, role, require_uv)) = token_policy(tag) {
            let (public, id) = bytes
                .split_at_checked(algorithm.public_len())
                .context("truncated credential")?;
            ensure!(
                !id.is_empty() && id.len() <= 1024,
                "invalid credential ID length"
            );
            Backend::Token {
                algorithm,
                role,
                require_uv,
                public: public.to_vec(),
                credential: id.to_vec(),
            }
        } else {
            Backend::Software(
                algorithm,
                Box::new(SoftwareKey::from_bytes(algorithm, bytes)?),
            )
        };
        Ok(Self {
            backend,
            device: None,
        })
    }

    /// Select a hardware device and check the identity before starting a session.
    pub fn for_role(mut self, role: Role, device: Option<String>) -> Result<Self> {
        let device: Option<PathBuf> = device.map(PathBuf::from);
        match &self.backend {
            Backend::Software(..) => {
                ensure!(device.is_none(), "--device requires a FIDO2 identity");
            }
            Backend::Token { role: expected, .. } => {
                ensure!(role == *expected, "credential enrolled for wrong role");
            }
            #[cfg(test)]
            Backend::Simulated(expected, _) => {
                ensure!(role == *expected, "credential enrolled for wrong role");
            }
        }
        self.device = device;
        Ok(self)
    }

    /// Write Connection signer key to file.
    ///
    /// For software keys, this is a very sensitive file. For hardware keys,
    /// paired with the hardware, this allows use of the key.
    pub fn write_to_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut bytes = MAGIC.to_vec();
        match &self.backend {
            #[cfg(test)]
            Backend::Simulated(..) => anyhow::bail!("test credential cannot be exported"),
            Backend::Software(algorithm, key) => {
                bytes.push(algorithm.software_tag());
                bytes.extend(key.to_bytes()?);
            }
            Backend::Token {
                algorithm,
                role,
                require_uv,
                public,
                credential,
            } => {
                bytes.push(token_tag(*algorithm, *role, *require_uv));
                bytes.extend(public);
                bytes.extend(credential);
            }
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        std::io::Write::write_all(&mut opts.open(path)?, &bytes)?;
        Ok(())
    }

    /// Public key bytes of the connection signer key.
    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        let (tag, key) = match &self.backend {
            #[cfg(test)]
            Backend::Simulated(role, key) => (role.tag(), key.public_key().as_ref()),
            Backend::Software(algorithm, key) => {
                return Ok([&[algorithm.software_tag()][..], &key.public_key()?].concat());
            }
            Backend::Token {
                algorithm,
                role,
                public,
                require_uv,
                ..
            } => (token_tag(*algorithm, *role, *require_uv), public.as_slice()),
        };
        Ok([&[tag], key].concat())
    }
    pub(crate) fn verifier(&self) -> Result<ConnVerify> {
        Ok(ConnVerify::new(self.public_key_bytes()?))
    }
    pub(crate) async fn prove(&self, role: Role, message: &[u8]) -> Result<Vec<u8>> {
        let challenge = role.challenge(message);
        match &self.backend {
            #[cfg(test)]
            Backend::Simulated(expected, key) => {
                ensure!(role == *expected, "wrong role");
                simulate_assertion(key, role.rp(), u8::from(role == Role::Client), &challenge)
            }
            Backend::Software(_, key) => key.sign(&challenge),
            Backend::Token {
                algorithm,
                role: expected,
                require_uv,
                credential,
                ..
            } => {
                ensure!(role == *expected, "credential enrolled for wrong role");
                let credential = credential.clone();
                let require_uv = *require_uv;
                let algorithm = *algorithm;
                let proof = fido2::run(self.device.as_ref(), move |token| {
                    token.assertion(role, algorithm, require_uv, &credential, challenge)
                })
                .await?;
                ensure!(
                    self.verifier()?.verify(role, message, &proof),
                    "invalid hardware assertion or missing client presence"
                );
                Ok(proof)
            }
        }
    }
}

pub(crate) struct ConnVerify(Vec<u8>);
impl ConnVerify {
    #[must_use]
    pub fn new(key: Vec<u8>) -> Self {
        Self(key)
    }
    #[must_use]
    pub fn verify(&self, role: Role, message: &[u8], proof: &[u8]) -> bool {
        let Some((&tag, key)) = self.0.split_first() else {
            return false;
        };
        let challenge = role.challenge(message);
        if tag % 4 == 0 {
            return tagged_algorithm(tag).is_some_and(|algorithm| {
                key.len() == algorithm.public_len()
                    && algorithm.valid_signature_len(proof.len())
                    && algorithm.verify(key, &challenge, proof)
            });
        }
        let Some((algorithm, expected_role, require_uv)) = token_policy(tag) else {
            return false;
        };
        let Some((auth, sig)) = proof.split_at_checked(AUTH_DATA_LEN) else {
            return false;
        };
        if expected_role != role
            || key.len() != algorithm.public_len()
            || !algorithm.valid_signature_len(sig.len())
        {
            return false;
        }
        if auth[..32] != sha256_bytes(role.rp().as_bytes())
            || auth[32] & 0xc0 != 0
            || (require_uv && auth[32] & 4 == 0)
            || (role == Role::Client && auth[32] & 1 == 0)
        {
            return false;
        }
        algorithm.verify(key, &[auth, &challenge].concat(), sig)
    }
}

#[cfg(test)]
fn simulate_assertion(
    key: &PqdsaKeyPair,
    rp: &str,
    flags: u8,
    challenge: &[u8],
) -> Result<Vec<u8>> {
    let mut auth = sha256_bytes(rp.as_bytes()).to_vec();
    auth.push(flags);
    auth.extend(1_u32.to_be_bytes());
    let mut signature = vec![0; ML_DSA_44_SIGNATURE_LEN];
    key.sign(&[auth.as_slice(), challenge].concat(), &mut signature)?;
    auth.extend(signature);
    Ok(auth)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_identities_and_assertions() -> Result<()> {
        for algorithm in Algorithm::ALL {
            exercise_token_assertions(algorithm)?;
        }
        Ok(())
    }

    fn exercise_token_assertions(algorithm: Algorithm) -> Result<()> {
        let signer = SoftwareKey::generate(algorithm)?;
        let key = signer.public_key()?;
        let msg = b"test transcript";
        let dir = tempfile::tempdir()?;

        for (role, require_uv) in [
            (Role::Client, false),
            (Role::Server, false),
            (Role::Client, true),
        ] {
            let tag = token_tag(algorithm, role, require_uv);
            let file = dir.path().join(tag.to_string());
            let encoded = [MAGIC, &[tag], &key, b"credential-id"].concat();
            let identity = ConnSign::from_bytes(&encoded)?;
            identity.write_to_file(&file)?;
            assert_eq!(std::fs::read(&file)?, encoded);
            let public = identity.public_key_bytes()?;
            assert_eq!(
                crate::parse_authorized_conn_key(&crate::format_authorized_conn_key(&public))?,
                public
            );
            let verifier = identity.verifier()?;
            let challenge = role.challenge(msg);
            for flags in [0, 1, 4, 5] {
                let mut auth = sha256_bytes(role.rp().as_bytes()).to_vec();
                auth.extend([flags, 0, 0, 0, 1]);
                let signature = signer.sign(&[auth.as_slice(), &challenge].concat())?;
                let proof = [auth, signature].concat();
                assert!(valid_proof_len(proof.len()));
                let accepted =
                    (role == Role::Server || flags & 1 != 0) && (!require_uv || flags & 4 != 0);
                assert_eq!(verifier.verify(role, msg, &proof), accepted);
                assert!(!verifier.verify(role, b"different transcript", &proof));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn assertion_policy() -> Result<()> {
        let client = ConnSign::simulated(Role::Client)?;
        let verify = client.verifier()?;
        let Backend::Simulated(_, key) = &client.backend else {
            unreachable!()
        };
        let msg = b"session A";
        let challenge = Role::Client.challenge(msg);
        for (rp, up) in [(Role::Client.rp(), false), (Role::Server.rp(), true)] {
            let proof = simulate_assertion(key, rp, u8::from(up), &challenge)?;
            assert!(!verify.verify(Role::Client, msg, &proof));
        }
        let mut uv_identity = client.public_key_bytes()?;
        uv_identity[0] = 3;
        let uv_verifier = ConnVerify::new(uv_identity);
        for flags in [0, 1, 4, 5] {
            let proof = simulate_assertion(key, Role::Client.rp(), flags, &challenge)?;
            assert_eq!(uv_verifier.verify(Role::Client, msg, &proof), flags == 5);
        }
        let proof = client.prove(Role::Client, msg).await?;
        assert!(!verify.verify(Role::Server, msg, &proof));
        assert!(!verify.verify(Role::Client, b"session B", &proof));
        assert!(client.prove(Role::Server, msg).await.is_err());
        assert!(ConnSign::from_bytes(b"AXSHCK02").is_err());
        Ok(())
    }
}
