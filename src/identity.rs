use std::{path::Path, time::Duration};

use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

use crate::{composite, fido2, sha256_bytes};

const MAGIC: &[u8] = b"AXSHCK03";
pub(crate) const PUBLIC_LEN: usize = 1312;
pub(crate) const SIGNATURE_LEN: usize = 2420;
const ASSERTION_LEN: usize = SIGNATURE_LEN + AUTH_DATA_LEN;

/// The connection signature algorithm to request at key generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Algorithm {
    #[default]
    Mldsa44,
    Mldsa44Es256,
}

impl Algorithm {
    pub(crate) fn public_len(self) -> usize {
        match self {
            Self::Mldsa44 => PUBLIC_LEN,
            Self::Mldsa44Es256 => composite::PUBLIC_KEY_LEN,
        }
    }

    pub(crate) fn valid_signature_len(self, len: usize) -> bool {
        match self {
            Self::Mldsa44 => len == SIGNATURE_LEN,
            Self::Mldsa44Es256 => composite::SIGNATURE_LENGTHS.contains(&len),
        }
    }

    fn verify(self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Mldsa44 => UnparsedPublicKey::new(&ML_DSA_44, key)
                .verify(message, signature)
                .is_ok(),
            Self::Mldsa44Es256 => composite::verify(key, message, signature).is_ok(),
        }
    }
}

const AUTH_DATA_LEN: usize = 37;
pub(crate) const FIRST_COMPOSITE_TOKEN_TAG: u8 = 5;

fn token_tag(algorithm: Algorithm, role: Role, require_uv: bool) -> u8 {
    let policy = if require_uv { 3 } else { role.tag() };
    match algorithm {
        Algorithm::Mldsa44 => policy,
        Algorithm::Mldsa44Es256 => policy + FIRST_COMPOSITE_TOKEN_TAG - 1,
    }
}

fn token_policy(tag: u8) -> Option<(Algorithm, Role, bool)> {
    let (algorithm, policy) = match tag {
        1..=3 => (Algorithm::Mldsa44, tag),
        5..=7 => (Algorithm::Mldsa44Es256, tag - FIRST_COMPOSITE_TOKEN_TAG + 1),
        _ => return None,
    };
    let role = if policy == 2 {
        Role::Server
    } else {
        Role::Client
    };
    Some((algorithm, role, policy == 3))
}

pub(crate) fn valid_proof_len(len: usize) -> bool {
    len == SIGNATURE_LEN
        || len == ASSERTION_LEN
        || composite::SIGNATURE_LENGTHS.contains(&len)
        || len
            .checked_sub(AUTH_DATA_LEN)
            .is_some_and(|size| composite::SIGNATURE_LENGTHS.contains(&size))
}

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

pub struct ConnSign {
    backend: Backend,
    device: Option<String>,
}
enum Backend {
    #[cfg(test)]
    Simulated(Role, PqdsaKeyPair),
    Software(PqdsaKeyPair),
    Composite(Box<composite::SoftwareKey>),
    Token {
        algorithm: Algorithm,
        role: Role,
        require_uv: bool,
        public: Vec<u8>,
        credential: Vec<u8>,
    },
}

impl ConnSign {
    #[cfg(test)]
    pub(crate) fn simulated(role: Role) -> Result<Self> {
        Ok(Self {
            backend: Backend::Simulated(role, PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?),
            device: None,
        })
    }

    pub fn new() -> Result<Self> {
        Ok(Self {
            backend: Backend::Software(PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?),
            device: None,
        })
    }

    /// Generate a software ML-DSA-44-ES256 identity using the experimental COSE draft.
    pub fn new_composite() -> Result<Self> {
        Ok(Self {
            backend: Backend::Composite(Box::new(composite::SoftwareKey::generate()?)),
            device: None,
        })
    }

    pub async fn enroll(role: Role, device: Option<String>) -> Result<Self> {
        Self::enroll_with_algorithm(role, device, Algorithm::default()).await
    }

    /// Enroll a hardware identity with the requested signature algorithm.
    pub async fn enroll_with_algorithm(
        role: Role,
        device: Option<String>,
        algorithm: Algorithm,
    ) -> Result<Self> {
        let selected_device = device.clone();
        let enrolled = tokio::time::timeout(
            Duration::from_secs(120),
            fido2::run(selected_device, move |token| token.enroll(role, algorithm)),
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

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_bytes(
            &std::fs::read(path.as_ref())
                .with_context(|| format!("reading {:?}", path.as_ref()))?,
        )
    }
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let (&tag, bytes) = data
            .strip_prefix(MAGIC)
            .and_then(|x| x.split_first())
            .context(
                "unsupported identity; re-enroll with axsh-keygen and replace trust entries",
            )?;
        let backend = match tag {
            0 => Backend::Software(PqdsaKeyPair::from_pkcs8(&ML_DSA_44_SIGNING, bytes)?),
            composite::KEY_TAG => {
                Backend::Composite(Box::new(composite::SoftwareKey::from_bytes(bytes)?))
            }
            _ => {
                let (algorithm, role, require_uv) =
                    token_policy(tag).context("unknown identity type")?;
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
            }
        };
        Ok(Self {
            backend,
            device: None,
        })
    }
    /// Select a hardware device and check the identity before starting a session.
    pub fn for_role(mut self, role: Role, device: Option<String>) -> Result<Self> {
        match &self.backend {
            Backend::Software(_) | Backend::Composite(_) => {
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
    pub fn write_to_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut bytes = MAGIC.to_vec();
        match &self.backend {
            #[cfg(test)]
            Backend::Simulated(..) => anyhow::bail!("test credential cannot be exported"),
            Backend::Software(key) => {
                bytes.push(0);
                bytes.extend(key.to_pkcs8v1()?.as_ref());
            }
            Backend::Composite(key) => {
                bytes.push(composite::KEY_TAG);
                bytes.extend(key.to_bytes());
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
    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        let (tag, key) = match &self.backend {
            #[cfg(test)]
            Backend::Simulated(role, key) => (role.tag(), key.public_key().as_ref()),
            Backend::Software(key) => (0, key.public_key().as_ref()),
            Backend::Composite(key) => {
                return Ok([&[composite::KEY_TAG][..], &key.public_key()?].concat());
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
    pub fn verifier(&self) -> Result<ConnVerify> {
        Ok(ConnVerify::new(self.public_key_bytes()?))
    }
    pub async fn prove(&self, role: Role, message: &[u8]) -> Result<Vec<u8>> {
        let challenge = role.challenge(message);
        match &self.backend {
            #[cfg(test)]
            Backend::Simulated(expected, key) => {
                ensure!(role == *expected, "wrong role");
                simulate_assertion(key, role.rp(), u8::from(role == Role::Client), &challenge)
            }
            Backend::Software(key) => {
                let mut proof = vec![0; SIGNATURE_LEN];
                key.sign(&challenge, &mut proof)?;
                Ok(proof)
            }
            Backend::Composite(key) => key.sign(&challenge),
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
                let proof = fido2::run(self.device.clone(), move |token| {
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

pub struct ConnVerify(Vec<u8>);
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
        if tag == composite::KEY_TAG {
            return composite::verify(key, &challenge, proof).is_ok();
        }
        if tag == 0 {
            return key.len() == PUBLIC_LEN
                && proof.len() == SIGNATURE_LEN
                && Algorithm::Mldsa44.verify(key, &challenge, proof);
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
    let mut signature = vec![0; SIGNATURE_LEN];
    key.sign(&[auth.as_slice(), challenge].concat(), &mut signature)?;
    auth.extend(signature);
    Ok(auth)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn composite_token_identity_and_assertion() -> Result<()> {
        let signer = composite::SoftwareKey::generate()?;
        let key = signer.public_key()?;
        let algorithm = Algorithm::Mldsa44Es256;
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
