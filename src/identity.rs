use std::{path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use tokio::process::Command;

use crate::{encode_base64, sha256_bytes};

const MAGIC: &[u8] = b"AXSHCK03";
pub(crate) const PUBLIC_LEN: usize = 1312;
pub(crate) const SIGNATURE_LEN: usize = 2420;
pub(crate) const ASSERTION_LEN: usize = SIGNATURE_LEN + 37;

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
    fn rp(self) -> &'static str {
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
    Token {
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

    pub async fn enroll(role: Role, device: Option<String>) -> Result<Self> {
        let result = tokio::time::timeout(
            Duration::from_secs(120),
            token_command("enroll", role, device.as_deref(), &[], &[]),
        )
        .await??;
        let (&policy, result) = result.split_first().context("missing enrollment policy")?;
        ensure!(
            policy == 0 || (policy == 1 && role == Role::Client),
            "invalid enrollment policy"
        );
        let (public, credential) = result
            .split_at_checked(PUBLIC_LEN)
            .context("missing enrolled public key")?;
        ensure!(
            !credential.is_empty() && credential.len() <= 1024,
            "invalid credential ID length"
        );
        let identity = Self {
            backend: Backend::Token {
                role,
                require_uv: policy == 1,
                public: public.to_vec(),
                credential: credential.to_vec(),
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
            1..=3 => {
                let (public, id) = bytes
                    .split_at_checked(PUBLIC_LEN)
                    .context("truncated credential")?;
                ensure!(
                    !id.is_empty() && id.len() <= 1024,
                    "invalid credential ID length"
                );
                Backend::Token {
                    role: if tag == 2 { Role::Server } else { Role::Client },
                    require_uv: tag == 3,
                    public: public.to_vec(),
                    credential: id.to_vec(),
                }
            }
            _ => bail!("unknown identity type"),
        };
        Ok(Self {
            backend,
            device: None,
        })
    }
    /// Select a hardware device and check the identity before starting a session.
    pub fn for_role(mut self, role: Role, device: Option<String>) -> Result<Self> {
        match &self.backend {
            Backend::Software(_) => ensure!(device.is_none(), "--device requires a FIDO2 identity"),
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
            Backend::Simulated(..) => bail!("test credential cannot be exported"),
            Backend::Software(key) => {
                bytes.push(0);
                bytes.extend(key.to_pkcs8v1()?.as_ref());
            }
            Backend::Token {
                role,
                require_uv,
                public,
                credential,
            } => {
                bytes.push(if *require_uv { 3 } else { role.tag() });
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
            Backend::Token {
                role,
                public,
                require_uv,
                ..
            } => (if *require_uv { 3 } else { role.tag() }, public.as_slice()),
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
            Backend::Token {
                role: expected,
                require_uv,
                credential,
                ..
            } => {
                ensure!(role == *expected, "credential enrolled for wrong role");
                let proof = token_command(
                    if *require_uv { "sign-uv" } else { "sign" },
                    role,
                    self.device.as_deref(),
                    credential,
                    &challenge,
                )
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
        if key.len() != PUBLIC_LEN {
            return false;
        }
        let challenge = role.challenge(message);
        let verifier = UnparsedPublicKey::new(&ML_DSA_44, key);
        if tag == 0 {
            return proof.len() == SIGNATURE_LEN && verifier.verify(&challenge, proof).is_ok();
        }
        let require_uv = tag == 3 && role == Role::Client;
        if (!require_uv && tag != role.tag()) || proof.len() != ASSERTION_LEN {
            return false;
        }
        let (auth, sig) = proof.split_at(37);
        if auth[..32] != sha256_bytes(role.rp().as_bytes())
            || auth[32] & 0xc0 != 0
            || (require_uv && auth[32] & 4 == 0)
            || (role == Role::Client && auth[32] & 1 == 0)
        {
            return false;
        }
        verifier.verify(&[auth, &challenge].concat(), sig).is_ok()
    }
}

async fn token_command(
    action: &str,
    role: Role,
    device: Option<&str>,
    id: &[u8],
    challenge: &[u8],
) -> Result<Vec<u8>> {
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            include_str!("ctap.py"),
            action,
            role.rp(),
            device.unwrap_or(""),
            &encode_base64(id),
            &encode_base64(challenge),
        ])
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("starting python3 CTAP2 helper")?
        .wait_with_output()
        .await?;
    ensure!(
        output.status.success(),
        "FIDO2 {action} failed ({})",
        output.status
    );
    Ok(output.stdout)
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
