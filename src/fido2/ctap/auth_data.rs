//! Authenticator data (CTAP 2.1 §6.1, `WebAuthn` §6.1): the byte string an
//! authenticator returns from makeCredential and getAssertion.
//!
//! Layout:
//!
//! ```text
//! rpIdHash 32 | flags 1 | signCount u32 BE
//!   | attestedCredentialData   (only when flags & 0x40)
//!       AAGUID 16 | credentialIdLength u16 BE | credentialId | COSE public key
//!   | extensions CBOR map      (only when flags & 0x80)
//! ```
//!
//! [`parse_auth_data`] checks every length against the input and refuses
//! bytes after the parts the flags declare, so it is safe on device input.

use super::cbor::{self, Value};
use anyhow::{Context, Result, ensure};

#[cfg(test)]
pub const FLAG_UP: u8 = 0x01;
/// User verified.
pub const FLAG_UV: u8 = 0x04;
/// Attested credential data included.
pub const FLAG_AT: u8 = 0x40;
/// Extension data included.
pub const FLAG_ED: u8 = 0x80;

const RP_ID_HASH_LEN: usize = 32;
const AAGUID_LEN: usize = 16;

/// The parts of authenticator data keyroost uses. The rpIdHash, AAGUID and
/// credential public key are checked for length and skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthData {
    pub flags: u8,
    /// The credential ID from the attested credential data; `None` when the
    /// `AT` flag (0x40) is clear.
    pub credential_id: Option<Vec<u8>>,
    /// The extension outputs map; `None` when the `ED` flag (0x80) is clear.
    pub extensions: Option<Value>,
}

const TRUNCATED: &str = "authenticator data is truncated";

/// Parse authenticator data. Every declared length is checked, and bytes left
/// over after the parts the flags announce are an error.
pub fn parse_auth_data(b: &[u8]) -> Result<AuthData> {
    let rest = b.get(RP_ID_HASH_LEN..).context(TRUNCATED)?;
    let (&flags, rest) = rest.split_first().context(TRUNCATED)?;
    let (_, mut rest) = split(rest, 4)?;

    let credential_id = if flags & FLAG_AT != 0 {
        let (_aaguid, r) = split(rest, AAGUID_LEN)?;
        let (len, r) = split(r, 2)?;
        let (id, r) = split(r, usize::from(u16::from_be_bytes([len[0], len[1]])))?;
        // The COSE public key is only measured: keyroost does not verify
        // attestation, so the key itself is not needed.
        let key_len = cbor::item_len(r)?;
        rest = &r[key_len..];
        Some(id.to_vec())
    } else {
        None
    };

    let extensions = if flags & FLAG_ED != 0 {
        let (value, r) = cbor::decode(rest)?;
        ensure!(
            value.as_map().is_some(),
            "authenticator data extensions are not a map"
        );
        rest = r;
        Some(value)
    } else {
        None
    };

    ensure!(rest.is_empty(), "authenticator data has trailing bytes");
    Ok(AuthData {
        flags,
        credential_id,
        extensions,
    })
}

fn split(b: &[u8], n: usize) -> Result<(&[u8], &[u8])> {
    b.split_at_checked(n).context(TRUNCATED)
}
