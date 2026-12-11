//! `ClientPIN` key agreement and token flow adapted from keyroost-ctap 0.17.0.
//! Cryptographic primitives come from AWS-LC.

use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::{
    agreement::{self, ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey},
    cipher::{
        AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
        UnboundCipherKey,
    },
    hkdf, hmac,
    iv::FixedLength,
    rand::{SystemRandom, generate},
};

use super::{CtapTransport, cbor::Value, command};
use crate::sha256_bytes;

const CLIENT_PIN: u8 = 6;
pub const MAKE_CREDENTIAL: u64 = 1;
pub const GET_ASSERTION: u64 = 2;

pub struct PinUvAuthToken {
    pub protocol: u64,
    key: hmac::Key,
}

impl PinUvAuthToken {
    pub fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        let tag = hmac::sign(&self.key, message);
        tag.as_ref()[..if self.protocol == 1 { 16 } else { 32 }].to_vec()
    }
}

fn field(key: u64, value: Value) -> (Value, Value) {
    (Value::UInt(key), value)
}

fn coordinate(key: &Value, label: u64) -> Result<&[u8]> {
    key.as_map()
        .and_then(|fields| fields.iter().find(|(name, _)| *name == Value::NInt(label)))
        .and_then(|(_, value)| value.as_bytes())
        .filter(|coordinate| coordinate.len() == 32)
        .context("invalid CTAP PIN key agreement coordinate")
}

struct KeyLength;

impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        32
    }
}

fn derive_aes_key(protocol: u64, secret: &[u8]) -> Result<[u8; 32]> {
    if protocol == 1 {
        return Ok(sha256_bytes(secret));
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[0; 32]).extract(secret);
    let mut aes = [0; 32];
    prk.expand(&[b"CTAP2 AES key"], KeyLength)?.fill(&mut aes)?;
    Ok(aes)
}

pub fn get_token(
    device: &mut impl CtapTransport,
    info: &Value,
    pin: &str,
    permission: u64,
    rp_id: &str,
) -> Result<PinUvAuthToken> {
    ensure!(
        info.get_uint_key(12) != Some(&Value::Bool(true)),
        "authenticator PIN must be changed first"
    );
    let protocols = info
        .get_uint_key(6)
        .and_then(Value::as_array)
        .unwrap_or_default();
    let protocol = if protocols.contains(&Value::UInt(2)) {
        2
    } else {
        1
    };
    let scoped = info
        .get_uint_key(4)
        .and_then(Value::as_map)
        .is_some_and(|fields| {
            fields.iter().any(|(name, value)| {
                name.as_text() == Some("pinUvAuthToken") && *value == Value::Bool(true)
            })
        });
    let request = |subcommand| {
        vec![
            field(1, Value::UInt(protocol)),
            field(2, Value::UInt(subcommand)),
        ]
    };
    let reply = command(device, CLIENT_PIN, request(2))?;
    let peer = reply
        .get_uint_key(1)
        .context("missing CTAP PIN key agreement")?;
    let point = [&[4][..], coordinate(peer, 1)?, coordinate(peer, 2)?].concat();
    let rng = SystemRandom::new();
    let private = EphemeralPrivateKey::generate(&ECDH_P256, &rng)?;
    let public = private.compute_public_key()?;
    let public = public.as_ref();
    let mut aes = agreement::agree_ephemeral(
        private,
        UnparsedPublicKey::new(&ECDH_P256, point),
        anyhow!("CTAP PIN key agreement failed"),
        |secret| derive_aes_key(protocol, secret),
    )?;
    let encrypt_key = UnboundCipherKey::new(&AES_256, &aes);
    let decrypt_key = UnboundCipherKey::new(&AES_256, &aes);
    aes.fill(0);
    let cose = Value::Map(vec![
        field(1, Value::UInt(2)),
        field(3, Value::NInt(24)),
        (Value::NInt(0), Value::UInt(1)),
        (Value::NInt(1), Value::Bytes(public[1..33].to_vec())),
        (Value::NInt(2), Value::Bytes(public[33..65].to_vec())),
    ]);
    let iv = if protocol == 2 {
        generate::<[u8; 16]>(&rng)?.expose()
    } else {
        [0; 16]
    };
    let mut hash: [u8; 16] = sha256_bytes(pin.as_bytes())[..16]
        .try_into()
        .expect("SHA-256 prefix");
    EncryptingKey::cbc(encrypt_key?)?
        .less_safe_encrypt(&mut hash, EncryptionContext::Iv128(FixedLength::from(iv)))?;
    let encrypted_hash = if protocol == 2 {
        [&iv[..], &hash].concat()
    } else {
        hash.to_vec()
    };
    let mut fields = request(if scoped { 9 } else { 5 });
    fields.extend([field(3, cose), field(6, Value::Bytes(encrypted_hash))]);
    if scoped {
        fields.extend([
            field(9, Value::UInt(permission)),
            field(10, Value::Text(rp_id.into())),
        ]);
    }
    let response = command(device, CLIENT_PIN, fields)?;
    let encrypted = response
        .get_uint_key(2)
        .and_then(Value::as_bytes)
        .context("missing encrypted PIN token")?;
    let (iv, encrypted) = if protocol == 2 {
        let (iv, encrypted) = encrypted
            .split_at_checked(16)
            .context("missing PIN token IV")?;
        (iv.try_into().expect("IV length"), encrypted)
    } else {
        ([0; 16], encrypted)
    };
    ensure!(
        matches!(encrypted.len(), 16 | 32),
        "invalid encrypted PIN token length"
    );
    let mut token = encrypted.to_vec();
    DecryptingKey::cbc(decrypt_key?)?
        .decrypt(&mut token, DecryptionContext::Iv128(FixedLength::from(iv)))?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &token);
    token.fill(0);
    Ok(PinUvAuthToken { protocol, key })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_protocol_key_derivation() -> Result<()> {
        let secret = std::array::from_fn::<_, 32, _>(|index| u8::try_from(index).unwrap());
        assert_eq!(
            derive_aes_key(1, &secret)?,
            [
                0x63, 0x0d, 0xcd, 0x29, 0x66, 0xc4, 0x33, 0x66, 0x91, 0x12, 0x54, 0x48, 0xbb, 0xb2,
                0x5b, 0x4f, 0xf4, 0x12, 0xa4, 0x9c, 0x73, 0x2d, 0xb2, 0xc8, 0xab, 0xc1, 0xb8, 0x58,
                0x1b, 0xd7, 0x10, 0xdd
            ],
        );
        assert_eq!(
            derive_aes_key(2, &secret)?,
            [
                0x0f, 0x6f, 0xf2, 0xef, 0x21, 0x18, 0x29, 0xc1, 0x16, 0x38, 0xef, 0x28, 0x93, 0xea,
                0x02, 0xed, 0xf1, 0x95, 0x65, 0x8c, 0x05, 0x72, 0x39, 0x3e, 0x76, 0x80, 0xd9, 0x3b,
                0xc2, 0xb5, 0x8d, 0x44
            ],
        );
        Ok(())
    }
}
