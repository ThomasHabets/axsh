use anyhow::{Context, Result, anyhow, bail, ensure};

use crate::{
    ConnSign, ConnVerify, ED25519_PUBLIC_KEY_LEN, PacketSign, PacketVerify, Role,
    SHA256_DIGEST_LEN, identity::valid_proof_len,
};

const CLIENT_HELLO_LEN: usize = 8 + SHA256_DIGEST_LEN + ED25519_PUBLIC_KEY_LEN;
const PACKET_TYPE_SERVER_HELLO: u8 = 0;
pub(crate) const PACKET_TYPE_REQUEST_SERVER_PUBKEY: u8 = 1;
const PACKET_TYPE_SERVER_PUBKEY: u8 = 2;
pub(crate) const PACKET_TYPE_CLIENT_HELLO: u8 = 3;
const PACKET_TYPE_SERVER_COMPLETE: u8 = 4;
const PACKET_TYPE_PAYLOAD: u8 = 5;
const PACKET_TYPE_EOF: u8 = 6;
const SERVER_HELLO_MAGIC: &[u8; 4] = b"AXSH";
const SERVER_HELLO_VERSION: u8 = 0x02;

/// The message sent by the server, with its keys and such.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerHello {
    unique: u64,
    conn_sign_public_key_sha256: [u8; SHA256_DIGEST_LEN],
    packet_sign_public_key: [u8; ED25519_PUBLIC_KEY_LEN],
}

impl ServerHello {
    /// Create a server hello with a connection-unique identifier, a server key digest, and a packet key.
    #[must_use]
    pub(crate) fn new(
        unique: u64,
        conn_sign_public_key_sha256: [u8; SHA256_DIGEST_LEN],
        packet_sign_public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    ) -> Self {
        Self {
            unique,
            conn_sign_public_key_sha256,
            packet_sign_public_key,
        }
    }

    /// Return the server's connection-unique identifier.
    #[must_use]
    pub(crate) fn unique(&self) -> u64 {
        self.unique
    }

    /// Return the SHA-256 digest of the server's bundled `ConnSign` public key bytes.
    #[must_use]
    pub fn conn_sign_public_key_sha256(&self) -> [u8; SHA256_DIGEST_LEN] {
        self.conn_sign_public_key_sha256
    }

    /// Return the server's Ed25519 public key bytes.
    #[must_use]
    pub(crate) fn packet_sign_public_key(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.packet_sign_public_key
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ServerPubkey(pub(crate) Vec<u8>);

/// The message sent by the client, with its keys and such.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ClientHello {
    unique: u64,
    conn_sign_public_key_sha256: [u8; SHA256_DIGEST_LEN],
    packet_sign_public_key: [u8; ED25519_PUBLIC_KEY_LEN],
}

impl ClientHello {
    /// Create a client hello with a client challenge, a client key digest, and a packet key.
    #[must_use]
    pub(crate) fn new(
        unique: u64,
        conn_sign_public_key_sha256: [u8; SHA256_DIGEST_LEN],
        packet_sign_public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    ) -> Self {
        Self {
            unique,
            conn_sign_public_key_sha256,
            packet_sign_public_key,
        }
    }

    /// Return the client's fresh challenge value.
    #[must_use]
    pub(crate) fn unique(&self) -> u64 {
        self.unique
    }

    /// Return the SHA-256 digest of the client's bundled `ConnSign` public key bytes.
    #[must_use]
    pub fn conn_sign_public_key_sha256(&self) -> [u8; SHA256_DIGEST_LEN] {
        self.conn_sign_public_key_sha256
    }

    /// Return the client's Ed25519 public key bytes.
    #[must_use]
    pub(crate) fn packet_sign_public_key(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.packet_sign_public_key
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ServerComplete {
    signature: Vec<u8>,
}

impl ServerComplete {
    /// Create a server-complete packet body from a detached transcript signature.
    #[must_use]
    pub fn new(signature: Vec<u8>) -> Self {
        Self { signature }
    }

    /// Return the detached server transcript signature.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Packet {
    /// Server gives parameters, but unsigned.
    ServerHello(ServerHello),

    /// Client requests the server's full `ConnSign` public key, unsigned.
    RequestServerPubkey,

    /// Server provides its full `ConnSign` public key, unsigned.
    ServerPubkey(ServerPubkey),

    /// Client gives parameters, signed.
    ///
    /// Signed with connection signer.
    ClientHello(ClientHello),

    /// Server completes the handshake with a detached signature over the
    /// concatenated `ServerHello` and `ClientHello` packet bytes.
    ServerComplete(ServerComplete),

    /// Renew packet signing key.
    // Rekey,

    /// User payload in either direction.
    ///
    /// Signed with the packet key.
    Payload(Vec<u8>),

    /// Authenticated end of the sender's byte stream.
    Eof,
}

impl Packet {
    /// Serialize an unsigned packet into the wire format.
    ///
    /// `ServerHello`, `RequestServerPubkey`, `ServerPubkey`, and
    /// `ServerComplete` are emitted unsigned.
    ///
    /// `ServerComplete` contains a signature, but its byte contents are not
    /// signed.
    pub fn serialize_unsigned(&self) -> Result<Vec<u8>> {
        match self {
            Packet::ServerHello(hello) => {
                let body = encode_server_hello(hello);
                let mut out = Vec::with_capacity(1 + body.len());
                out.push(PACKET_TYPE_SERVER_HELLO);
                out.extend(body);
                Ok(out)
            }
            Packet::RequestServerPubkey => Ok(vec![PACKET_TYPE_REQUEST_SERVER_PUBKEY]),
            Packet::ServerPubkey(server_pubkey) => {
                let mut out = Vec::with_capacity(1 + server_pubkey.0.len());
                out.push(PACKET_TYPE_SERVER_PUBKEY);
                out.extend(&server_pubkey.0);
                Ok(out)
            }
            Packet::ServerComplete(complete) => {
                let mut out = Vec::with_capacity(1 + complete.signature.len());
                out.push(PACKET_TYPE_SERVER_COMPLETE);
                out.extend(&complete.signature);
                Ok(out)
            }
            Packet::ClientHello(_) => bail!("ClientHello requires a ConnSign signer"),
            Packet::Payload(_) => bail!("Payload requires a PacketSign signer"),
            Packet::Eof => bail!("EOF requires a PacketSign signer"),
        }
    }

    /// Serialize a `ClientHello` with a `ConnSign` signer and an implicit
    /// server challenge.
    pub async fn serialize_conn_signed(
        &self,
        signer: &ConnSign,
        server_hello: &[u8],
    ) -> Result<Vec<u8>> {
        let Self::ClientHello(hello) = self else {
            bail!("expected ClientHello")
        };
        let body = encode_client_hello(hello);
        let proof = signer
            .prove(Role::Client, &[server_hello, &body].concat())
            .await?;
        Ok([&[PACKET_TYPE_CLIENT_HELLO][..], &body, &proof].concat())
    }

    /// Serialize a payload or EOF with a `PacketSign` signer.
    pub fn serialize_packet_signed(&self, signer: &PacketSign) -> Result<Vec<u8>> {
        match self {
            Packet::Payload(data) => Ok(serialize_packet_signed(PACKET_TYPE_PAYLOAD, data, signer)),
            Packet::Eof => Ok(serialize_packet_signed(PACKET_TYPE_EOF, &[], signer)),
            _ => bail!("expected Payload or EOF for packet signing"),
        }
    }

    /// Parse a packet from the wire format, using external verifiers when the
    /// packet does not carry its own verification key.
    pub fn deserialize(
        data: &[u8],
        server_hello: Option<&[u8]>,
        conn_verifier: Option<&ConnVerify>,
        packet_verifier: Option<&mut PacketVerify>,
    ) -> Result<Self> {
        let (&packet_type, rest) = data
            .split_first()
            .ok_or_else(|| anyhow!("packet is empty"))?;
        match packet_type {
            PACKET_TYPE_SERVER_HELLO => Ok(Packet::ServerHello(decode_server_hello(rest)?)),
            PACKET_TYPE_REQUEST_SERVER_PUBKEY => {
                ensure!(rest.is_empty(), "request server pubkey has trailing bytes");
                Ok(Packet::RequestServerPubkey)
            }
            PACKET_TYPE_SERVER_PUBKEY => Ok(Packet::ServerPubkey(ServerPubkey(rest.to_vec()))),
            PACKET_TYPE_CLIENT_HELLO => {
                let hello = Self::peek_client_hello(data)?;
                let server = server_hello.context("missing ServerHello")?;
                let verifier = conn_verifier.context("missing client verifier")?;
                let (body, proof) = rest.split_at(CLIENT_HELLO_LEN);
                ensure!(
                    verifier.verify(Role::Client, &[server, body].concat(), proof),
                    "connection signature verification failed"
                );
                Ok(Packet::ClientHello(hello))
            }
            PACKET_TYPE_SERVER_COMPLETE => {
                Ok(Packet::ServerComplete(decode_server_complete(rest)?))
            }
            PACKET_TYPE_PAYLOAD => {
                let verifier = packet_verifier.ok_or_else(|| anyhow!("missing packet verifier"))?;
                Ok(Packet::Payload(verify_packet_signed(
                    packet_type,
                    rest,
                    verifier,
                )?))
            }
            PACKET_TYPE_EOF => {
                ensure!(
                    rest.len() == crate::ED25519_SIGNATURE_LEN,
                    "invalid EOF length"
                );
                let verifier = packet_verifier.ok_or_else(|| anyhow!("missing packet verifier"))?;
                verify_packet_signed(packet_type, rest, verifier)?;
                Ok(Packet::Eof)
            }
            other => bail!("unknown packet type {other}"),
        }
    }

    /// Parse a `ClientHello` from wire bytes without verifying its signature.
    pub(crate) fn peek_client_hello(data: &[u8]) -> Result<ClientHello> {
        let (&packet_type, rest) = data
            .split_first()
            .ok_or_else(|| anyhow!("packet is empty"))?;
        ensure!(
            packet_type == PACKET_TYPE_CLIENT_HELLO,
            "expected ClientHello, got packet type {packet_type}"
        );
        let (body, proof) = rest
            .split_at_checked(CLIENT_HELLO_LEN)
            .context("truncated ClientHello")?;
        check_proof_len(proof)?;
        decode_client_hello(body)
    }

    /// Return the packet type byte from wire bytes.
    pub(crate) fn peek_type(data: &[u8]) -> Result<u8> {
        data.first()
            .copied()
            .ok_or_else(|| anyhow!("packet is empty"))
    }
}

/// Sign a payload packet body and prefix the packet type byte.
fn serialize_packet_signed(packet_type: u8, body: &[u8], signer: &PacketSign) -> Vec<u8> {
    let signed = signer.sign(packet_type, body);
    let mut out = Vec::with_capacity(1 + signed.len());
    out.push(packet_type);
    out.extend(signed);
    out
}

/// Verify a payload wire body and return owned message bytes for further
/// parsing.
fn verify_packet_signed(
    packet_type: u8,
    data: &[u8],
    verifier: &mut PacketVerify,
) -> Result<Vec<u8>> {
    verifier
        .verify(packet_type, data)
        .map(std::borrow::Cow::into_owned)
        .ok_or_else(|| anyhow!("packet signature verification failed"))
}

/// Encode a server hello body with the server challenge and both public keys.
#[must_use]
fn encode_server_hello(hello: &ServerHello) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        SERVER_HELLO_MAGIC.len()
            + 1
            + std::mem::size_of::<u64>()
            + SHA256_DIGEST_LEN
            + ED25519_PUBLIC_KEY_LEN,
    );
    out.extend(SERVER_HELLO_MAGIC);
    out.push(SERVER_HELLO_VERSION);
    out.extend(hello.unique.to_be_bytes());
    out.extend(hello.conn_sign_public_key_sha256);
    out.extend(hello.packet_sign_public_key);
    out
}

/// Decode a server hello body.
fn decode_server_hello(data: &[u8]) -> Result<ServerHello> {
    let (magic, rest) = take_fixed::<{ SERVER_HELLO_MAGIC.len() }>(data)?;
    ensure!(
        magic == *SERVER_HELLO_MAGIC,
        "server hello magic {magic:?} != {SERVER_HELLO_MAGIC:?}"
    );
    let (version, rest) = take_fixed::<1>(rest)?;
    ensure!(
        version[0] == SERVER_HELLO_VERSION,
        "unsupported server hello version {:#04x}",
        version[0]
    );
    let (unique, rest) = take_u64(rest)?;
    let (conn_sign_public_key_sha256, rest) = take_fixed::<SHA256_DIGEST_LEN>(rest)?;
    let (packet_sign_public_key, rest) = take_fixed::<ED25519_PUBLIC_KEY_LEN>(rest)?;
    ensure!(rest.is_empty(), "server hello has trailing bytes");
    Ok(ServerHello::new(
        unique,
        conn_sign_public_key_sha256,
        packet_sign_public_key,
    ))
}

/// Encode a client hello body with the client challenge and both public keys.
#[must_use]
fn encode_client_hello(hello: &ClientHello) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(std::mem::size_of::<u64>() + SHA256_DIGEST_LEN + ED25519_PUBLIC_KEY_LEN);
    out.extend(hello.unique.to_be_bytes());
    out.extend(hello.conn_sign_public_key_sha256);
    out.extend(hello.packet_sign_public_key);
    out
}

/// Decode a client hello body.
fn decode_client_hello(data: &[u8]) -> Result<ClientHello> {
    let (unique, rest) = take_u64(data)?;
    let (conn_sign_public_key_sha256, rest) = take_fixed::<SHA256_DIGEST_LEN>(rest)?;
    let (packet_sign_public_key, rest) = take_fixed::<ED25519_PUBLIC_KEY_LEN>(rest)?;
    ensure!(rest.is_empty(), "client hello has trailing bytes");
    Ok(ClientHello::new(
        unique,
        conn_sign_public_key_sha256,
        packet_sign_public_key,
    ))
}

/// Decode a detached server-complete signature payload.
fn decode_server_complete(data: &[u8]) -> Result<ServerComplete> {
    check_proof_len(data)?;
    Ok(ServerComplete::new(data.to_vec()))
}

fn check_proof_len(data: &[u8]) -> Result<()> {
    ensure!(valid_proof_len(data.len()), "invalid signature length");
    Ok(())
}

/// Decode a fixed-width, big-endian `u64` and return the remaining bytes.
fn take_u64(data: &[u8]) -> Result<(u64, &[u8])> {
    ensure!(
        data.len() >= std::mem::size_of::<u64>(),
        "expected at least {} bytes, got {}",
        std::mem::size_of::<u64>(),
        data.len()
    );
    let (head, rest) = data.split_at(std::mem::size_of::<u64>());
    let bytes: [u8; std::mem::size_of::<u64>()] = head
        .try_into()
        .map_err(|_| anyhow!("failed to decode u64"))?;
    Ok((u64::from_be_bytes(bytes), rest))
}

/// Take a fixed-width byte array and return the remaining bytes.
fn take_fixed<const N: usize>(data: &[u8]) -> Result<([u8; N], &[u8])> {
    ensure!(
        data.len() >= N,
        "expected at least {} bytes, got {}",
        N,
        data.len()
    );
    let (head, rest) = data.split_at(N);
    let bytes: [u8; N] = head
        .try_into()
        .map_err(|_| anyhow!("failed to decode fixed-width bytes"))?;
    Ok((bytes, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnSign, ED25519_SIGNATURE_LEN, PacketSign, PacketVerify, sha256_bytes};

    fn test_server_hello(conn_sign: &ConnSign, packet_sign: &PacketSign) -> Result<ServerHello> {
        let conn_sign_public_key = conn_sign.public_key_bytes()?;
        Ok(ServerHello::new(
            0x0123_4567_89ab_cdef,
            sha256_bytes(&conn_sign_public_key),
            packet_sign.public_key_bytes(),
        ))
    }

    fn test_client_hello(conn_sign: &ConnSign, packet_sign: &PacketSign) -> Result<ClientHello> {
        let conn_sign_public_key = conn_sign.public_key_bytes()?;
        Ok(ClientHello::new(
            0x0123_4567_89ab_cdef,
            sha256_bytes(&conn_sign_public_key),
            packet_sign.public_key_bytes(),
        ))
    }

    /// Verify that a payload body is signed correctly.
    fn verify_packet_wire_body(
        verifier: &mut PacketVerify,
        packet_type: u8,
        encoded: &[u8],
        body: &[u8],
    ) {
        assert_eq!(encoded[0], packet_type);
        let verified = verifier.verify(packet_type, &encoded[1..]).unwrap();
        assert_eq!(verified.as_ref(), body);
    }

    #[test]
    fn packetsign() -> Result<()> {
        let msg = b"hello, world";
        let signer = PacketSign::new()?;
        let signed = signer.sign(PACKET_TYPE_PAYLOAD, msg);
        signer
            .verifier()
            .verify(PACKET_TYPE_PAYLOAD, &signed)
            .unwrap();
        Ok(())
    }

    #[test]
    fn packet_round_trip_server_hello() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let packet_sign = PacketSign::new()?;
        let packet = Packet::ServerHello(test_server_hello(&conn_sign, &packet_sign)?);
        let encoded = packet.serialize_unsigned()?;
        assert_eq!(Packet::deserialize(&encoded, None, None, None)?, packet);
        Ok(())
    }

    #[test]
    fn packet_round_trip_request_server_pubkey() -> Result<()> {
        let encoded = Packet::RequestServerPubkey.serialize_unsigned()?;
        assert_eq!(
            Packet::deserialize(&encoded, None, None, None)?,
            Packet::RequestServerPubkey
        );
        Ok(())
    }

    #[test]
    fn packet_round_trip_server_pubkey() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let packet = Packet::ServerPubkey(ServerPubkey(conn_sign.public_key_bytes()?.clone()));
        let encoded = packet.serialize_unsigned()?;
        assert_eq!(Packet::deserialize(&encoded, None, None, None)?, packet);
        Ok(())
    }

    #[tokio::test]
    async fn packet_round_trip_client_hello() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let packet_sign = PacketSign::new()?;
        let conn_verify = conn_sign.verifier()?;
        let server_unique = b"server hello";
        let hello = test_client_hello(&conn_sign, &packet_sign)?;
        let packet = Packet::ClientHello(hello.clone());
        let encoded = packet
            .serialize_conn_signed(&conn_sign, server_unique)
            .await?;
        assert_eq!(
            Packet::deserialize(&encoded, Some(server_unique), Some(&conn_verify), None)?,
            packet
        );
        Ok(())
    }

    #[tokio::test]
    async fn client_hello_rejects_wrong_server_unique() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let packet_sign = PacketSign::new()?;
        let conn_verify = conn_sign.verifier()?;
        let packet = Packet::ClientHello(test_client_hello(&conn_sign, &packet_sign)?);
        let encoded = packet
            .serialize_conn_signed(&conn_sign, b"server hello")
            .await?;
        let err = Packet::deserialize(
            &encoded,
            Some(b"another server hello"),
            Some(&conn_verify),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("signature verification failed"));
        Ok(())
    }

    #[tokio::test]
    async fn packet_round_trip_server_complete() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let signature = conn_sign
            .prove(Role::Server, b"server-hello||client-hello")
            .await?;
        let packet = Packet::ServerComplete(ServerComplete::new(signature.clone()));
        let encoded = packet.serialize_unsigned()?;
        assert_eq!(encoded[0], PACKET_TYPE_SERVER_COMPLETE);
        assert_eq!(&encoded[1..], signature.as_slice());
        assert_eq!(Packet::deserialize(&encoded, None, None, None)?, packet);
        Ok(())
    }

    #[test]
    fn packet_round_trip_payload() -> Result<()> {
        let packet_sign = PacketSign::new()?;
        let mut packet_verify = packet_sign.verifier();
        let packet = Packet::Payload(vec![1, 2, 3, 4, 5]);
        let encoded = packet.serialize_packet_signed(&packet_sign)?;
        verify_packet_wire_body(
            &mut packet_verify,
            PACKET_TYPE_PAYLOAD,
            &encoded,
            &[1, 2, 3, 4, 5],
        );
        assert_eq!(
            Packet::deserialize(&encoded, None, None, Some(&mut packet_sign.verifier()))?,
            packet
        );
        Ok(())
    }

    #[test]
    fn server_hello_serialize_does_not_sign() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let packet_sign = PacketSign::new()?;
        let hello = test_server_hello(&conn_sign, &packet_sign)?;
        let packet = Packet::ServerHello(hello.clone());
        let encoded = packet.serialize_unsigned()?;
        let mut expected = vec![PACKET_TYPE_SERVER_HELLO];
        expected.extend(encode_server_hello(&hello));
        assert_eq!(encoded, expected);
        Ok(())
    }

    #[test]
    fn packet_deserialize_rejects_truncated_hello() {
        let err = Packet::deserialize(&[PACKET_TYPE_SERVER_HELLO, 1, 2, 3], None, None, None)
            .unwrap_err();
        assert!(err.to_string().contains("expected at least 4 bytes"));
    }

    #[test]
    fn packet_deserialize_rejects_invalid_server_hello_header() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let packet_sign = PacketSign::new()?;
        let hello = test_server_hello(&conn_sign, &packet_sign)?;
        let mut encoded = Packet::ServerHello(hello).serialize_unsigned()?;
        encoded[1] = b'B';
        let err = Packet::deserialize(&encoded, None, None, None).unwrap_err();
        assert!(err.to_string().contains("server hello magic"));
        encoded[1] = b'A';
        encoded[5] = 1;
        let err = Packet::deserialize(&encoded, None, None, None).unwrap_err();
        assert!(err.to_string().contains("unsupported server hello version"));
        Ok(())
    }

    #[test]
    fn eof_authenticates_type_and_position() -> Result<()> {
        let signer = PacketSign::new()?;
        let mut verifier = signer.verifier();
        let keepalive = Packet::Payload(vec![]).serialize_packet_signed(&signer)?;
        let eof = Packet::Eof.serialize_packet_signed(&signer)?;
        let mut relabeled = keepalive.clone();
        relabeled[0] = PACKET_TYPE_EOF;
        assert!(Packet::deserialize(&relabeled, None, None, Some(&mut verifier)).is_err());
        assert!(Packet::deserialize(&eof, None, None, Some(&mut verifier)).is_err());
        Packet::deserialize(&keepalive, None, None, Some(&mut verifier))?;
        assert_eq!(
            Packet::deserialize(&eof, None, None, Some(&mut verifier))?,
            Packet::Eof,
        );
        Ok(())
    }

    #[tokio::test]
    async fn packet_deserialize_rejects_truncated_server_complete() -> Result<()> {
        let conn_sign = ConnSign::new()?;
        let mut signature = conn_sign
            .prove(Role::Server, b"server-hello||client-hello")
            .await?;
        signature.pop();
        let mut packet = vec![PACKET_TYPE_SERVER_COMPLETE];
        packet.extend(signature);
        let err = Packet::deserialize(&packet, None, None, None).unwrap_err();
        assert!(err.to_string().contains("signature length"));
        Ok(())
    }

    #[test]
    fn packet_deserialize_rejects_invalid_signature() -> Result<()> {
        let packet_sign = PacketSign::new()?;
        let mut encoded = Packet::Payload(vec![1, 2, 3]).serialize_packet_signed(&packet_sign)?;
        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;
        let mut verifier = packet_sign.verifier();
        let err = Packet::deserialize(&encoded, None, None, Some(&mut verifier)).unwrap_err();
        assert!(err.to_string().contains("signature verification failed"));
        Ok(())
    }

    #[test]
    fn packet_deserialize_requires_payload_verifier() -> Result<()> {
        let packet_sign = PacketSign::new()?;
        let encoded = Packet::Payload(vec![1, 2, 3]).serialize_packet_signed(&packet_sign)?;
        let err = Packet::deserialize(&encoded, None, None, None).unwrap_err();
        assert!(err.to_string().contains("missing packet verifier"));
        Ok(())
    }

    #[test]
    fn packet_deserialize_rejects_replayed_payload() -> Result<()> {
        let packet_sign = PacketSign::new()?;
        let mut packet_verify = packet_sign.verifier();
        let encoded = Packet::Payload(vec![1, 2, 3]).serialize_packet_signed(&packet_sign)?;

        assert_eq!(
            Packet::deserialize(&encoded, None, None, Some(&mut packet_verify))?,
            Packet::Payload(vec![1, 2, 3])
        );

        let err = Packet::deserialize(&encoded, None, None, Some(&mut packet_verify)).unwrap_err();
        assert!(err.to_string().contains("signature verification failed"));
        Ok(())
    }

    #[test]
    fn packet_deserialize_rejects_out_of_order_payload() -> Result<()> {
        let packet_sign = PacketSign::new()?;
        let mut packet_verify = packet_sign.verifier();
        let first = Packet::Payload(vec![1]).serialize_packet_signed(&packet_sign)?;
        let second = Packet::Payload(vec![2]).serialize_packet_signed(&packet_sign)?;

        let err = Packet::deserialize(&second, None, None, Some(&mut packet_verify)).unwrap_err();
        assert!(err.to_string().contains("signature verification failed"));

        assert_eq!(
            Packet::deserialize(&first, None, None, Some(&mut packet_verify))?,
            Packet::Payload(vec![1])
        );
        Ok(())
    }

    #[test]
    fn verify_rejects_short_signatures() -> Result<()> {
        let packet_sign = PacketSign::new()?;
        assert!(
            packet_sign
                .verifier()
                .verify(PACKET_TYPE_PAYLOAD, &[0; ED25519_SIGNATURE_LEN - 1])
                .is_none()
        );

        let conn_sign = ConnSign::new()?;
        assert!(!conn_sign.verifier()?.verify(Role::Client, b"msg", &[]));
        Ok(())
    }
}
