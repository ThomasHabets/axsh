//! Authenticated, **unencrypted** byte streams for amateur radio.
//!
//! <https://github.com/ThomasHabets/axsh>
//!
//! Supply an existing transport implementing `AsyncRead + AsyncWrite + Unpin`,
//! such as a TCP stream or an AX.25 connection from [agw](https://docs.rs/agw/).
//!
//! Each peer uses a [`ConnSign`] identity to authenticate the handshake.
//! See [Security](https://github.com/ThomasHabets/axsh/blob/main/SECURITY.md)
//! and [Protocol](https://github.com/ThomasHabets/axsh/blob/main/PROTOCOL.md).
//!
//! Keys can live in software or on FIDO2 hardware keys, and can be classical
//! key pairs like ed25519, or post-quantum safe like ML-DSA-44.
//!
//! [`ClientStreamBuilder`] takes callbacks to look up and approve the server
//! key.
//!
//! [`ServerStreamBuilder`] takes authorized client keys indexed by hash in the
//! format returned by [`sha256_bytes`].
//!
//! After the handshake, application data is signed by the not post-quantum safe
//! ed25519 in a per connection ephemeral key.
//!
//! The resulting [`ClientStream`] and [`ServerStream`] sign writes and verify
//! reads. Call `shutdown()` to send authenticated EOF; you can still read the
//! peer's response after calling `shutdown()`. A premature close is detectable
//! as an error by the other end.
//!
//! The examples use trusted public keys exported with `axsh-pubkey`. For key
//! generation and the `axsh` and `axshd` binaries, see the [command-line
//! guide](https://github.com/ThomasHabets/axsh/blob/main/README.md).
//!
//! ## Example client
//!
//! This client pins the server identity to a trusted copy of `server.pub`.
//!
//! ```no_run
//! # #[tokio::main]
//! # async fn main() -> anyhow::Result<()> {
//! # use tokio::io::AsyncWriteExt;
//! let tcp = tokio::net::TcpStream::connect("localhost:1234").await?;
//!
//! let conn_sign = axsh::ConnSign::from_file("client.key")?;
//! let expected = std::fs::read_to_string("server.pub")?;
//! let expected = axsh::parse_authorized_conn_key(expected.trim())?;
//! let mut stream = axsh::ClientStreamBuilder::new().build(
//!     tcp,
//!     conn_sign,
//!     // Server pubkey lookup.
//!     //
//!     // Supply the pinned key instead of requesting it over the link.
//!     // Note that we did not even inspect the `ServerHello` in this case.
//!     //
//!     // Returning `Ok(None)` requests the key over the link, which is slow.
//!     move |_serverhello| Ok(Some(expected)),
//!     // Verify further things about the key, or write to `known_hosts`.
//!     //
//!     // The handshake must already prove possession of that key, and that
//!     // it's the key from the line above, so nothing more needs to be done
//!     // in this example.
//!     |_serverhello, _server_pubkey| Ok(()),
//! ).await?;
//! stream.write_all(b"hello world\n").await?;
//! stream.shutdown().await?;
//! tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
//! # Ok::<(), anyhow::Error>(())
//! # }
//! ```
//!
//! ## Example server
//!
//! This server accepts one connection from the client whose public key is
//! stored in `authorized_keys` in the format printed by `axsh-pubkey`.
//!
//! ```no_run
//! # #[tokio::main]
//! # async fn main() -> anyhow::Result<()> {
//! use std::collections::HashMap;
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//!
//! let conn_sign = axsh::ConnSign::from_file("server.key")?;
//! let client_key = std::fs::read_to_string("authorized_keys")?;
//! let client_key = axsh::parse_authorized_conn_key(client_key.trim())?;
//! let authorized_keys = HashMap::from([(axsh::sha256_bytes(&client_key), client_key)]);
//!
//! let listener = tokio::net::TcpListener::bind("localhost:1234").await?;
//! let (tcp, _) = listener.accept().await?;
//! let mut stream = axsh::ServerStreamBuilder::new()
//!     .build(tcp, &conn_sign, &authorized_keys)
//!     .await?;
//!
//! let mut message = String::new();
//! stream.read_to_string(&mut message).await?;
//! print!("{message}");
//! stream.shutdown().await?;
//! # Ok(())
//! # }
//! ```
#![allow(clippy::similar_names)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::unnecessary_debug_formatting)]

use std::cell::Cell;

// TODO: replace with thiserror.
use anyhow::{Result, bail};
use aws_lc_rs::{
    digest,
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use clap::ValueEnum;
use log::warn;

mod base64;
mod client;
mod composite;
mod fido2;
mod identity;
use identity::ConnVerify;
pub use identity::{Algorithm, ConnSign, Role};
mod hdlc;
mod packet;
mod server;
mod transport;
use base64::{decode_base64, encode_base64};
pub use client::{ClientStream, ClientStreamBuilder};
pub use fido2::{fido2_algorithms, fido2_devices};
pub use packet::ServerHello;
use packet::{ClientHello, Packet, ServerComplete, ServerPubkey};
pub use server::{ServerStream, ServerStreamBuilder};

pub(crate) const ED25519_SIGNATURE_LEN: usize = 64;
const ED25519_PUBLIC_KEY_LEN: usize = 32;
#[doc(hidden)]
pub const SHA256_DIGEST_LEN: usize = 32;
macro_rules! key_kinds {
    ($algorithm:literal, $version:literal) => {
        [
            concat!("axsh-", $algorithm, "-", $version),
            concat!("axsh-fido2-client-", $algorithm, "-", $version),
            concat!("axsh-fido2-server-", $algorithm, "-", $version),
            concat!("axsh-fido2-client-uv-", $algorithm, "-", $version),
        ]
    };
}

const CONN_KEY_KINDS: [[&str; 4]; 12] = [
    key_kinds!("mldsa44", "v1"),
    key_kinds!("mldsa44-es256", "draft07"),
    key_kinds!("mldsa65", "v1"),
    key_kinds!("mldsa87", "v1"),
    key_kinds!("es256", "v1"),
    key_kinds!("es384", "v1"),
    key_kinds!("es512", "v1"),
    key_kinds!("eddsa", "v1"),
    key_kinds!("mldsa65-es256", "draft07"),
    key_kinds!("mldsa65-es384", "draft07"),
    key_kinds!("mldsa87-es384", "draft07"),
    key_kinds!("mldsa44-ed25519", "draft07"),
];

/// Text label corresponding to the tag included in the identity fingerprint.
#[must_use]
pub fn conn_key_kind(public_key: &[u8]) -> &'static str {
    public_key
        .first()
        .and_then(|tag| {
            CONN_KEY_KINDS
                .get(usize::from(tag / 4))
                .map(|kinds| kinds[usize::from(tag % 4)])
        })
        .unwrap_or("unknown")
}

/// Limit session idle time to 1h so that an active attacker with a slow quantum
/// computer can't hold the connection open until they can break the
/// `PacketSign` key.
// TODO: Add ability of client to send keepalives.
const MAX_CONNECTION_IDLE: std::time::Duration = std::time::Duration::from_hours(1);

/// Default maximum time allowed for a client/server handshake to complete.
pub const DEFAULT_HANDSHAKE_TIMEOUT: std::time::Duration =
    match parse_duration_const(DEFAULT_HANDSHAKE_TIMEOUT_STR) {
        Ok(duration) => duration,
        Err(_) => panic!("invalid default handshake timeout"),
    };

/// Default maximum time allowed for a client/server handshake to complete.
///
/// This is useful as a visible `default_value` in command line parsing, instead
/// of just referring to an unspecified "default timeout".
pub const DEFAULT_HANDSHAKE_TIMEOUT_STR: &str = "5m";

/// Helper function for use with clap to parse command line durations.
///
/// Bare numbers are seconds. The suffixes `ms`, `s`, `m`, and `h` are also
/// accepted.
pub fn parse_duration(arg: &str) -> anyhow::Result<std::time::Duration> {
    parse_duration_const(arg).map_err(anyhow::Error::msg)
}

/// Parse a duration at compile time using the same syntax as [`parse_duration`].
const fn parse_duration_const(arg: &str) -> Result<std::time::Duration, &'static str> {
    let (digits, seconds_per_unit) = match arg.as_bytes() {
        [digits @ .., b'm', b's'] => (digits, 0),
        [digits @ .., b'm'] => (digits, 60),
        [digits @ .., b'h'] => (digits, 3600),
        bytes => {
            let digits = if let [digits @ .., b's'] = bytes {
                digits
            } else {
                bytes
            };
            (digits, 1)
        }
    };
    let Ok(digits) = std::str::from_utf8(digits) else {
        return Err("invalid duration");
    };
    let Ok(value) = u64::from_str_radix(digits, 10) else {
        return Err("invalid or overflowing duration number");
    };
    if seconds_per_unit == 0 {
        return Ok(std::time::Duration::from_millis(value));
    }
    match value.checked_mul(seconds_per_unit) {
        Some(seconds) => Ok(std::time::Duration::from_secs(seconds)),
        None => Err("duration exceeds maximum seconds"),
    }
}

pub(crate) fn handshake_timeout_error(timeout: std::time::Duration) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("handshake timed out after {timeout:?}"),
    )
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

pub(crate) fn random_u64() -> std::io::Result<u64> {
    let mut bytes = [0u8; 8];
    let mut file = std::fs::File::open("/dev/urandom")?;
    std::io::Read::read_exact(&mut file, &mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

/// Initialize stderr logging with the requested log level.
#[doc(hidden)]
pub fn init_logging(level: LogLevel) -> Result<()> {
    stderrlog::new()
        .verbosity(level as usize)
        .init()
        .map_err(|e| anyhow::anyhow!("failed to initialize logging: {e}"))
}

/// Format a `ConnSign` public key for authorized-keys files.
#[must_use]
pub fn format_authorized_conn_key(public_key: &[u8]) -> String {
    format!(
        "{} {}",
        conn_key_kind(public_key),
        encode_base64(public_key)
    )
}

/// Parse one authorized-keys line for a `ConnSign` public key.
pub fn parse_authorized_conn_key(line: &str) -> Result<Vec<u8>> {
    let (kind, encoded) = line
        .split_once(' ')
        .ok_or_else(|| anyhow::anyhow!("missing key type or key data"))?;
    if !CONN_KEY_KINDS.iter().flatten().any(|name| *name == kind) {
        bail!("unsupported key type {kind}; re-enroll with axsh-keygen");
    }
    let public = decode_base64(encoded)?;
    let actual_kind = conn_key_kind(&public);
    let algorithm = public
        .first()
        .and_then(|tag| identity::tagged_algorithm(*tag))
        .ok_or_else(|| anyhow::anyhow!("unknown public identity tag"))?;
    let expected_len = algorithm.public_len();
    if public.len() != 1 + expected_len || kind != actual_kind {
        bail!("invalid public identity length or mismatched key type");
    }
    Ok(public)
}

/// Format one known-hosts line for a host and `ConnSign` public key.
#[must_use]
pub fn format_known_host(host: &str, public_key: &[u8]) -> String {
    format!("{host} {}", format_authorized_conn_key(public_key))
}

/// Parse one known-hosts line into a host and `ConnSign` public key.
pub fn parse_known_host(line: &str) -> Result<(String, Vec<u8>)> {
    let (host, key) = line
        .split_once(' ')
        .ok_or_else(|| anyhow::anyhow!("missing host or key data"))?;
    if host.is_empty() {
        bail!("missing host");
    }
    Ok((host.to_string(), parse_authorized_conn_key(key)?))
}

/// Fingerprint a blob and format the bytes in OpenSSH style.
#[must_use]
pub fn format_sha256_fingerprint(data: &[u8]) -> String {
    format_sha256_digest(&sha256_bytes(data))
}

/// Format a SHA-256 digest in OpenSSH fingerprint style.
#[must_use]
pub fn format_sha256_digest(digest: &[u8; SHA256_DIGEST_LEN]) -> String {
    let encoded = encode_base64(digest);
    format!("SHA256:{}", encoded.trim_end_matches('='))
}

/// Calculate the SHA-256 digest for bytes.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    digest::digest(&digest::SHA256, data)
        .as_ref()
        .try_into()
        .expect("unexpected SHA-256 digest length")
}

/// Prefix the implicit payload packet counter to bytes for signing.
#[must_use]
fn packet_signature_input(counter: u64, packet_type: u8, data: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(std::mem::size_of::<u64>() + 1 + data.len());
    input.extend(counter.to_be_bytes());
    input.push(packet_type);
    input.extend(data);
    input
}

pub(crate) struct PacketSign {
    key_pair: Ed25519KeyPair,
    sign_counter: Cell<u64>,
}

impl PacketSign {
    /// Generate a fresh Ed25519 keypair for payload packet signing.
    pub(crate) fn new() -> Result<Self> {
        let key_pair = Ed25519KeyPair::generate()?;
        Ok(Self {
            key_pair,
            sign_counter: Cell::new(0),
        })
    }

    /// Return the Ed25519 public key bytes for this signer.
    #[must_use]
    pub(crate) fn public_key_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.key_pair
            .public_key()
            .as_ref()
            .try_into()
            .expect("unexpected Ed25519 public key length")
    }

    /// Sign bytes with the next implicit payload counter and prepend the Ed25519 signature.
    #[must_use]
    pub(crate) fn sign(&self, packet_type: u8, data: &[u8]) -> Vec<u8> {
        let counter = self.sign_counter.get();
        let input = packet_signature_input(counter, packet_type, data);
        let mut sig = self.key_pair.sign(&input).as_ref().to_vec();
        assert_eq!(sig.len(), ED25519_SIGNATURE_LEN);
        sig.extend(data);
        self.sign_counter.set(counter + 1);
        sig
    }

    /// Create a public-only verifier from this signer's public key.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn verifier(&self) -> PacketVerify {
        PacketVerify::new(self.public_key_bytes())
    }
}

pub(crate) struct PacketVerify {
    last_success: std::time::Instant,
    public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    verify_counter: u64,
}

impl PacketVerify {
    /// Create an Ed25519 verifier from a public key.
    #[must_use]
    pub(crate) fn new(public_key: [u8; ED25519_PUBLIC_KEY_LEN]) -> Self {
        Self {
            public_key,
            last_success: std::time::Instant::now(),
            verify_counter: 0,
        }
    }

    /// Verify signed bytes with the stored Ed25519 public key and the next implicit counter.
    #[must_use]
    pub(crate) fn verify<'a>(
        &mut self,
        packet_type: u8,
        data: &'a [u8],
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        if data.len() < ED25519_SIGNATURE_LEN {
            return None;
        }
        if self.last_success.elapsed() > MAX_CONNECTION_IDLE {
            warn!(
                "axsh: Refusing to decode packets after an idle time of more than {MAX_CONNECTION_IDLE:?}"
            );
            return None;
        }
        let (sig, msg) = data.split_at(ED25519_SIGNATURE_LEN);
        let counter = self.verify_counter;
        let input = packet_signature_input(counter, packet_type, msg);
        let public_key = UnparsedPublicKey::new(&ED25519, self.public_key);
        public_key
            .verify(&input, sig.as_ref())
            .map(|()| {
                self.verify_counter = counter + 1;
                self.last_success = std::time::Instant::now();
                std::borrow::Cow::Borrowed(msg)
            })
            .ok()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_handshake_timeout_arg_round_trips() {
        let arg = super::DEFAULT_HANDSHAKE_TIMEOUT_STR;
        assert_eq!(
            super::parse_duration(arg).unwrap(),
            super::DEFAULT_HANDSHAKE_TIMEOUT
        );
    }

    #[test]
    fn duration_overflow() {
        for suffix in ["m", "h"] {
            assert!(super::parse_duration(&format!("{}{suffix}", u64::MAX)).is_err());
        }
        assert_eq!(super::parse_duration("2h").unwrap().as_secs(), 7200);
        assert_eq!(super::parse_duration("5m").unwrap().as_secs(), 300);
    }

    #[test]
    fn duration_milliseconds() {
        assert_eq!(
            super::parse_duration("500ms").unwrap(),
            std::time::Duration::from_millis(500)
        );
    }

    use super::{ConnSign, format_sha256_fingerprint};
    use crate::Role;

    fn unique_test_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time went backwards")
            .as_nanos();
        std::env::temp_dir().join(format!("axsh-{name}-{}-{nanos}.pk8", std::process::id()))
    }

    #[tokio::test]
    async fn connsign_round_trips_through_pkcs8_file() {
        let path = unique_test_path("connsign");
        let original = ConnSign::new().expect("failed to generate signer");
        original
            .write_to_file(&path)
            .expect("failed to write signer");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(&path)
                .expect("failed to stat temp key file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = ConnSign::from_file(&path).expect("failed to load signer");
        let original_public_key = original.public_key_bytes().expect("missing public key");
        let loaded_public_key = loaded.public_key_bytes().expect("missing public key");
        assert_eq!(original_public_key, loaded_public_key);

        let message = b"round-trip";
        let proof = loaded.prove(Role::Client, message).await.unwrap();
        let verifier = original.verifier().unwrap();
        assert!(verifier.verify(Role::Client, message, &proof));
        assert!(!verifier.verify(Role::Server, message, &proof));
        assert!(!verifier.verify(Role::Client, b"other", &proof));
        std::fs::remove_file(path).expect("failed to remove temp key file");
    }

    #[test]
    fn sha256_fingerprint_matches_known_value() {
        assert_eq!(
            format_sha256_fingerprint(b"foo"),
            "SHA256:LCa0a2j/xo/5m0U8HTBBNBNCLXBkg7+g+YpeiGJm564"
        );
    }

    #[test]
    fn default_handshake_equal_duration_to_string() {
        use crate::DEFAULT_HANDSHAKE_TIMEOUT;
        use crate::DEFAULT_HANDSHAKE_TIMEOUT_STR;

        let seconds = DEFAULT_HANDSHAKE_TIMEOUT.as_secs();

        // We could use `jiff` to stringify the `Duration`, but for a compile
        // time constant that's way overkill.
        let s = if DEFAULT_HANDSHAKE_TIMEOUT.subsec_nanos() != 0 {
            format!("{}ms", DEFAULT_HANDSHAKE_TIMEOUT.as_millis())
        } else if seconds != 0 && seconds.is_multiple_of(60) {
            format!("{}m", seconds / 60)
        } else {
            format!("{seconds}s")
        };
        assert_eq!(DEFAULT_HANDSHAKE_TIMEOUT_STR, &s);
    }

    #[test]
    fn default_handshake_equal_string_to_duration() {
        use crate::DEFAULT_HANDSHAKE_TIMEOUT;
        use crate::DEFAULT_HANDSHAKE_TIMEOUT_STR;
        use crate::parse_duration;

        let d = parse_duration(DEFAULT_HANDSHAKE_TIMEOUT_STR).unwrap();
        assert_eq!(d, DEFAULT_HANDSHAKE_TIMEOUT);
    }
}
