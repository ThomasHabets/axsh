use std::pin::Pin;
use std::task::{Context, Poll};

use log::debug;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    ClientHello, ConnSign, ConnVerify, Packet, PacketSign, PacketVerify, ServerHello,
    format_sha256_digest, hdlc, random_u64, sha256_bytes, transport::PayloadStream,
};

/// Builder for [`ClientStream`].
pub struct ClientStreamBuilder {
    handshake_timeout: std::time::Duration,
}

impl Default for ClientStreamBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientStreamBuilder {
    /// Create new builder. This is how you create a [`ClientStream`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            handshake_timeout: crate::DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Set handshake timeout manually. Default is
    /// [`crate::DEFAULT_HANDSHAKE_TIMEOUT`].
    #[must_use]
    pub fn handshake_timeout(mut self, t: std::time::Duration) -> Self {
        self.handshake_timeout = t;
        self
    }

    /// Complete the client handshake over `stream` after looking up or requesting the server public key.
    ///
    /// # Arguments
    ///
    /// * `stream`: The underlying stream, like AGW or TCP stream.
    /// * `conn_sign`: The connection signer for client to server
    ///   authentication.
    /// * `lookup_server_pubkey`: sha256 -> server pubkey cache lookup callback.
    /// * `accept_server_pubkey`: server pubkey verification.
    ///
    /// ## Look up server pubkey
    ///
    /// The application can use this callback to speed up the handshake, by
    /// providing the pubkey. ML-DSA-44 keys are 1312 bytes, so a cache hit here
    /// saves almost 9 seconds at 1200bps.
    ///
    /// If this function returns `None`, it falls back to downloading the full
    /// public key from the server.
    ///
    /// If this function returns `Some`, then this is the only server key
    /// allowed.
    ///
    /// ## Accept server pubkey
    ///
    /// This callback can be used to implement a `known_hosts` "do you accept
    /// this key" check.
    ///
    /// This callback doesn't need to check that the key returned by
    /// `lookup_server_pubkey` is actually the one used.
    ///
    /// Cancel safe, because if cancelled, the underlying stream is dropped too.
    pub async fn build<T, Lookup, AcceptCheck>(
        &self,
        stream: T,
        conn_sign: ConnSign,
        lookup_server_pubkey: Lookup,
        accept_server_pubkey: AcceptCheck,
    ) -> std::io::Result<ClientStream<T>>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        Lookup: FnOnce(&ServerHello) -> std::io::Result<Option<Vec<u8>>>,
        AcceptCheck: FnOnce(&ServerHello, &[u8]) -> std::io::Result<()>,
    {
        ClientStream::new_with_server_pubkey_lookup_timeout(
            stream,
            conn_sign,
            lookup_server_pubkey,
            accept_server_pubkey,
            self.handshake_timeout,
        )
        .await
    }
}

/// Wrap an async byte stream with the client handshake and payload packet transport.
pub struct ClientStream<T> {
    server_hello: ServerHello,
    transport: PayloadStream<T>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> ClientStream<T> {
    async fn new_with_server_pubkey_lookup_timeout<Lookup, AcceptCheck>(
        stream: T,
        conn_sign: ConnSign,
        lookup_server_pubkey: Lookup,
        accept_server_pubkey: AcceptCheck,
        handshake_timeout: std::time::Duration,
    ) -> std::io::Result<Self>
    where
        Lookup: FnOnce(&ServerHello) -> std::io::Result<Option<Vec<u8>>>,
        AcceptCheck: FnOnce(&ServerHello, &[u8]) -> std::io::Result<()>,
    {
        tokio::time::timeout(
            handshake_timeout,
            Self::new_with_server_pubkey_lookup_inner(
                stream,
                conn_sign,
                lookup_server_pubkey,
                accept_server_pubkey,
            ),
        )
        .await
        .map_err(|_| crate::handshake_timeout_error(handshake_timeout))?
    }

    #[allow(clippy::too_many_lines)]
    async fn new_with_server_pubkey_lookup_inner<Lookup, AcceptCheck>(
        mut stream: T,
        conn_sign: ConnSign,
        lookup_server_pubkey: Lookup,
        accept_server_pubkey: AcceptCheck,
    ) -> std::io::Result<Self>
    where
        Lookup: FnOnce(&ServerHello) -> std::io::Result<Option<Vec<u8>>>,
        AcceptCheck: FnOnce(&ServerHello, &[u8]) -> std::io::Result<()>,
    {
        // Read ServerHello.
        let frame = hdlc::read_frame_async(&mut stream).await?;
        let server_hello_wire = hdlc::decode(&frame).map_err(std::io::Error::other)?;
        let packet = Packet::deserialize(&server_hello_wire, None, None, None)
            .map_err(std::io::Error::other)?;
        let Packet::ServerHello(server_hello) = packet else {
            return Err(std::io::Error::other(format!(
                "expected ServerHello, got {packet:?}"
            )));
        };
        debug!(
            "axsh: Received ServerHello ({} bytes): server_unique={}, conn_key={}, packet_key={} bytes",
            server_hello_wire.len(),
            server_hello.unique(),
            format_sha256_digest(&server_hello.conn_sign_public_key_sha256()),
            server_hello.packet_sign_public_key().len()
        );

        // Get server connection public key from cache or by requesting it.
        let server_conn_sign_public_key =
            if let Some(public_key) = lookup_server_pubkey(&server_hello)? {
                debug!(
                    "axsh: Server key matching {} found in cache",
                    format_sha256_digest(&server_hello.conn_sign_public_key_sha256()),
                );
                public_key
            } else {
                debug!(
                    "axsh: Requesting key matching {}",
                    format_sha256_digest(&server_hello.conn_sign_public_key_sha256()),
                );

                // Request public key.
                let request = Packet::RequestServerPubkey
                    .serialize_unsigned()
                    .map_err(std::io::Error::other)?;
                debug!(
                    "axsh: Sending RequestServerPubkey ({} bytes)",
                    request.len()
                );
                stream.write_all(&hdlc::encode(&request)).await?;
                stream.flush().await?;

                // Retrieve public key.
                let frame = hdlc::read_frame_async(&mut stream).await?;
                let wire = hdlc::decode(&frame).map_err(std::io::Error::other)?;
                let packet =
                    Packet::deserialize(&wire, None, None, None).map_err(std::io::Error::other)?;
                let Packet::ServerPubkey(server_pubkey) = packet else {
                    return Err(std::io::Error::other(format!(
                        "expected ServerPubkey, got {packet:?}"
                    )));
                };
                debug!("axsh: Receiver ServerPubkey ({} bytes)", wire.len());
                server_pubkey.0.clone()
            };

        // Confirm that we actually got the public key mentioned in `ServerHello`.
        {
            let hash = sha256_bytes(&server_conn_sign_public_key);
            if server_hello.conn_sign_public_key_sha256() != hash {
                return Err(std::io::Error::other(format!(
                    "server ConnSign key hash does not match ServerHello digest (presented {})",
                    format_sha256_digest(&server_hello.conn_sign_public_key_sha256())
                )));
            }
        }

        let server_conn_verify = ConnVerify::new(server_conn_sign_public_key.clone());
        let server_packet_verify = PacketVerify::new(server_hello.packet_sign_public_key());

        // Generate packet signing keypair for client.
        let packet_sign = PacketSign::new().map_err(std::io::Error::other)?;
        let client_conn_sign_public_key = conn_sign
            .public_key_bytes()
            .map_err(std::io::Error::other)?;

        // Reply with ClientHello.
        let packet = Packet::ClientHello(ClientHello::new(
            random_u64()?,
            sha256_bytes(&client_conn_sign_public_key),
            packet_sign.public_key_bytes(),
        ));
        let client_hello_wire = packet
            .serialize_conn_signed(&conn_sign, &server_hello_wire)
            .await
            .map_err(std::io::Error::other)?;
        debug!(
            "axsh: Sending ClientHello ({} bytes)",
            client_hello_wire.len()
        );
        let frame = hdlc::encode(&client_hello_wire);
        stream.write_all(&frame).await?;
        stream.flush().await?;

        // Read ServerComplete.
        let frame = hdlc::read_frame_async(&mut stream).await?;
        let wire = hdlc::decode(&frame).map_err(std::io::Error::other)?;
        let packet = Packet::deserialize(&wire, None, None, None).map_err(std::io::Error::other)?;
        match packet {
            Packet::ServerComplete(complete) => {
                debug!(
                    "axsh: Received ServerComplete ({} bytes): signature={} bytes",
                    wire.len(),
                    complete.signature().len()
                );
                let mut transcript = server_hello_wire;
                transcript.extend(&client_hello_wire);
                if !server_conn_verify.verify(
                    crate::Role::Server,
                    &transcript,
                    complete.signature(),
                ) {
                    return Err(std::io::Error::other(
                        "server complete transcript signature verification failed",
                    ));
                }
            }
            other => {
                return Err(std::io::Error::other(format!(
                    "expected ServerComplete, got {other:?}"
                )));
            }
        }

        accept_server_pubkey(&server_hello, &server_conn_sign_public_key)?;
        Ok(Self {
            server_hello,
            transport: PayloadStream::new(stream, packet_sign, server_packet_verify),
        })
    }

    /// Return the negotiated server hello.
    pub fn server_hello(&self) -> &ServerHello {
        &self.server_hello
    }

    /// Queue an empty payload packet as a keepalive.
    ///
    /// Cancellation safe. Either keepalive is queued or it's not.
    pub async fn keepalive(&mut self) -> Result<(), std::io::Error> {
        self.transport.keepalive().await
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().transport.poll_read_payload(cx, buf)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ClientStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.get_mut().transport.poll_write_payload(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().transport.poll_flush_payload(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().transport.poll_shutdown_payload(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::ClientStreamBuilder;
    use crate::{ConnSign, ServerStreamBuilder, sha256_bytes};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn authorized_keys(conn_sign: &ConnSign) -> std::io::Result<HashMap<[u8; 32], Vec<u8>>> {
        let public_key = conn_sign
            .public_key_bytes()
            .map_err(std::io::Error::other)?;
        Ok(HashMap::from([(sha256_bytes(&public_key), public_key)]))
    }

    #[tokio::test]
    async fn client_and_server_streams_handshake_and_transport_payloads() -> std::io::Result<()> {
        for client_hardware in [false, true] {
            for server_hardware in [false, true] {
                let client = if client_hardware {
                    ConnSign::simulated(crate::Role::Client)
                } else {
                    ConnSign::new()
                };
                let server = if server_hardware {
                    ConnSign::simulated(crate::Role::Server)
                } else {
                    ConnSign::new()
                };
                exchange(
                    server.map_err(std::io::Error::other)?,
                    client.map_err(std::io::Error::other)?,
                )
                .await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn software_algorithms_complete_handshake() -> anyhow::Result<()> {
        for algorithm in crate::Algorithm::ALL {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("client.key");
            let client = ConnSign::new_with_algorithm(algorithm)?;
            client.write_to_file(&path)?;
            let loaded = ConnSign::from_file(&path)?;
            let public = client.public_key_bytes()?;
            assert_eq!(loaded.public_key_bytes()?, public);
            assert_eq!(
                crate::parse_authorized_conn_key(&crate::format_authorized_conn_key(&public))?,
                public
            );
            exchange(ConnSign::new_with_algorithm(algorithm)?, loaded).await?;
            exchange(ConnSign::new()?, client).await?;
        }
        Ok(())
    }

    /// Supply two separately enrolled handles for the same physical token.
    #[tokio::test]
    async fn physical_fido2_when_configured() -> anyhow::Result<()> {
        let (client, server) = (
            std::env::var_os("AXSH_TEST_CLIENT_IDENTITY"),
            std::env::var_os("AXSH_TEST_SERVER_IDENTITY"),
        );
        if client.is_none() && server.is_none() {
            return Ok(());
        }
        let device = std::env::var("AXSH_TEST_DEVICE").ok();
        let client = ConnSign::from_file(
            client.ok_or_else(|| anyhow::anyhow!("missing AXSH_TEST_CLIENT_IDENTITY"))?,
        )?
        .for_role(crate::Role::Client, device.clone())?;
        let server = ConnSign::from_file(
            server.ok_or_else(|| anyhow::anyhow!("missing AXSH_TEST_SERVER_IDENTITY"))?,
        )?
        .for_role(crate::Role::Server, device)?;
        anyhow::ensure!(
            matches!(client.public_key_bytes()?[0] % 4, 1 | 3)
                && server.public_key_bytes()?[0] % 4 == 2,
            "expected hardware identities for client and server"
        );
        exchange(ConnSign::new()?, client).await?;
        exchange(server, ConnSign::new()?).await?;
        Ok(())
    }

    async fn exchange(
        server_conn_sign: ConnSign,
        client_conn_sign: ConnSign,
    ) -> std::io::Result<()> {
        let authorized_keys = authorized_keys(&client_conn_sign)?;
        let (server_stream, client_stream) = tokio::io::duplex(4096);
        let expected_server_payloads = [b"server payload one".as_slice(), b"server payload two"];
        let expected_server_key = server_conn_sign
            .public_key_bytes()
            .map_err(std::io::Error::other)?;
        let expected_client_key = client_conn_sign
            .public_key_bytes()
            .map_err(std::io::Error::other)?;

        let server = tokio::spawn(async move {
            let mut server = ServerStreamBuilder::new()
                .build(server_stream, &server_conn_sign, &authorized_keys)
                .await?;
            assert_eq!(
                server.client_hello().conn_sign_public_key_sha256(),
                sha256_bytes(&expected_client_key)
            );

            for payload in expected_server_payloads {
                server.write_all(payload).await?;
                server.flush().await?;
            }

            let mut received = vec![0u8; b"client payload one".len()];
            server.read_exact(&mut received).await?;
            assert_eq!(received, b"client payload one");

            let mut received = vec![0u8; b"client payload two".len()];
            server.read_exact(&mut received).await?;
            assert_eq!(received, b"client payload two");
            Ok::<(), std::io::Error>(())
        });

        let mut client = ClientStreamBuilder::new()
            .build(
                client_stream,
                client_conn_sign,
                |_| Ok(None),
                |_server_hello, key| {
                    if key != expected_server_key {
                        return Err(std::io::Error::other(
                            "server ConnSign key does not match known-hosts entry",
                        ));
                    }
                    Ok(())
                },
            )
            .await?;

        let mut received = vec![0u8; b"server payload one".len()];
        client.read_exact(&mut received).await?;
        assert_eq!(received, b"server payload one");

        let mut received = vec![0u8; b"server payload two".len()];
        client.read_exact(&mut received).await?;
        assert_eq!(received, b"server payload two");

        client.write_all(b"client payload one").await?;
        client.flush().await?;
        client.keepalive().await?;
        client.flush().await?;
        client.write_all(b"client payload two").await?;
        client.flush().await?;
        server.await.expect("server task panicked")?;
        Ok(())
    }

    #[tokio::test]
    async fn client_stream_rejects_unknown_server_key() -> std::io::Result<()> {
        let server_conn_sign = ConnSign::new().map_err(std::io::Error::other)?;
        let client_conn_sign = ConnSign::new().map_err(std::io::Error::other)?;
        let authorized_keys = authorized_keys(&client_conn_sign)?;
        let (server_stream, client_stream) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            ServerStreamBuilder::new()
                .build(server_stream, &server_conn_sign, &authorized_keys)
                .await
                .map(|_| ())
        });

        let Err(err) = ClientStreamBuilder::new()
            .build(
                client_stream,
                client_conn_sign,
                |_| Ok(None),
                |server_hello, key| {
                    assert_eq!(
                        server_hello.conn_sign_public_key_sha256(),
                        crate::sha256_bytes(key)
                    );
                    Err(std::io::Error::other("ServerHello digest mismatched"))
                },
            )
            .await
        else {
            panic!("client accepted unexpected server key")
        };
        assert!(
            err.to_string().contains("ServerHello digest"),
            "unexpected error: {err}"
        );

        server.await.expect("server task panicked")?;
        Ok(())
    }

    #[tokio::test]
    async fn client_stream_handshake_times_out() -> std::io::Result<()> {
        let client_conn_sign = ConnSign::new().map_err(std::io::Error::other)?;
        let (_server_stream, client_stream) = tokio::io::duplex(4096);

        let result = ClientStreamBuilder::new()
            .handshake_timeout(Duration::from_millis(1))
            .build(
                client_stream,
                client_conn_sign,
                |_server_hello| Ok(None),
                |_server_hello, _key| Ok(()),
            )
            .await;
        let Err(err) = result else {
            panic!("client handshake unexpectedly completed")
        };
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        Ok(())
    }

    #[tokio::test]
    async fn server_stream_handshake_times_out() -> std::io::Result<()> {
        let server_conn_sign = ConnSign::new().map_err(std::io::Error::other)?;
        let authorized_keys = HashMap::new();
        let (server_stream, _client_stream) = tokio::io::duplex(4096);

        let result = ServerStreamBuilder::new()
            .handshake_timeout(Duration::from_millis(1))
            .build(server_stream, &server_conn_sign, &authorized_keys)
            .await;
        let Err(err) = result else {
            panic!("server handshake unexpectedly completed")
        };
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        Ok(())
    }

    #[tokio::test]
    async fn client_stream_requests_server_pubkey_when_unknown() -> std::io::Result<()> {
        let server_conn_sign = ConnSign::new().map_err(std::io::Error::other)?;
        let expected_server_key = server_conn_sign
            .public_key_bytes()
            .map_err(std::io::Error::other)?;
        let client_conn_sign = ConnSign::new().map_err(std::io::Error::other)?;
        let authorized_keys = authorized_keys(&client_conn_sign)?;
        let (server_stream, client_stream) = tokio::io::duplex(4096);
        let seen_server_key = Arc::new(Mutex::new(None));
        let seen_server_key_for_client = Arc::clone(&seen_server_key);

        let server = tokio::spawn(async move {
            ServerStreamBuilder::new()
                .build(server_stream, &server_conn_sign, &authorized_keys)
                .await
                .map(|_| ())
        });

        let _client = ClientStreamBuilder::new()
            .build(
                client_stream,
                client_conn_sign,
                |_server_hello| Ok(None),
                move |_server_hello, server_pubkey| {
                    *seen_server_key_for_client.lock().expect("poisoned mutex") =
                        Some(server_pubkey.to_vec());
                    Ok(())
                },
            )
            .await?;

        assert_eq!(
            seen_server_key.lock().expect("poisoned mutex").as_deref(),
            Some(expected_server_key.as_slice())
        );

        server.await.expect("server task panicked")?;
        Ok(())
    }
}
