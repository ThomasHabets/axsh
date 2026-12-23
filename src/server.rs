use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use log::debug;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    ClientHello, ConnSign, Packet, PacketSign, PacketVerify, SHA256_DIGEST_LEN, ServerComplete,
    ServerHello, ServerPubkey, format_sha256_digest, hdlc,
    packet::{PACKET_TYPE_CLIENT_HELLO, PACKET_TYPE_REQUEST_SERVER_PUBKEY},
    random_u64, sha256_bytes,
    transport::PayloadStream,
};

/// Builder for [`ServerStream`].
pub struct ServerStreamBuilder {
    handshake_timeout: std::time::Duration,
}

impl Default for ServerStreamBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerStreamBuilder {
    /// Create new builder. This is how you create a [`ServerStream`].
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

    /// Build the [`ServerStream`] from an underlying stream, and perform the
    /// handshake.
    ///
    /// Cancel safe, because if cancelled, the underlying stream is dropped too.
    pub async fn build<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: T,
        conn_sign: &ConnSign,
        authorized_keys: &HashMap<[u8; SHA256_DIGEST_LEN], Vec<u8>>,
    ) -> std::io::Result<ServerStream<T>> {
        ServerStream::new_with_handshake_timeout(
            stream,
            conn_sign,
            authorized_keys,
            self.handshake_timeout,
        )
        .await
    }
}

/// Wrap an async byte stream with the server handshake and payload packet transport.
pub struct ServerStream<T> {
    // Currently only used by tests.
    #[allow(unused)]
    client_hello: ClientHello,
    transport: PayloadStream<T>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> ServerStream<T> {
    /// Create builder for [`ServerStream`].
    ///
    /// Due to type annotations, it may be easier to call
    /// [`ServerStreamBuilder::new`] directly.
    #[must_use]
    pub fn builder() -> ServerStreamBuilder {
        ServerStreamBuilder::new()
    }

    /// Complete the server handshake over `stream` with a caller-provided timeout.
    ///
    /// Cancel safe, because if cancelled, the underlying stream is dropped too.
    async fn new_with_handshake_timeout(
        stream: T,
        conn_sign: &ConnSign,
        authorized_keys: &HashMap<[u8; SHA256_DIGEST_LEN], Vec<u8>>,
        handshake_timeout: std::time::Duration,
    ) -> std::io::Result<Self> {
        tokio::time::timeout(
            handshake_timeout,
            Self::new_inner(stream, conn_sign, authorized_keys),
        )
        .await
        .map_err(|_| crate::handshake_timeout_error(handshake_timeout))?
    }

    /// Cancel safe, because if cancelled, the underlying stream is dropped too.
    async fn new_inner(
        mut stream: T,
        conn_sign: &ConnSign,
        authorized_keys: &HashMap<[u8; SHA256_DIGEST_LEN], Vec<u8>>,
    ) -> std::io::Result<Self> {
        let packet_sign = PacketSign::new().map_err(std::io::Error::other)?;
        let unique = random_u64()?;
        let conn_sign_public_key = conn_sign
            .public_key_bytes()
            .map_err(std::io::Error::other)?;
        let conn_sign_public_key_sha256 = sha256_bytes(&conn_sign_public_key);

        // Send ServerHello.
        let packet = Packet::ServerHello(ServerHello::new(
            unique,
            conn_sign_public_key_sha256,
            packet_sign.public_key_bytes(),
        ));
        let server_hello_wire = packet.serialize_unsigned().map_err(std::io::Error::other)?;
        debug!(
            "axshd: Sending ServerHello ({} bytes)",
            server_hello_wire.len()
        );
        stream.write_all(&hdlc::encode(&server_hello_wire)).await?;
        stream.flush().await?;

        // Allow at most one public key request before ClientHello.
        let mut pending_key = Some(conn_sign_public_key);
        let (client_hello_wire, client_hello) = loop {
            let frame = hdlc::read_frame_async(&mut stream).await?;
            let wire = hdlc::decode(&frame).map_err(std::io::Error::other)?;
            match Packet::peek_type(&wire).map_err(std::io::Error::other)? {
                PACKET_TYPE_REQUEST_SERVER_PUBKEY => {
                    let packet = Packet::deserialize(&wire, None, None, None)
                        .map_err(std::io::Error::other)?;
                    let Packet::RequestServerPubkey = packet else {
                        unreachable!("packet type and parsed packet disagreed")
                    };
                    debug!("axsh: Received RequestServerPubkey ({} bytes)", wire.len());
                    let Some(key) = pending_key.take() else {
                        log::warn!("axshd: duplicate RequestServerPubkey; closing connection");
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "duplicate RequestServerPubkey",
                        ));
                    };
                    let packet = Packet::ServerPubkey(ServerPubkey(key));
                    let wire = packet.serialize_unsigned().map_err(std::io::Error::other)?;
                    debug!("axsh: Sending ServerPubkey ({} bytes)", wire.len());
                    stream.write_all(&hdlc::encode(&wire)).await?;
                    stream.flush().await?;
                }
                PACKET_TYPE_CLIENT_HELLO => {
                    let peeked = Packet::peek_client_hello(&wire).map_err(std::io::Error::other)?;
                    let Some(client_conn_sign_public_key) =
                        authorized_keys.get(&peeked.conn_sign_public_key_sha256())
                    else {
                        return Err(std::io::Error::other(
                            "client ConnSign key is not authorized",
                        ));
                    };
                    // We could avoid this clone by moving the key out of
                    // authorized_keys. But it would require a mutable hashmap
                    // be passed in, and it'll only be single digit kB per
                    // connection anyway.
                    let client_conn_verify =
                        crate::ConnVerify::new(client_conn_sign_public_key.clone());
                    let packet = Packet::deserialize(
                        &wire,
                        Some(&server_hello_wire),
                        Some(&client_conn_verify),
                        None,
                    )
                    .map_err(std::io::Error::other)?;
                    let Packet::ClientHello(client_hello) = packet else {
                        unreachable!("packet type and parsed packet disagreed")
                    };
                    break (wire, client_hello);
                }
                other => {
                    return Err(std::io::Error::other(format!(
                        "expected RequestServerPubkey or ClientHello, got packet type {other}"
                    )));
                }
            }
        };
        debug!(
            "axsh: Received ClientHello ({} bytes): server_unique={}, client_unique={}, conn_key={}, packet_key={} bytes",
            client_hello_wire.len(),
            unique,
            client_hello.unique(),
            format_sha256_digest(&client_hello.conn_sign_public_key_sha256()),
            client_hello.packet_sign_public_key().len()
        );
        let client_packet_verify = PacketVerify::new(client_hello.packet_sign_public_key());

        // Send ServerComplete.
        let mut transcript = server_hello_wire;
        transcript.extend(&client_hello_wire);
        let packet = Packet::ServerComplete(ServerComplete::new(
            conn_sign
                .prove(crate::Role::Server, &transcript)
                .await
                .map_err(std::io::Error::other)?,
        ));
        let wire = packet.serialize_unsigned().map_err(std::io::Error::other)?;
        debug!("axsh: Sending ServerComplete ({} bytes)", wire.len());
        stream.write_all(&hdlc::encode(&wire)).await?;
        stream.flush().await?;

        // Connection is now established.

        Ok(Self {
            client_hello,
            transport: PayloadStream::new(stream, packet_sign, client_packet_verify),
        })
    }

    /// Return the negotiated client hello.
    #[cfg(test)]
    pub(crate) fn client_hello(&self) -> &ClientHello {
        &self.client_hello
    }

    /// Queue an empty payload packet as a keepalive.
    ///
    /// Cancellation safe. If cancelled, keepalive is either sent or isn't.
    pub async fn keepalive(&mut self) -> Result<(), std::io::Error> {
        self.transport.keepalive().await
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for ServerStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().transport.poll_read_payload(cx, buf)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ServerStream<T> {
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

#[tokio::test]
async fn duplicate_public_key_request_closes_connection() {
    use tokio::io::AsyncReadExt;

    let (mut client, server) = tokio::io::duplex(8192);
    let key = ConnSign::new().unwrap();
    let request = hdlc::encode(&Packet::RequestServerPubkey.serialize_unsigned().unwrap());
    client.write_all(&request).await.unwrap();
    client.write_all(&request).await.unwrap();
    client.shutdown().await.unwrap();

    let result = ServerStreamBuilder::new()
        .build(server, &key, &HashMap::new())
        .await;
    assert!(matches!(result, Err(e) if e.kind() == std::io::ErrorKind::InvalidData));
    // Only ServerHello and the first ServerPubkey precede EOF.
    hdlc::read_frame_async(&mut client).await.unwrap();
    hdlc::read_frame_async(&mut client).await.unwrap();
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}
