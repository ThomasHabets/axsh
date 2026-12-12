use std::pin::Pin;
use std::task::{Context, Poll, ready};

use log::debug;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{Packet, PacketSign, PacketVerify, hdlc};

// Reserve both flags, worst-case escaping, FCS, packet type and signature.
const MAX_PAYLOAD: usize = (hdlc::MAX_FRAME_SIZE - 2) / 2 - 2 - 1 - crate::ED25519_SIGNATURE_LEN;

#[derive(PartialEq, Eq)]
enum WriteState {
    Open,
    Draining,
    EofQueued,
    EofFlushed,
    Closed,
}

/// Wrap an async byte stream with signed payload packet transport.
///
/// This is a client/server agnostic underlying transport of [`ClientStream`]
/// and [`ServerStream`].
pub(crate) struct PayloadStream<T> {
    stream: T,
    packet_sign: PacketSign,
    peer_packet_verify: PacketVerify,
    frame_reader: hdlc::AsyncFrameReader,
    read_buffer: Vec<u8>,
    read_offset: usize,
    write_buffer: Vec<u8>,
    write_offset: usize,
    read_eof: bool,
    write_state: WriteState,
}

impl<T: AsyncRead + AsyncWrite + Unpin> PayloadStream<T> {
    /// Create a payload transport from an underlying stream and packet keys.
    pub(crate) fn new(
        stream: T,
        packet_sign: PacketSign,
        peer_packet_verify: PacketVerify,
    ) -> Self {
        Self {
            stream,
            packet_sign,
            peer_packet_verify,
            frame_reader: hdlc::AsyncFrameReader::new(),
            read_buffer: Vec::new(),
            read_offset: 0,
            write_buffer: Vec::new(),
            write_offset: 0,
            read_eof: false,
            write_state: WriteState::Open,
        }
    }

    /// Queue an empty payload packet as a keepalive.
    pub(crate) async fn keepalive(&mut self) -> std::io::Result<()> {
        std::future::poll_fn(|cx| self.poll_queue_keepalive(cx)).await
    }

    pub(crate) fn poll_read_payload(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if self.read_eof
            || (self.read_offset == self.read_buffer.len()
                && !ready!(self.poll_fill_read_buffer(cx))?)
        {
            return self.poll_finish_transport(cx);
        }

        let available = self.read_buffer.len() - self.read_offset;
        let to_copy = available.min(buf.remaining());
        buf.put_slice(&self.read_buffer[self.read_offset..self.read_offset + to_copy]);
        self.read_offset += to_copy;
        if self.read_offset == self.read_buffer.len() {
            self.read_buffer.clear();
            self.read_offset = 0;
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_write_payload(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.check_write_open()?;
        ready!(self.poll_drain_write_buffer(cx))?;

        let buf = &buf[..buf.len().min(MAX_PAYLOAD)];
        let packet = Packet::Payload(buf.to_vec());
        let wire = packet
            .serialize_packet_signed(&self.packet_sign)
            .map_err(std::io::Error::other)?;
        self.write_buffer = hdlc::encode(&wire);
        self.write_offset = 0;
        Poll::Ready(Ok(buf.len()))
    }

    pub(crate) fn poll_flush_payload(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.poll_drain_write_buffer(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    pub(crate) fn poll_shutdown_payload(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.write_state == WriteState::Open {
            self.write_state = WriteState::Draining;
        }
        if self.write_state == WriteState::Draining {
            ready!(self.poll_drain_write_buffer(cx))?;
            let wire = Packet::Eof
                .serialize_packet_signed(&self.packet_sign)
                .map_err(std::io::Error::other)?;
            self.write_buffer = hdlc::encode(&wire);
            self.write_state = WriteState::EofQueued;
        }
        if self.write_state == WriteState::EofQueued {
            ready!(self.poll_flush_payload(cx))?;
            self.write_state = WriteState::EofFlushed;
        }
        self.poll_finish_transport(cx)
    }

    // AGW shutdown disconnects both directions. Either half may finish last.
    fn poll_finish_transport(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.read_eof && self.write_state == WriteState::EofFlushed {
            ready!(Pin::new(&mut self.stream).poll_shutdown(cx))?;
            self.write_state = WriteState::Closed;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_fill_read_buffer(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        loop {
            let frame = ready!(
                self.frame_reader
                    .poll_read_frame(cx, Pin::new(&mut self.stream))
            )?;
            let Some(frame) = frame else {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "transport closed before authenticated EOF",
                )));
            };
            let wire = hdlc::decode(&frame).map_err(std::io::Error::other)?;
            let packet = Packet::deserialize(&wire, None, None, Some(&mut self.peer_packet_verify))
                .map_err(std::io::Error::other)?;
            match packet {
                Packet::Eof => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(false));
                }
                Packet::Payload(data) => {
                    if data.is_empty() {
                        debug!("axsh: Received keepalive (0 byte data)");
                        continue;
                    }
                    debug!("axsh: Received Payload: {} bytes", data.len());
                    self.read_buffer = data;
                    self.read_offset = 0;
                    return Poll::Ready(Ok(true));
                }
                other => {
                    return Poll::Ready(Err(std::io::Error::other(format!(
                        "expected Payload or EOF, got {other:?}"
                    ))));
                }
            }
        }
    }

    fn poll_drain_write_buffer(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.write_offset < self.write_buffer.len() {
            let written = ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.write_buffer[self.write_offset..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write framed payload",
                )));
            }
            self.write_offset += written;
        }
        if self.write_offset == self.write_buffer.len() {
            self.write_buffer.clear();
            self.write_offset = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_queue_keepalive(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.check_write_open()?;
        ready!(self.poll_drain_write_buffer(cx))?;
        let packet = Packet::Payload(vec![]);
        let wire = packet
            .serialize_packet_signed(&self.packet_sign)
            .map_err(std::io::Error::other)?;
        self.write_buffer = hdlc::encode(&wire);
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn check_write_open(&self) -> std::io::Result<()> {
        if self.write_state != WriteState::Open {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn shutdown_preserves_queued_payload_and_the_reverse_direction() -> anyhow::Result<()> {
        let (a, b) = tokio::io::duplex(8);
        let a_sign = PacketSign::new()?;
        let b_sign = PacketSign::new()?;
        let a_verify = a_sign.verifier();
        let b_verify = b_sign.verifier();
        let mut a = PayloadStream::new(a, a_sign, b_verify);
        let mut b = PayloadStream::new(b, b_sign, a_verify);
        poll_fn(|cx| a.poll_write_payload(cx, b"final payload")).await?;
        let (sent, received) = tokio::join!(poll_fn(|cx| a.poll_shutdown_payload(cx)), async {
            let mut bytes = [0; 32];
            let mut buf = ReadBuf::new(&mut bytes);
            poll_fn(|cx| b.poll_read_payload(cx, &mut buf)).await?;
            assert_eq!(buf.filled(), b"final payload");
            buf.clear();
            for _ in 0..2 {
                poll_fn(|cx| b.poll_read_payload(cx, &mut buf)).await?;
                assert_eq!(buf.filled(), []);
            }
            Ok::<_, std::io::Error>(())
        });
        sent?;
        received?;
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            poll_fn(|cx| a.poll_shutdown_payload(cx)),
        )
        .await??;
        assert_eq!(
            a.keepalive().await.unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        b.keepalive().await?;
        let (sent, received) = tokio::join!(poll_fn(|cx| b.poll_shutdown_payload(cx)), async {
            let mut bytes = [0; 1];
            let mut buf = ReadBuf::new(&mut bytes);
            poll_fn(|cx| a.poll_read_payload(cx, &mut buf)).await?;
            assert_eq!(buf.filled(), []);
            Ok::<_, std::io::Error>(())
        });
        sent?;
        received?;
        assert!(a.write_state == WriteState::Closed);
        assert!(b.write_state == WriteState::Closed);
        assert_eq!(a.stream.read(&mut [0]).await?, 0);
        assert_eq!(b.stream.read(&mut [0]).await?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn bare_transport_close_is_unexpected_eof() -> anyhow::Result<()> {
        let (stream, peer) = tokio::io::duplex(8);
        let sign = PacketSign::new()?;
        let verify = sign.verifier();
        let mut stream = PayloadStream::new(stream, sign, verify);
        drop(peer);
        let mut bytes = [0; 1];
        let mut buf = ReadBuf::new(&mut bytes);
        let error = poll_fn(|cx| stream.poll_read_payload(cx, &mut buf))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        Ok(())
    }
}
