use anyhow::{Result, bail, ensure};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncRead;

const FLAG: u8 = 0x7e;
const ESCAPE: u8 = 0x7d;
const ESCAPE_XOR: u8 = 0x20;
const INITIAL_FCS: u16 = 0xffff;
const FCS_POLY: u16 = 0x8408;
pub(crate) const MAX_FRAME_SIZE: usize = 64 * 1024;

pub(crate) struct AsyncFrameReader {
    frame: Vec<u8>,
    in_frame: bool,
}

impl AsyncFrameReader {
    /// Create a reusable async HDLC frame reader state machine.
    pub(crate) fn new() -> Self {
        Self {
            frame: Vec::new(),
            in_frame: false,
        }
    }

    /// Poll one HDLC frame from an async byte stream.
    pub(crate) fn poll_read_frame<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
    ) -> Poll<std::io::Result<Option<Vec<u8>>>> {
        loop {
            let mut byte = [0u8; 1];
            let mut buf = tokio::io::ReadBuf::new(&mut byte);
            match reader.as_mut().poll_read(cx, &mut buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = buf.filled();
                    if filled.is_empty() {
                        if !self.in_frame {
                            return Poll::Ready(Ok(None));
                        }
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "EOF while reading HDLC frame",
                        )));
                    }

                    let byte = filled[0];
                    if !self.in_frame {
                        if byte == FLAG {
                            self.frame.clear();
                            self.frame.push(byte);
                            self.in_frame = true;
                        }
                        continue;
                    }

                    push_frame_byte(&mut self.frame, byte)?;
                    if byte == FLAG {
                        self.in_frame = false;
                        return Poll::Ready(Ok(Some(std::mem::take(&mut self.frame))));
                    }
                }
            }
        }
    }
}

/// Encode a payload into an HDLC frame with byte-stuffing and a CRC-16 FCS.
#[must_use]
pub fn encode(payload: &[u8]) -> Vec<u8> {
    let fcs = frame_fcs(payload);
    let mut framed = Vec::with_capacity(payload.len() + 4);
    framed.push(FLAG);
    escape_into(payload, &mut framed);
    escape_into(&fcs.to_le_bytes(), &mut framed);
    framed.push(FLAG);
    framed
}

/// Decode an HDLC frame, removing byte-stuffing and validating the CRC-16 FCS.
pub fn decode(frame: &[u8]) -> Result<Vec<u8>> {
    ensure!(frame.len() <= MAX_FRAME_SIZE, "frame too large");
    ensure!(frame.len() >= 4, "frame too short");
    ensure!(frame.first() == Some(&FLAG), "frame missing opening flag");
    ensure!(frame.last() == Some(&FLAG), "frame missing closing flag");

    let mut unescaped = Vec::with_capacity(frame.len().saturating_sub(2));
    let mut escaped = false;
    for byte in &frame[1..frame.len() - 1] {
        if escaped {
            unescaped.push(byte ^ ESCAPE_XOR);
            escaped = false;
            continue;
        }
        match *byte {
            ESCAPE => escaped = true,
            FLAG => bail!("unexpected flag inside frame"),
            byte => unescaped.push(byte),
        }
    }

    ensure!(!escaped, "frame ends with dangling escape");
    ensure!(unescaped.len() >= 2, "frame missing FCS");

    let payload_len = unescaped.len() - 2;
    let payload = &unescaped[..payload_len];
    let received_fcs = u16::from_le_bytes([unescaped[payload_len], unescaped[payload_len + 1]]);
    ensure!(frame_fcs(payload) == received_fcs, "frame FCS mismatch");
    Ok(payload.to_vec())
}

/// Read a single HDLC frame from a blocking byte stream.
#[cfg(test)]
pub fn read_frame<R: std::io::Read>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut frame = Vec::new();
    let mut in_frame = false;
    let mut byte = [0u8; 1];

    loop {
        match std::io::Read::read(reader, &mut byte)? {
            0 if !in_frame => return Ok(None),
            0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading HDLC frame",
                ));
            }
            _ => {}
        }

        let byte = byte[0];
        if !in_frame {
            if byte == FLAG {
                frame.clear();
                frame.push(byte);
                in_frame = true;
            }
            continue;
        }

        push_frame_byte(&mut frame, byte)?;
        if byte == FLAG {
            return Ok(Some(frame));
        }
    }
}

/// Read a single HDLC frame from an async byte stream.
pub async fn read_frame_async<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut frame_reader = AsyncFrameReader::new();
    match std::future::poll_fn(|cx| frame_reader.poll_read_frame(cx, Pin::new(&mut *reader)))
        .await?
    {
        Some(frame) => Ok(frame),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "EOF while reading HDLC frame",
        )),
    }
}

fn escape_into(bytes: &[u8], out: &mut Vec<u8>) {
    for byte in bytes {
        match *byte {
            FLAG | ESCAPE => {
                out.push(ESCAPE);
                out.push(byte ^ ESCAPE_XOR);
            }
            byte => out.push(byte),
        }
    }
}

fn push_frame_byte(frame: &mut Vec<u8>, byte: u8) -> std::io::Result<()> {
    if frame.len() >= MAX_FRAME_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("HDLC frame exceeds maximum size of {MAX_FRAME_SIZE} bytes"),
        ));
    }
    frame.push(byte);
    Ok(())
}

fn frame_fcs(payload: &[u8]) -> u16 {
    !payload
        .iter()
        .fold(INITIAL_FCS, |fcs, byte| update_fcs(fcs, *byte))
}

fn update_fcs(mut fcs: u16, byte: u8) -> u16 {
    fcs ^= u16::from(byte);
    for _ in 0..8 {
        if fcs & 1 != 0 {
            fcs = (fcs >> 1) ^ FCS_POLY;
        } else {
            fcs >>= 1;
        }
    }
    fcs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_frame() -> Result<()> {
        let payload = b"hello, world";
        let frame = encode(payload);
        assert_eq!(decode(&frame)?, payload);
        Ok(())
    }

    #[test]
    fn escape_flag_and_escape_bytes() -> Result<()> {
        let payload = [0x7e, 0x7d, 0x00, 0x7e];
        let frame = encode(&payload);
        assert!(frame[1..frame.len() - 1].contains(&ESCAPE));
        assert_eq!(decode(&frame)?, payload);
        Ok(())
    }

    #[test]
    fn reject_bad_fcs() {
        let mut frame = encode(b"payload");
        let idx = frame.len() - 2;
        frame[idx] ^= 0x01;
        let err = decode(&frame).unwrap_err();
        assert!(err.to_string().contains("FCS mismatch"));
    }

    #[test]
    fn reject_dangling_escape() {
        let err = decode(&[FLAG, 0x00, ESCAPE, FLAG]).unwrap_err();
        assert!(err.to_string().contains("dangling escape"));
    }

    #[test]
    fn reject_missing_flags() {
        let err = decode(&[1, 2, 3, 4]).unwrap_err();
        assert!(err.to_string().contains("opening flag"));
    }

    #[test]
    fn reject_oversized_frame_in_decode() {
        let frame = vec![FLAG; MAX_FRAME_SIZE + 1];
        let err = decode(&frame).unwrap_err();
        assert!(err.to_string().contains("frame too large"));
    }

    #[test]
    fn read_frame_reads_one_frame() -> std::io::Result<()> {
        let frame = encode(b"payload");
        let mut reader = std::io::Cursor::new(frame);
        let read = read_frame(&mut reader)?.expect("missing frame");
        assert_eq!(decode(&read).expect("decode failed"), b"payload");
        Ok(())
    }

    #[test]
    fn read_frame_returns_none_on_clean_eof() -> std::io::Result<()> {
        let mut reader = std::io::Cursor::new(Vec::<u8>::new());
        assert!(read_frame(&mut reader)?.is_none());
        Ok(())
    }

    #[test]
    fn read_frame_rejects_oversized_frame() {
        let mut frame = vec![FLAG];
        frame.extend(std::iter::repeat_n(0u8, MAX_FRAME_SIZE));
        frame.push(FLAG);

        let err = read_frame(&mut std::io::Cursor::new(frame)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("maximum size"));
    }
}
