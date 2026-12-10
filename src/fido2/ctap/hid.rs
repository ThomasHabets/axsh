//! Linux CTAPHID transport adapted from keyroost-ctap 0.17.0.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const CTAPHID_BROADCAST_CID: u32 = 0xFFFF_FFFF;

/// Default per-report read deadline for ordinary commands. Long user-present
/// operations (reset, fingerprint capture) widen it temporarily and must
/// restore it to this afterwards so later commands don't inherit the long
/// window.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Output / input HID report size on USB authenticators. Both reports are
/// exactly 64 bytes; the leading report-ID byte (0x00) is added by the
/// transport layer, making the host-side write 65 bytes.
pub const CTAPHID_REPORT_SIZE: usize = 64;
/// Maximum CTAP HID payload length, set by the 16-bit BCNT field minus the
/// space the first frame consumes for cont-frame headers.
pub const CTAPHID_MAX_PAYLOAD: usize = 7609;

const INIT_FRAME_HEADER: usize = 7;
const CONT_FRAME_HEADER: usize = 5;
const INIT_FRAME_DATA: usize = CTAPHID_REPORT_SIZE - INIT_FRAME_HEADER;
const CONT_FRAME_DATA: usize = CTAPHID_REPORT_SIZE - CONT_FRAME_HEADER;

pub const CTAPHID_INIT: u8 = 0x86;
pub const CTAPHID_CBOR: u8 = 0x90;
pub const CTAPHID_CANCEL: u8 = 0x91;
pub const CTAPHID_KEEPALIVE: u8 = 0xBB;
pub const CTAPHID_ERROR: u8 = 0xBF;
pub const CTAPHID_ERR_INVALID_CMD: u8 = 0x01;
pub const CTAPHID_ERR_INVALID_PAR: u8 = 0x02;
pub const CTAPHID_ERR_INVALID_LEN: u8 = 0x03;
pub const CTAPHID_ERR_INVALID_SEQ: u8 = 0x04;
pub const CTAPHID_ERR_MSG_TIMEOUT: u8 = 0x05;
pub const CTAPHID_ERR_CHANNEL_BUSY: u8 = 0x06;
pub const CTAPHID_ERR_LOCK_REQUIRED: u8 = 0x0A;
pub const CTAPHID_ERR_INVALID_CHANNEL: u8 = 0x0B;
pub const CTAPHID_ERR_OTHER: u8 = 0x7F;
const CHANNEL_BUSY_MAX_ATTEMPTS: u32 = 4;
const CHANNEL_BUSY_RETRY_DELAY: Duration = Duration::from_millis(200);
const CHANNEL_BUSY_TOTAL_BUDGET: Duration = Duration::from_millis(1500);

const CAPABILITY_CBOR: u8 = 4;
pub const KEEPALIVE_STATUS_UPNEEDED: u8 = 2;

#[derive(Debug)]
pub enum HidTransportError {
    Io(io::Error),
    Timeout,
    UnexpectedCommand {
        expected: u8,
        got: u8,
    },
    InitResponseTooShort,
    NoCborCapability,
    PayloadTooLarge(usize),
    OutOfSequence {
        expected: u8,
        got: u8,
    },
    DeviceError(u8),
    /// A cooperative cancel was requested (see [`CtapHidDevice::set_cancel_flag`])
    /// while waiting on the device.
    Cancelled,
}

impl std::fmt::Display for HidTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HidTransportError::Io(e) => write!(f, "HID I/O error: {e}"),
            HidTransportError::Timeout => write!(f, "CTAP transaction timed out"),
            HidTransportError::UnexpectedCommand { expected, got } => write!(
                f,
                "expected CTAPHID command 0x{expected:02X}, got 0x{got:02X}"
            ),
            HidTransportError::InitResponseTooShort => {
                write!(f, "CTAPHID_INIT response was shorter than 17 bytes")
            }
            HidTransportError::NoCborCapability => write!(f, "device does not support CTAP2 CBOR"),
            HidTransportError::PayloadTooLarge(n) => write!(f, "payload too large: {n} bytes"),
            HidTransportError::OutOfSequence { expected, got } => write!(
                f,
                "continuation frame out of sequence: expected SEQ={expected}, got SEQ={got}"
            ),
            HidTransportError::DeviceError(c) => match ctaphid_error_meaning(*c) {
                // Lead with a plain-English explanation, keeping the spec name
                // + hex so a bug report stays diagnosable — the same shape the
                // CTAP2 status codes are rendered in (see `cmd.rs`).
                Some((name, hint)) => write!(f, "{hint} (CTAPHID error 0x{c:02X} {name})"),
                None => write!(f, "device reported CTAPHID_ERROR code 0x{c:02X}"),
            },
            HidTransportError::Cancelled => write!(f, "operation cancelled"),
        }
    }
}

/// Spec name and plain-language explanation for a `CTAPHID_ERROR` code, as
/// defined by the FIDO CTAP HID spec's error-code table. Returns `None` for
/// codes outside that table — reserved or vendor behaviour — so the caller can
/// still print the raw hex rather than inventing a meaning for it.
fn ctaphid_error_meaning(code: u8) -> Option<(&'static str, &'static str)> {
    Some(match code {
        CTAPHID_ERR_INVALID_CMD => (
            "ERR_INVALID_CMD",
            "the key did not recognise the command \u{2014} its firmware may not support this feature",
        ),
        CTAPHID_ERR_INVALID_PAR => (
            "ERR_INVALID_PAR",
            "the key rejected a parameter in the request as invalid",
        ),
        CTAPHID_ERR_INVALID_LEN => (
            "ERR_INVALID_LEN",
            "the key rejected the request's declared message length",
        ),
        CTAPHID_ERR_INVALID_SEQ => (
            "ERR_INVALID_SEQ",
            "the key saw the message's frames arrive out of order",
        ),
        CTAPHID_ERR_MSG_TIMEOUT => (
            "ERR_MSG_TIMEOUT",
            "the key gave up waiting for the rest of the message",
        ),
        CTAPHID_ERR_CHANNEL_BUSY => (
            "ERR_CHANNEL_BUSY",
            "the key's HID channel was busy and stayed busy after retrying \u{2014} \
             close anything else using the key (a browser sign-in prompt, an \
             agent) and try again",
        ),
        CTAPHID_ERR_LOCK_REQUIRED => (
            "ERR_LOCK_REQUIRED",
            "the command needs an exclusive channel lock this client does not hold",
        ),
        CTAPHID_ERR_INVALID_CHANNEL => (
            "ERR_INVALID_CHANNEL",
            "the key no longer recognises this channel \u{2014} remove and re-insert the key",
        ),
        CTAPHID_ERR_OTHER => (
            "ERR_OTHER",
            "the key reported an unspecified internal error",
        ),
        _ => return None,
    })
}

/// Whether a `CTAPHID_ERROR` warrants another attempt, and how long to wait
/// first. `attempt` counts from 1 for the attempt that just failed; `elapsed`
/// is the time since the *first* attempt started, so it covers the earlier
/// round trips and delays, not just the sleeps.
///
/// Only `ERR_CHANNEL_BUSY` is retryable (see [`CHANNEL_BUSY_MAX_ATTEMPTS`]);
/// every other code reports a protocol fault that a retry cannot clear. Two
/// independent bounds apply, so a device that answers busy forever terminates
/// either way: the attempt count caps how many re-sends happen, and the
/// wall-clock budget caps how long the loop may take even if each attempt is
/// slow. Kept pure so the policy is testable without a device.
fn busy_retry_delay(code: u8, attempt: u32, elapsed: Duration) -> Option<Duration> {
    if code != CTAPHID_ERR_CHANNEL_BUSY || attempt >= CHANNEL_BUSY_MAX_ATTEMPTS {
        return None;
    }
    if elapsed.saturating_add(CHANNEL_BUSY_RETRY_DELAY) >= CHANNEL_BUSY_TOTAL_BUDGET {
        return None;
    }
    Some(CHANNEL_BUSY_RETRY_DELAY)
}

impl std::error::Error for HidTransportError {}

impl From<io::Error> for HidTransportError {
    fn from(e: io::Error) -> Self {
        HidTransportError::Io(e)
    }
}

pub struct CtapHidDevice {
    io: File,
    channel_id: u32,
    timeout: Duration,
    cancel: Option<Arc<AtomicBool>>,
    keepalive_hook: Option<Box<dyn FnMut(u8) + Send>>,
}

impl CtapHidDevice {
    pub fn open(path: &Path) -> Result<Self, HidTransportError> {
        let mut device = Self {
            io: Self::open_io(path)?,
            channel_id: CTAPHID_BROADCAST_CID,
            timeout: DEFAULT_READ_TIMEOUT,
            cancel: None,
            keepalive_hook: None,
        };
        let nonce = aws_lc_rs::rand::generate::<[u8; 8]>(&aws_lc_rs::rand::SystemRandom::new())
            .map_err(|error| io::Error::other(error.to_string()))?
            .expose();
        device.send(CTAPHID_BROADCAST_CID, CTAPHID_INIT, &nonce)?;
        let deadline = Instant::now() + device.timeout;
        loop {
            let reply = device.recv_by(CTAPHID_BROADCAST_CID, CTAPHID_INIT, deadline)?;
            if reply.len() < 17 {
                return Err(HidTransportError::InitResponseTooShort);
            }
            if reply[..8] != nonce {
                continue;
            }
            if reply[16] & CAPABILITY_CBOR == 0 {
                return Err(HidTransportError::NoCborCapability);
            }
            device.channel_id = u32::from_be_bytes([reply[8], reply[9], reply[10], reply[11]]);
            return Ok(device);
        }
    }

    pub fn check_access(path: &Path) -> io::Result<()> {
        Self::open_io(path).map(drop)
    }

    fn open_io(path: &Path) -> io::Result<File> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NONBLOCK: i32 = 0o4000;
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(O_NONBLOCK)
                .open(path)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "FIDO2 hidraw requires Linux",
            ))
        }
    }

    pub fn set_cancel_flag(&mut self, flag: Arc<AtomicBool>) {
        self.cancel = Some(flag);
    }
    pub fn set_keepalive_hook(&mut self, hook: Box<dyn FnMut(u8) + Send>) {
        self.keepalive_hook = Some(hook);
    }

    fn cancel_requested(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    fn write_report(&mut self, frame: &[u8]) -> Result<(), HidTransportError> {
        self.io.write_all(frame)?;
        Ok(())
    }

    fn read_report(&mut self, buf: &mut [u8]) -> Result<bool, HidTransportError> {
        match self.io.read(buf) {
            Ok(n) if n == buf.len() => Ok(true),
            Ok(n) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short HID read: {n} of {} bytes", buf.len()),
            )
            .into()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
                Ok(false)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub fn transact(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, HidTransportError> {
        let start = Instant::now();
        for attempt in 1.. {
            if self.cancel_requested() {
                return Err(HidTransportError::Cancelled);
            }
            self.send(self.channel_id, cmd, payload)?;
            match self.recv(self.channel_id, cmd) {
                Err(HidTransportError::DeviceError(code)) => {
                    let Some(delay) = busy_retry_delay(code, attempt, start.elapsed()) else {
                        return Err(HidTransportError::DeviceError(code));
                    };
                    std::thread::sleep(delay);
                }
                Err(error @ (HidTransportError::Cancelled | HidTransportError::Timeout)) => {
                    let _ = self.send(self.channel_id, CTAPHID_CANCEL, &[]);
                    return Err(error);
                }
                result => return result,
            }
        }
        unreachable!()
    }

    fn send(&mut self, cid: u32, cmd: u8, payload: &[u8]) -> Result<(), HidTransportError> {
        if payload.len() > CTAPHID_MAX_PAYLOAD {
            return Err(HidTransportError::PayloadTooLarge(payload.len()));
        }
        let cid_be = cid.to_be_bytes();
        let mut frame = [0u8; CTAPHID_REPORT_SIZE + 1];

        // Initialization frame.
        frame[0] = 0x00; // hidraw output report ID
        frame[1..5].copy_from_slice(&cid_be);
        frame[5] = cmd;
        let length = u16::try_from(payload.len()).expect("bounded CTAPHID payload");
        frame[6..8].copy_from_slice(&length.to_be_bytes());
        let first_chunk = payload.len().min(INIT_FRAME_DATA);
        frame[8..8 + first_chunk].copy_from_slice(&payload[..first_chunk]);
        self.write_report(&frame)?;

        // Continuation frames.
        let mut offset = first_chunk;
        let mut seq: u8 = 0;
        while offset < payload.len() {
            let chunk = (payload.len() - offset).min(CONT_FRAME_DATA);
            frame.fill(0);
            frame[0] = 0x00;
            frame[1..5].copy_from_slice(&cid_be);
            frame[5] = seq & 0x7F;
            frame[6..6 + chunk].copy_from_slice(&payload[offset..offset + chunk]);
            self.write_report(&frame)?;
            offset += chunk;
            seq = seq.wrapping_add(1);
        }
        Ok(())
    }

    /// One bounded wait step, shared by the initiation- and continuation-frame
    /// loops in `recv` so their retry policy can't drift apart:
    /// - errors when `deadline` has passed — checked on every frame, not just
    ///   KEEPALIVEs, so a misbehaving device spamming foreign-CID frames can't
    ///   spin forever;
    /// - honors a cooperative cancel between reads (not only at KEEPALIVEs),
    ///   so a device that goes silent on the bounded backend — even mid-way
    ///   through a multi-frame response — can still be abandoned promptly;
    /// - otherwise polls one report; `Ok(false)` means no frame yet.
    fn wait_report(
        &mut self,
        deadline: Instant,
        buf: &mut [u8; CTAPHID_REPORT_SIZE],
    ) -> Result<bool, HidTransportError> {
        if Instant::now() >= deadline {
            return Err(HidTransportError::Timeout);
        }
        if self.cancel_requested() {
            return Err(HidTransportError::Cancelled);
        }
        self.read_report(buf)
    }

    fn recv(&mut self, expected_cid: u32, expected_cmd: u8) -> Result<Vec<u8>, HidTransportError> {
        let deadline = Instant::now() + self.timeout;
        self.recv_by(expected_cid, expected_cmd, deadline)
    }

    /// [`Self::recv`] with the deadline given; a KEEPALIVE still pushes it
    /// out.
    fn recv_by(
        &mut self,
        expected_cid: u32,
        expected_cmd: u8,
        mut deadline: Instant,
    ) -> Result<Vec<u8>, HidTransportError> {
        let mut buf = [0u8; CTAPHID_REPORT_SIZE];

        loop {
            if !self.wait_report(deadline, &mut buf)? {
                continue; // bounded read polled with no frame; re-check deadline
            }
            let cid = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let cmd = buf[4];
            if cid != expected_cid {
                continue;
            }
            if cmd == CTAPHID_KEEPALIVE {
                // The device is alive and working — commonly waiting for the user
                // to touch the sensor (e.g. fingerprint enrollment or a user-
                // presence check). This is the point to honour a cooperative
                // cancel: a caller waiting on a touch can abort here without
                // unplugging the key, since KEEPALIVEs arrive ≈ every 100 ms.
                if self.cancel_requested() {
                    return Err(HidTransportError::Cancelled);
                }
                if let Some(hook) = self.keepalive_hook.as_mut() {
                    hook(buf[7]);
                }
                // Push the deadline out so the timeout bounds device *silence*,
                // not how long the user takes to respond.
                deadline = Instant::now() + self.timeout;
                continue;
            }
            if cmd == CTAPHID_ERROR {
                let code = buf.get(7).copied().unwrap_or(0);
                return Err(HidTransportError::DeviceError(code));
            }
            if cmd != expected_cmd {
                return Err(HidTransportError::UnexpectedCommand {
                    expected: expected_cmd,
                    got: cmd,
                });
            }

            let bcnt = u16::from_be_bytes([buf[5], buf[6]]) as usize;
            // The send side enforces this cap; reject device responses that
            // claim more than the spec's maximum message size.
            if bcnt > CTAPHID_MAX_PAYLOAD {
                return Err(HidTransportError::PayloadTooLarge(bcnt));
            }
            let mut payload = Vec::with_capacity(bcnt);
            let take = bcnt.min(INIT_FRAME_DATA);
            payload.extend_from_slice(&buf[INIT_FRAME_HEADER..INIT_FRAME_HEADER + take]);

            let mut seq: u8 = 0;
            while payload.len() < bcnt {
                if !self.wait_report(deadline, &mut buf)? {
                    continue; // bounded read polled with no frame; re-check deadline
                }
                let cid2 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                if cid2 != expected_cid {
                    continue;
                }
                let s = buf[4];
                if s & 0x80 != 0 {
                    return Err(HidTransportError::UnexpectedCommand {
                        expected: 0x00,
                        got: s,
                    });
                }
                if s != seq {
                    return Err(HidTransportError::OutOfSequence {
                        expected: seq,
                        got: s,
                    });
                }
                let rem = bcnt - payload.len();
                let chunk = rem.min(CONT_FRAME_DATA);
                payload.extend_from_slice(&buf[CONT_FRAME_HEADER..CONT_FRAME_HEADER + chunk]);
                seq = seq.wrapping_add(1);
            }
            return Ok(payload);
        }
    }
}
