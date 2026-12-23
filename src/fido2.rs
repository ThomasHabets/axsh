use std::{
    fs::{File, OpenOptions, TryLockError},
    io::{Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
mod ctap;

use ctap::{
    CtapTransport, Status,
    auth_data::{FLAG_UV, parse_auth_data},
    cbor::{self, Value},
    hid::{CtapHidDevice, KEEPALIVE_STATUS_UPNEEDED},
    pin::{self, PinUvAuthToken},
};

use crate::{Algorithm, Role, sha256_bytes};

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const PIN_REQUIRED: u8 = 0x36;
const UNSUPPORTED_ALGORITHM: u8 = 0x26;
fn cose_algorithm(algorithm: Algorithm) -> Value {
    Value::NInt(
        u64::try_from(-1 - algorithm.cose_id()).expect("COSE signature algorithm is negative"),
    )
}

fn cose_key_shape(algorithm: Algorithm) -> (u64, Option<u64>) {
    match algorithm {
        Algorithm::Es256 => (2, Some(1)),
        Algorithm::Es384 => (2, Some(2)),
        Algorithm::Es512 => (2, Some(3)),
        Algorithm::Eddsa => (1, Some(6)),
        _ => (7, None),
    }
}

pub(crate) struct Enrollment {
    pub public_key: Vec<u8>,
    pub credential: Vec<u8>,
    pub require_uv: bool,
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

pub(crate) async fn run<T: Send + 'static>(
    device: Option<impl Into<std::path::PathBuf>>,
    operation: impl FnOnce(&mut Token<CtapHidDevice>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let device = match device {
        Some(p) => p.into(),
        None => discover()?,
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let guard = CancelOnDrop(cancel.clone());
    let result = tokio::task::spawn_blocking(move || {
        let lock = File::open(&device).with_context(|| format!("opening {}", device.display()))?;
        loop {
            ensure!(!cancel.load(Ordering::Relaxed), "FIDO2 operation cancelled");
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        let mut device = CtapHidDevice::open(&device)
            .with_context(|| format!("opening FIDO2 channel on {}", device.display()))?;
        device.set_cancel_flag(cancel.clone());
        let unexpected_touch = Arc::new(AtomicBool::new(false));
        let reject_touch = Arc::new(AtomicBool::new(false));
        let touch_reported = unexpected_touch.clone();
        let unattended = reject_touch.clone();
        let cancel_touch = cancel.clone();
        device.set_keepalive_hook(Box::new(move |status| {
            if status == KEEPALIVE_STATUS_UPNEEDED && unattended.load(Ordering::Relaxed) {
                touch_reported.store(true, Ordering::Relaxed);
                cancel_touch.store(true, Ordering::Relaxed);
            }
        }));
        let result = operation(&mut Token {
            device,
            cancel,
            reject_touch,
        });
        drop(lock);
        ensure!(
            !unexpected_touch.load(Ordering::Relaxed),
            "authenticator requires interaction for a server assertion"
        );
        result
    })
    .await?;
    drop(guard);
    result
}

/// Read the COSE algorithm IDs advertised by a FIDO2 authenticator.
/// Returns `None` when the device omits the algorithm list.
pub async fn fido2_algorithms(device: Option<String>) -> Result<Option<Vec<i128>>> {
    tokio::time::timeout(
        Duration::from_secs(10),
        run(device, |token| {
            advertised_algorithms(&ctap::get_info(&mut token.device)?)
        }),
    )
    .await
    .context("timed out querying FIDO2 algorithms")?
}

fn advertised_algorithms(info: &Value) -> Result<Option<Vec<i128>>> {
    let Some(algorithms) = info.get_uint_key(10) else {
        return Ok(None);
    };
    let algorithms = algorithms
        .as_array()
        .context("invalid FIDO2 algorithm list")?;
    algorithms
        .iter()
        .map(|entry| match text_field(entry, "alg") {
            Some(Value::UInt(id)) => Ok(i128::from(*id)),
            Some(Value::NInt(id)) => Ok(-1 - i128::from(*id)),
            _ => bail!("missing or invalid COSE algorithm ID"),
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

fn discover() -> Result<PathBuf> {
    let mut devices = fido2_devices()?;
    devices.retain(|path| CtapHidDevice::check_access(path).is_ok());
    ensure!(
        devices.len() == 1,
        "select one accessible FIDO2 device with --device; found {devices:?}"
    );
    Ok(devices.remove(0))
}

/// List Linux hidraw paths whose readable descriptors advertise FIDO usage.
pub fn fido2_devices() -> Result<Vec<PathBuf>> {
    let mut devices = Vec::new();
    for entry in
        std::fs::read_dir("/sys/class/hidraw").context("enumerating FIDO2 hidraw devices")?
    {
        let entry = entry?;
        let Ok(descriptor) = std::fs::read(entry.path().join("device/report_descriptor")) else {
            continue;
        };
        let path = Path::new("/dev").join(entry.file_name());
        if is_fido_descriptor(&descriptor) {
            devices.push(path);
        }
    }
    devices.sort();
    Ok(devices)
}

fn is_fido_descriptor(mut descriptor: &[u8]) -> bool {
    let mut page = 0;
    let mut usage = 0;
    while let Some((&header, rest)) = descriptor.split_first() {
        if header == 0xfe {
            let Some((&length, _)) = rest.split_first() else {
                return false;
            };
            let Some(next) = rest.get(2 + usize::from(length)..) else {
                return false;
            };
            descriptor = next;
            continue;
        }
        let length = [0, 1, 2, 4][usize::from(header & 3)];
        let Some((data, rest)) = rest.split_at_checked(length) else {
            return false;
        };
        descriptor = rest;
        let mut padded = [0; 4];
        padded[..length].copy_from_slice(data);
        let value = u32::from_le_bytes(padded);
        match header & 0xfc {
            0x04 => page = value,
            0x08 => {
                usage = if length == 4 {
                    value
                } else {
                    page << 16 | value
                }
            }
            0xa0 if value == 1 && usage == 0xf1d0_0001 => return true,
            0x80..=0xfc if header & 0x0c == 0 => usage = 0,
            _ => {}
        }
    }
    false
}

pub(crate) struct Token<D> {
    device: D,
    cancel: Arc<AtomicBool>,
    reject_touch: Arc<AtomicBool>,
}

impl<D: CtapTransport> Token<D> {
    pub(crate) fn enroll(&mut self, role: Role, algorithm: Algorithm) -> Result<Enrollment> {
        let info = ctap::get_info(&mut self.device)?;
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let challenge = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)?.expose();
        let user_id = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)?.expose();
        let rp = role.rp();
        let pin = if role == Role::Client {
            read_pin(
                "Authenticator PIN to require at login (Enter for touch only): ",
                &self.cancel,
            )?
        } else {
            String::new()
        };
        let require_uv = !pin.is_empty();
        let mut auth = None;
        if require_uv {
            ensure!(
                info.get_uint_key(2)
                    .and_then(Value::as_array)
                    .is_some_and(|extensions| extensions
                        .iter()
                        .any(|ext| ext.as_text() == Some("credProtect"))),
                "authenticator lacks credProtect for PIN-required credentials"
            );
            auth = Some(self.pin_token(&info, &pin, pin::MAKE_CREDENTIAL, rp)?);
        }
        let create = |token: &mut Self, auth: Option<&PinUvAuthToken>| {
            let mut fields = vec![
                field(1, Value::Bytes(challenge.to_vec())),
                field(2, map([("id", text(rp)), ("name", text("axsh"))])),
                field(
                    3,
                    map([
                        ("id", Value::Bytes(user_id.to_vec())),
                        ("name", text(rp)),
                        ("displayName", text(rp)),
                    ]),
                ),
                field(
                    4,
                    Value::Array(vec![map([
                        ("alg", cose_algorithm(algorithm)),
                        ("type", text("public-key")),
                    ])]),
                ),
            ];
            if require_uv {
                fields.push(field(6, map([("credProtect", Value::UInt(3))])));
            }
            fields.push(field(7, map([("rk", Value::Bool(false))])));
            append_auth(&mut fields, 8, auth, &challenge);
            eprintln!("Touch the key to enroll.");
            token.transact(MAKE_CREDENTIAL, fields)
        };
        let response = match create(self, auth.as_ref()) {
            Err(error)
                if !require_uv
                    && error
                        .downcast_ref::<Status>()
                        .is_some_and(|status| matches!(status, Status(PIN_REQUIRED))) =>
            {
                let pin = read_pin("Authenticator requires a provisioning PIN: ", &self.cancel)?;
                let token = self.pin_token(&info, &pin, pin::MAKE_CREDENTIAL, rp)?;
                create(self, Some(&token))?
            }
            Err(error)
                if matches!(
                    error.downcast_ref::<Status>(),
                    Some(Status(UNSUPPORTED_ALGORITHM))
                ) =>
            {
                return Err(error).context(format!("authenticator does not support {algorithm:?}"));
            }
            result => result?,
        };
        parse_enrollment(&response, rp, require_uv, algorithm)
    }

    pub(crate) fn assertion(
        &mut self,
        role: Role,
        algorithm: Algorithm,
        require_uv: bool,
        id: &[u8],
        challenge: [u8; 32],
    ) -> Result<Vec<u8>> {
        let touch = role == Role::Client;
        let rp = role.rp();
        let auth = if require_uv {
            let info = ctap::get_info(&mut self.device)?;
            let pin = read_pin("Client authenticator PIN: ", &self.cancel)?;
            Some(self.pin_token(&info, &pin, pin::GET_ASSERTION, rp)?)
        } else {
            None
        };
        let mut fields = vec![
            field(1, text(rp)),
            field(2, Value::Bytes(challenge.to_vec())),
            field(
                3,
                Value::Array(vec![map([
                    ("id", Value::Bytes(id.to_vec())),
                    ("type", text("public-key")),
                ])]),
            ),
            field(5, map([("up", Value::Bool(touch))])),
        ];
        append_auth(&mut fields, 6, auth.as_ref(), &challenge);
        if touch {
            eprintln!("Touch the key to authenticate.");
        }
        self.reject_touch.store(!touch, Ordering::Relaxed);
        let reply = self.transact(GET_ASSERTION, fields)?;
        if let Some(credential) = reply.get_uint_key(1) {
            ensure!(
                text_field(credential, "id").and_then(Value::as_bytes) == Some(id),
                "unexpected credential"
            );
        }
        let auth_data = bytes_field(&reply, 2)?;
        let signature = bytes_field(&reply, 3)?;
        ensure!(
            auth_data.len() == 37 && algorithm.valid_signature_len(signature.len()),
            "invalid authenticator assertion length for {algorithm:?}"
        );
        Ok([auth_data, signature].concat())
    }

    fn pin_token(
        &mut self,
        info: &Value,
        pin: &str,
        permission: u64,
        rp: &str,
    ) -> Result<PinUvAuthToken> {
        ensure!(!pin.is_empty(), "authenticator PIN required");
        ensure!(
            !self.cancel.load(Ordering::Relaxed),
            "FIDO2 operation cancelled"
        );
        pin::get_token(&mut self.device, info, pin, permission, rp)
    }

    fn transact(&mut self, command: u8, fields: Vec<(Value, Value)>) -> Result<Value> {
        ensure!(
            !self.cancel.load(Ordering::Relaxed),
            "FIDO2 operation cancelled"
        );
        ctap::command(&mut self.device, command, fields)
    }
}

fn parse_enrollment(
    reply: &Value,
    rp: &str,
    require_uv: bool,
    algorithm: Algorithm,
) -> Result<Enrollment> {
    let data = bytes_field(reply, 2)?;
    let parsed = parse_auth_data(data)?;
    ensure!(
        data[..32] == sha256_bytes(rp.as_bytes()),
        "unexpected enrollment RP ID"
    );
    let credential = parsed.credential_id.context("missing credential ID")?;
    ensure!(
        !credential.is_empty() && credential.len() <= 1024,
        "invalid credential ID length"
    );
    if require_uv {
        ensure!(
            parsed.flags & FLAG_UV != 0
                && parsed
                    .extensions
                    .as_ref()
                    .and_then(|ext| text_field(ext, "credProtect"))
                    == Some(&Value::UInt(3)),
            "authenticator did not confirm userVerificationRequired"
        );
    }
    // Fixed header, AAGUID, two-byte credential ID length, and credential ID.
    let key_start = 37 + 16 + 2 + credential.len();
    let (key, _) = cbor::decode(&data[key_start..])?;
    let key_field = |key_id| {
        key.as_map()?
            .iter()
            .find_map(|(name, value)| (name == &key_id).then_some(value))
    };
    let (key_type, curve) = cose_key_shape(algorithm);
    ensure!(
        key_field(Value::UInt(1)) == Some(&Value::UInt(key_type))
            && key_field(Value::UInt(3)) == Some(&cose_algorithm(algorithm))
            && curve.is_none_or(|curve| key_field(Value::NInt(0)) == Some(&Value::UInt(curve))),
        "unexpected COSE public key type, curve, or algorithm for {algorithm:?}"
    );
    let public_key = if key_type == 2 {
        let coordinate_len = (algorithm.public_len() - 1) / 2;
        let coordinate = |index| {
            key_field(Value::NInt(index))
                .and_then(Value::as_bytes)
                .filter(|bytes| bytes.len() == coordinate_len)
                .context("invalid COSE EC2 coordinate")
        };
        [&[4][..], coordinate(1)?, coordinate(2)?].concat()
    } else {
        let index = u64::from(key_type == 1);
        key_field(Value::NInt(index))
            .and_then(Value::as_bytes)
            .context("missing authenticator public key")?
            .to_vec()
    };
    ensure!(
        public_key.len() == algorithm.public_len(),
        "invalid authenticator public key length for {algorithm:?}"
    );
    Ok(Enrollment {
        public_key,
        credential,
        require_uv,
    })
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}
fn field(key: u64, value: Value) -> (Value, Value) {
    (Value::UInt(key), value)
}
fn map<const N: usize>(mut fields: [(&str, Value); N]) -> Value {
    fields.sort_unstable_by(|(left, _), (right, _)| {
        left.len().cmp(&right.len()).then(left.cmp(right))
    });
    Value::Map(
        fields
            .into_iter()
            .map(|(name, value)| (text(name), value))
            .collect(),
    )
}
fn text_field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value
        .as_map()?
        .iter()
        .find_map(|(key, value)| (key.as_text() == Some(name)).then_some(value))
}
fn bytes_field(value: &Value, key: u64) -> Result<&[u8]> {
    value
        .get_uint_key(key)
        .and_then(Value::as_bytes)
        .with_context(|| format!("missing CTAP byte string at key {key}"))
}
fn append_auth(
    fields: &mut Vec<(Value, Value)>,
    key: u64,
    auth: Option<&PinUvAuthToken>,
    challenge: &[u8],
) {
    if let Some(token) = auth {
        fields.push(field(key, Value::Bytes(token.authenticate(challenge))));
        fields.push(field(key + 1, Value::UInt(token.protocol)));
    }
}

struct TerminalMode<'a> {
    tty: &'a File,
    saved: libc::termios,
}

impl<'a> TerminalMode<'a> {
    fn current(tty: &File) -> std::io::Result<libc::termios> {
        let mut settings = std::mem::MaybeUninit::uninit();
        // SAFETY: tty stays open and tcgetattr initializes settings on success.
        unsafe {
            if libc::tcgetattr(tty.as_raw_fd(), settings.as_mut_ptr()) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(settings.assume_init())
        }
    }

    fn for_pin(tty: &'a File) -> Result<Self> {
        let saved = Self::current(tty).context("could not read terminal settings")?;
        let mut settings = saved;
        settings.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
        settings.c_cc[libc::VMIN] = 0;
        settings.c_cc[libc::VTIME] = 1; // Poll cancellation every 100 ms.
        let guard = Self { tty, saved };
        guard
            .apply(&settings)
            .context("could not disable PIN echo")?;
        Ok(guard)
    }

    fn apply(&self, settings: &libc::termios) -> std::io::Result<()> {
        // SAFETY: the borrowed file and settings remain valid throughout the call.
        if unsafe { libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSADRAIN, settings) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for TerminalMode<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.apply(&self.saved) {
            log::warn!("could not restore terminal settings: {err}");
        }
        let _ = writeln!(self.tty);
    }
}

fn read_pin(prompt: &str, cancel: &AtomicBool) -> Result<String> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("FIDO2 PIN entry requires a controlling terminal")?;
    let _restore = TerminalMode::for_pin(&tty)?;
    write!(&tty, "{prompt}")?;
    let mut pin = Vec::new();
    loop {
        ensure!(!cancel.load(Ordering::Relaxed), "FIDO2 PIN entry cancelled");
        let mut byte = [0];
        if (&tty).read(&mut byte)? == 0 {
            continue;
        }
        match byte[0] {
            b'\r' | b'\n' => return Ok(String::from_utf8(pin)?),
            3 | 4 | 26 | 28 => bail!("FIDO2 PIN entry cancelled"),
            8 | 127 => while pin.pop().is_some_and(|byte| byte & 0xc0 == 0x80) {},
            byte if byte >= 32 && pin.len() < 256 => pin.push(byte),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ctap::{
        auth_data::{FLAG_AT, FLAG_ED, FLAG_UP},
        hid::CTAPHID_CBOR,
    };
    use super::*;

    #[test]
    fn pin_mode_restores_terminal() -> Result<()> {
        use std::os::fd::FromRawFd;

        let (mut master, mut slave) = (-1, -1);
        // SAFETY: both outputs are writable and all optional arguments are null.
        let status = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if status == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: openpty returned two new, independently owned descriptors.
        let (_master, tty) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        let original = TerminalMode::current(&tty)?;
        {
            let _guard = TerminalMode::for_pin(&tty)?;
            let mode = TerminalMode::current(&tty)?;
            assert_eq!(mode.c_lflag & (libc::ECHO | libc::ICANON | libc::ISIG), 0);
            assert_eq!(mode.c_cc[libc::VMIN], 0);
            assert_eq!(mode.c_cc[libc::VTIME], 1);
        }
        let restored = TerminalMode::current(&tty)?;
        assert_eq!(restored.c_lflag, original.c_lflag);
        assert_eq!(restored.c_cc, original.c_cc);
        Ok(())
    }

    struct MockDevice {
        algorithm: Algorithm,
        exchanges: std::collections::VecDeque<(u8, Value)>,
    }

    impl CtapTransport for MockDevice {
        fn transact(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>> {
            assert_eq!(cmd, CTAPHID_CBOR);
            let (expected, response) = self.exchanges.pop_front().expect("unexpected command");
            assert_eq!(payload[0], expected);
            if expected != 4 {
                let (request, trailing) = cbor::decode(&payload[1..]).unwrap();
                assert_eq!(trailing, []);
                if expected == MAKE_CREDENTIAL {
                    let parameters = request.get_uint_key(4).unwrap().as_array().unwrap();
                    let expected =
                        [47, 53, 48, 49, 6, 34, 35, 7, 54, 55, 56, 57][self.algorithm as usize];
                    let expected = Value::NInt(expected);
                    assert_eq!(text_field(&parameters[0], "alg"), Some(&expected));
                    assert!(request.get_uint_key(8).is_none());
                } else {
                    let options = request.get_uint_key(5).unwrap();
                    assert_eq!(text_field(options, "up"), Some(&Value::Bool(false)));
                    assert!(request.get_uint_key(6).is_none());
                }
            }
            Ok([&[0][..], &cbor::encode(&response)].concat())
        }
    }

    fn enrollment_reply(role: Role, flags: u8, protection: u64, algorithm: Algorithm) -> Value {
        let mut data = sha256_bytes(role.rp().as_bytes()).to_vec();
        data.push(flags | FLAG_AT | FLAG_ED);
        data.extend([0; 20]);
        data.extend([0, 1, 9]);
        let (key_type, curve) = cose_key_shape(algorithm);
        let mut fields = vec![
            field(1, Value::UInt(key_type)),
            field(3, cose_algorithm(algorithm)),
        ];
        if let Some(curve) = curve {
            fields.push((Value::NInt(0), Value::UInt(curve)));
        }
        match key_type {
            2 => {
                let width = (algorithm.public_len() - 1) / 2;
                fields.extend([
                    (Value::NInt(1), Value::Bytes(vec![1; width])),
                    (Value::NInt(2), Value::Bytes(vec![2; width])),
                ]);
            }
            1 => fields.push((
                Value::NInt(1),
                Value::Bytes(vec![1; algorithm.public_len()]),
            )),
            _ => fields.push((
                Value::NInt(0),
                Value::Bytes(vec![0; algorithm.public_len()]),
            )),
        }
        data.extend(cbor::encode(&Value::Map(fields)));
        data.extend(cbor::encode(&map([(
            "credProtect",
            Value::UInt(protection),
        )])));
        Value::Map(vec![field(2, Value::Bytes(data))])
    }

    #[test]
    fn advertised_algorithm_ids_include_unknown_values() -> Result<()> {
        let entry = |id| map([("alg", id), ("type", text("public-key"))]);
        let info = Value::Map(vec![field(
            10,
            Value::Array(vec![entry(Value::NInt(49)), entry(Value::UInt(1234))]),
        )]);
        assert_eq!(advertised_algorithms(&info)?, Some(vec![-50, 1234]));
        assert_eq!(advertised_algorithms(&Value::Map(vec![]))?, None);
        Ok(())
    }

    #[test]
    fn unattended_enrollment_and_assertion() -> Result<()> {
        for algorithm in Algorithm::ALL {
            exercise_unattended(algorithm)?;
        }
        Ok(())
    }

    fn exercise_unattended(algorithm: Algorithm) -> Result<()> {
        let len = (1..5000)
            .find(|&len| algorithm.valid_signature_len(len))
            .unwrap();
        let mut token = Token {
            device: MockDevice {
                algorithm,
                exchanges: [
                    (
                        4,
                        Value::Map(vec![
                            (field(1, Value::Array(vec![text("FIDO_2_1")]))),
                            field(3, Value::Bytes(vec![0; 16])),
                        ]),
                    ),
                    (
                        MAKE_CREDENTIAL,
                        enrollment_reply(Role::Server, FLAG_UP, 1, algorithm),
                    ),
                    (
                        GET_ASSERTION,
                        Value::Map(vec![
                            field(2, Value::Bytes(vec![0; 37])),
                            field(3, Value::Bytes(vec![42; len])),
                        ]),
                    ),
                ]
                .into(),
            },
            cancel: Arc::default(),
            reject_touch: Arc::default(),
        };
        let enrolled = token.enroll(Role::Server, algorithm)?;
        assert_eq!(enrolled.credential, [9]);
        assert!(!enrolled.require_uv);
        assert_eq!(enrolled.public_key.len(), algorithm.public_len());
        if cose_key_shape(algorithm).0 == 2 {
            let width = (algorithm.public_len() - 1) / 2;
            assert_eq!(
                enrolled.public_key,
                [&[4][..], &vec![1; width], &vec![2; width]].concat()
            );
        }

        let proof = token.assertion(
            Role::Server,
            algorithm,
            false,
            &enrolled.credential,
            [42; 32],
        )?;
        assert_eq!(&proof[37..], &vec![42; len]);
        assert!(token.reject_touch.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn enrollment_checks_uv_and_credential_protection() {
        for (flags, protection, accepted) in [
            (FLAG_UP, 3, false),
            (FLAG_UP | FLAG_UV, 2, false),
            (FLAG_UP | FLAG_UV, 3, true),
        ] {
            let reply = enrollment_reply(Role::Client, flags, protection, Algorithm::Mldsa44);
            assert_eq!(
                parse_enrollment(&reply, Role::Client.rp(), true, Algorithm::Mldsa44).is_ok(),
                accepted
            );
            assert!(
                parse_enrollment(&reply, Role::Client.rp(), true, Algorithm::Mldsa44Es256).is_err()
            );
            assert!(parse_enrollment(&reply, Role::Server.rp(), true, Algorithm::Mldsa44).is_err());
        }
    }
}
