use std::{
    fs::{File, OpenOptions, TryLockError},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use keyroost_ctap::{
    CtapError, CtapHidDevice,
    auth_data::{FLAG_UV, parse_auth_data},
    cbor::{self, Value},
    client_pin::{self, PinUvAuthToken, TokenSource, permissions},
    hid::{CTAPHID_CBOR, KEEPALIVE_STATUS_UPNEEDED},
    transport::CtapTransport,
};

use crate::{
    Role,
    identity::{PUBLIC_LEN, SIGNATURE_LEN},
    sha256_bytes,
};

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const PIN_REQUIRED: u8 = 0x36;
const ML_DSA_44: Value = Value::NInt(47);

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
    device: Option<String>,
    operation: impl FnOnce(&mut Token<CtapHidDevice>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let cancel = Arc::new(AtomicBool::new(false));
    let guard = CancelOnDrop(cancel.clone());
    let result = tokio::task::spawn_blocking(move || {
        let path = device.map_or_else(discover, |path| Ok(PathBuf::from(path)))?;
        let lock = File::open(&path).with_context(|| format!("opening {}", path.display()))?;
        loop {
            ensure!(!cancel.load(Ordering::Relaxed), "FIDO2 operation cancelled");
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        let (mut device, info) = CtapHidDevice::open(&path)
            .with_context(|| format!("opening FIDO2 channel on {}", path.display()))?;
        ensure!(info.supports_cbor(), "device does not support CTAP2");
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

fn discover() -> Result<PathBuf> {
    let mut devices = Vec::new();
    for entry in
        std::fs::read_dir("/sys/class/hidraw").context("enumerating FIDO2 hidraw devices")?
    {
        let entry = entry?;
        let Ok(descriptor) = std::fs::read(entry.path().join("device/report_descriptor")) else {
            continue;
        };
        let path = Path::new("/dev").join(entry.file_name());
        if is_fido_descriptor(&descriptor) && CtapHidDevice::check_access(&path).is_ok() {
            devices.push(path);
        }
    }
    ensure!(
        devices.len() == 1,
        "select one accessible FIDO2 device with --device; found {devices:?}"
    );
    Ok(devices.remove(0))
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
    pub(crate) fn enroll(&mut self, role: Role) -> Result<Enrollment> {
        let info = keyroost_ctap::get_info(&mut self.device)?;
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
                info.extensions.iter().any(|ext| ext == "credProtect"),
                "authenticator lacks credProtect for PIN-required credentials"
            );
            auth = Some(self.pin_token(&info, &pin, permissions::MAKE_CREDENTIAL, rp)?);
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
                        ("alg", ML_DSA_44),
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
                    && error.downcast_ref::<CtapError>().is_some_and(|status| {
                        matches!(status, CtapError::StatusCode(PIN_REQUIRED))
                    }) =>
            {
                let pin = read_pin("Authenticator requires a provisioning PIN: ", &self.cancel)?;
                let token = self.pin_token(&info, &pin, permissions::MAKE_CREDENTIAL, rp)?;
                create(self, Some(&token))?
            }
            result => result?,
        };
        parse_enrollment(&response, rp, require_uv)
    }

    pub(crate) fn assertion(
        &mut self,
        role: Role,
        require_uv: bool,
        id: &[u8],
        challenge: [u8; 32],
    ) -> Result<Vec<u8>> {
        let touch = role == Role::Client;
        let rp = role.rp();
        let auth = if require_uv {
            let info = keyroost_ctap::get_info(&mut self.device)?;
            let pin = read_pin("Client authenticator PIN: ", &self.cancel)?;
            Some(self.pin_token(&info, &pin, permissions::GET_ASSERTION, rp)?)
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
            auth_data.len() == 37 && signature.len() == SIGNATURE_LEN,
            "invalid ML-DSA-44 assertion length"
        );
        Ok([auth_data, signature].concat())
    }

    fn pin_token(
        &mut self,
        info: &keyroost_ctap::AuthenticatorInfo,
        pin: &str,
        permission: u32,
        rp: &str,
    ) -> Result<PinUvAuthToken> {
        ensure!(!pin.is_empty(), "authenticator PIN required");
        ensure!(
            !self.cancel.load(Ordering::Relaxed),
            "FIDO2 operation cancelled"
        );
        let (token, _) = client_pin::get_token(
            &mut self.device,
            info,
            TokenSource::Pin(pin),
            permission,
            Some(rp),
            &mut || {},
        )?;
        Ok(token)
    }

    fn transact(&mut self, command: u8, fields: Vec<(Value, Value)>) -> Result<Value> {
        ensure!(
            !self.cancel.load(Ordering::Relaxed),
            "FIDO2 operation cancelled"
        );
        let mut payload = vec![command];
        payload.extend(cbor::encode(&Value::Map(fields)));
        let response = self.device.transact(CTAPHID_CBOR, &payload)?;
        let (&status, body) = response.split_first().context("missing CTAP status")?;
        if status != 0 {
            return Err(CtapError::StatusCode(status).into());
        }
        let (response, trailing) = cbor::decode(body)?;
        ensure!(trailing.is_empty(), "trailing data in CTAP reply");
        Ok(response)
    }
}

fn parse_enrollment(reply: &Value, rp: &str, require_uv: bool) -> Result<Enrollment> {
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
    ensure!(
        key_field(Value::UInt(1)) == Some(&Value::UInt(7))
            && key_field(Value::UInt(3)) == Some(&ML_DSA_44),
        "expected ML-DSA-44 COSE key"
    );
    let public_key = key_field(Value::NInt(0))
        .and_then(Value::as_bytes)
        .context("missing ML-DSA-44 public key")?;
    ensure!(
        public_key.len() == PUBLIC_LEN,
        "invalid ML-DSA-44 public key length"
    );
    Ok(Enrollment {
        public_key: public_key.to_vec(),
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
        fields.push(field(key + 1, Value::UInt(u64::from(token.protocol))));
    }
}

struct TerminalMode<'a> {
    tty: &'a File,
    saved: String,
}

impl Drop for TerminalMode<'_> {
    fn drop(&mut self) {
        if let Ok(input) = self.tty.try_clone() {
            let _ = Command::new("stty").arg(&self.saved).stdin(input).status();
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
    let saved = Command::new("stty")
        .arg("-g")
        .stdin(tty.try_clone()?)
        .output()?;
    ensure!(saved.status.success(), "could not read terminal settings");
    let _restore = TerminalMode {
        tty: &tty,
        saved: String::from_utf8(saved.stdout)?.trim().to_owned(),
    };
    let status = Command::new("stty")
        .args(["-echo", "-icanon", "-isig", "min", "0", "time", "1"])
        .stdin(tty.try_clone()?)
        .stdout(Stdio::null())
        .status()?;
    ensure!(status.success(), "could not disable PIN echo");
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
    use super::*;
    use keyroost_ctap::auth_data::{FLAG_AT, FLAG_ED, FLAG_UP};

    struct MockDevice {
        exchanges: std::collections::VecDeque<(u8, Value)>,
    }

    impl CtapTransport for MockDevice {
        fn transact(&mut self, cmd: u8, payload: &[u8]) -> std::result::Result<Vec<u8>, CtapError> {
            assert_eq!(cmd, CTAPHID_CBOR);
            let (expected, response) = self.exchanges.pop_front().expect("unexpected command");
            assert_eq!(payload[0], expected);
            if expected != 4 {
                let (request, trailing) = cbor::decode(&payload[1..]).unwrap();
                assert_eq!(trailing, []);
                if expected == MAKE_CREDENTIAL {
                    let parameters = request.get_uint_key(4).unwrap().as_array().unwrap();
                    assert_eq!(text_field(&parameters[0], "alg"), Some(&ML_DSA_44));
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

    fn enrollment_reply(role: Role, flags: u8, protection: u64) -> Value {
        let mut data = sha256_bytes(role.rp().as_bytes()).to_vec();
        data.push(flags | FLAG_AT | FLAG_ED);
        data.extend([0; 20]);
        data.extend([0, 1, 9]);
        data.extend(cbor::encode(&Value::Map(vec![
            field(1, Value::UInt(7)),
            field(3, ML_DSA_44),
            (Value::NInt(0), Value::Bytes(vec![0; PUBLIC_LEN])),
        ])));
        data.extend(cbor::encode(&map([(
            "credProtect",
            Value::UInt(protection),
        )])));
        Value::Map(vec![field(2, Value::Bytes(data))])
    }

    #[test]
    fn unattended_enrollment_and_assertion() -> Result<()> {
        let mut token = Token {
            device: MockDevice {
                exchanges: [
                    (
                        4,
                        Value::Map(vec![
                            (field(1, Value::Array(vec![text("FIDO_2_1")]))),
                            field(3, Value::Bytes(vec![0; 16])),
                        ]),
                    ),
                    (MAKE_CREDENTIAL, enrollment_reply(Role::Server, FLAG_UP, 1)),
                    (
                        GET_ASSERTION,
                        Value::Map(vec![
                            field(2, Value::Bytes(vec![0; 37])),
                            field(3, Value::Bytes(vec![42; SIGNATURE_LEN])),
                        ]),
                    ),
                ]
                .into(),
            },
            cancel: Arc::default(),
            reject_touch: Arc::default(),
        };
        let enrolled = token.enroll(Role::Server)?;
        assert_eq!(enrolled.credential, [9]);
        assert!(!enrolled.require_uv);
        let proof = token.assertion(Role::Server, false, &enrolled.credential, [42; 32])?;
        assert_eq!(&proof[37..], &[42; SIGNATURE_LEN]);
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
            let reply = enrollment_reply(Role::Client, flags, protection);
            assert_eq!(
                parse_enrollment(&reply, Role::Client.rp(), true).is_ok(),
                accepted
            );
            assert!(parse_enrollment(&reply, Role::Server.rp(), true).is_err());
        }
    }
}
