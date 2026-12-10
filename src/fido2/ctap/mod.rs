//! CTAP subset vendored from keyroost-ctap 0.17.0. See the accompanying licenses.
pub mod auth_data;
pub mod cbor;
pub mod hid;
pub mod pin;

use anyhow::{Context, Result, ensure};
use cbor::Value;
use hid::{CTAPHID_CBOR, CtapHidDevice};

pub trait CtapTransport {
    fn transact(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>>;
}

impl CtapTransport for CtapHidDevice {
    fn transact(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>> {
        Ok(Self::transact(self, cmd, payload)?)
    }
}

#[derive(Debug)]
pub struct Status(pub u8);

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self.0 {
            0x27 => "operation denied",
            0x2e => "credential not found",
            0x31 => "incorrect authenticator PIN",
            0x32 => "authenticator PIN blocked",
            0x33 => "invalid PIN authorization",
            0x34 => "authenticator PIN temporarily blocked",
            0x35 => "authenticator PIN is not set",
            0x36 => "PIN authorization required",
            0x37 => "authenticator PIN policy violation",
            _ => "authenticator rejected the request",
        };
        write!(f, "{message} (CTAP status 0x{:02x})", self.0)
    }
}

impl std::error::Error for Status {}

pub fn command(
    device: &mut impl CtapTransport,
    code: u8,
    fields: Vec<(Value, Value)>,
) -> Result<Value> {
    let mut request = vec![code];
    if !fields.is_empty() {
        request.extend(cbor::encode(&Value::Map(fields)));
    }
    let response = device.transact(CTAPHID_CBOR, &request)?;
    let (&status, body) = response.split_first().context("missing CTAP status")?;
    if status != 0 {
        return Err(Status(status).into());
    }
    let (response, trailing) = cbor::decode(body)?;
    ensure!(trailing.is_empty(), "trailing data in CTAP reply");
    Ok(response)
}

pub fn get_info(device: &mut impl CtapTransport) -> Result<Value> {
    command(device, 4, Vec::new())
}
