"""axsh CTAP2 transport. Binary output is consumed by identity.rs."""
import base64
import fcntl
import getpass
import hashlib
import os
import sys
from threading import Event

from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.pin import ClientPin
from fido2.hid import STATUS, list_descriptors, open_device


def pin_auth(ctap, value, permission, rp, challenge):
    if not value:
        raise ValueError("authenticator PIN required")
    client = ClientPin(ctap)
    token = client.get_pin_token(value, permission, rp)
    return {"pin_uv_protocol": client.protocol.VERSION,
            "pin_uv_param": client.protocol.authenticate(token, challenge)}


def enroll(ctap, rp):
    challenge = os.urandom(32)
    client = rp == "client.axsh.invalid"
    value = getpass.getpass("Authenticator PIN to require at login (Enter for touch only): ") if client else ""
    require_uv = bool(value)
    opts = {}
    if require_uv:
        if "credProtect" not in ctap.info.extensions:
            raise ValueError("authenticator lacks credProtect for PIN-required credentials")
        opts.update(pin_auth(ctap, value, ClientPin.PERMISSION.MAKE_CREDENTIAL, rp, challenge))
        opts["extensions"] = {"credProtect": 3}
    user = {"id": os.urandom(32), "name": rp, "displayName": rp}

    def create():
        print("Touch the key to enroll.", file=sys.stderr)
        return ctap.make_credential(challenge, {"id": rp, "name": "axsh"}, user,
                                    [{"type": "public-key", "alg": -48}],
                                    options={"rk": False}, **opts)

    try:
        result = create()
    except CtapError as error:
        if error.code != CtapError.ERR.PUAT_REQUIRED or require_uv:
            raise
        provisioning_pin = getpass.getpass("Authenticator requires a provisioning PIN: ")
        opts.update(pin_auth(ctap, provisioning_pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, rp, challenge))
        result = create()
    auth = result.auth_data
    cred = auth.credential_data
    if auth.rp_id_hash != hashlib.sha256(rp.encode()).digest() or not cred:
        raise ValueError("invalid enrollment response")
    if require_uv and (not auth.is_user_verified() or (auth.extensions or {}).get("credProtect") != 3):
        raise ValueError("authenticator did not confirm userVerificationRequired")
    key = cred.public_key
    if key[1] != 7 or key[3] != -48 or len(key[-1]) != 1312:
        raise ValueError("expected ML-DSA-44 COSE key")
    return bytes([require_uv]) + key[-1] + cred.credential_id


def main():
    action, rp, selected, encoded_id, encoded_challenge = sys.argv[1:]
    challenge = base64.b64decode(encoded_challenge)
    paths = ([os.path.realpath(selected)] if selected
             else [os.fsdecode(d.path) for d in list_descriptors()])
    if len(paths) != 1:
        raise ValueError(f"select one accessible FIDO2 device with --device; found {paths}")
    # Linux hidraw lock is shared by axsh processes and released on cancellation.
    with open(paths[0], "rb", buffering=0) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with open_device(paths[0]) as device:
            ctap = Ctap2(device)
            if action == "enroll":
                return enroll(ctap, rp)
            cred_id = base64.b64decode(encoded_id)
            touch = rp == "client.axsh.invalid"
            opts = {}
            if action == "sign-uv":
                value = getpass.getpass("Client authenticator PIN: ")
                opts = pin_auth(ctap, value, ClientPin.PERMISSION.GET_ASSERTION, rp, challenge)
            if touch:
                print("Touch the key to authenticate.", file=sys.stderr)
            cancel = Event()

            def keepalive(status):
                if not touch and status == STATUS.UPNEEDED:
                    cancel.set()

            assertion = ctap.get_assertion(rp, challenge,
                [{"id": cred_id, "type": "public-key"}], options={"up": touch},
                event=cancel, on_keepalive=keepalive, **opts)
            if cancel.is_set():
                raise ValueError("authenticator requires interaction for a server assertion")
            if assertion.credential and assertion.credential["id"] != cred_id:
                raise ValueError("unexpected credential")
            return bytes(assertion.auth_data) + assertion.signature


if __name__ == "__main__":
    try:
        sys.stdout.buffer.write(main())
    except Exception as error:
        sys.exit(f"axsh FIDO2: {error}")
