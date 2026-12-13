# axsh

Library and binaries for creating secure yet compliant amateur radio
connections.

<https://github.com/ThomasHabets/axsh>

Servers and clients authenticate each handshake with ML-DSA-44 by default.  The
identity can live in a software key file or on a FIDO2 authenticator. Each
session uses fresh Ed25519 keys to sign payloads.

## Compliance

Everything sent over the air is clear text. Nothing is encrypted or otherwise
obfuscated. Anyone listening can even confirm that the signature is a signature,
and not some secret communication channel.

And yet they cannot impersonate either side.

## Performance

Handshakes add about 5050 bytes in total, with default algorithms. The bulk of
this is the ML-DSA signature, one each for end of the connection. This means
that the handshake takes 30-40 seconds at 1200bps. This is as good as it gets
while remaining quantum resistant.

After the handshake, per packet overhead is an ed25519 signature, 64 bytes. At
1200bps this is 0.42 seconds of airtime.

At 9600bps this should be 4 seconds and 53ms, respectively. We really should get
off of this 1200bsp standard. But it's just so cheap and easy to stick an
[AIOC](https://github.com/skuep/AIOC) in a Baofeng and get a digital terminal.
Of course nothing precludes running something faster and yet not G3RUH through
that hardware.

While we could choose to skip quantum resistance, and get the handshake down to
maybe under a second, what's the fun in that?

## Usage

### Generate keys

#### Software keys

```shell
$ axsh-keygen server.key
[…]
$ axsh-keygen client.key
[…]
$ axsh-pubkey client.key > authorized_keys
$ axsh-pubkey server.key | axsh-fingerprint /dev/stdin
SHA256:LbGyurDlBczDLyrl23l20yiuEhpuUm1sjyC42y9FgyM
```

#### Hardware (FIDO2) keys

If you have a key with ML-DSA-44 support (e.g. RS-Key with the PQC firmware),
you can run the below:

```shell
$ axsh-keygen --fido2 --role server server.key
[…]
$ axsh-keygen --fido2 --role client client.key
[…]
$ axsh-pubkey client.key > authorized_keys
$ axsh-pubkey server.key | axsh-fingerprint /dev/stdin
SHA256:LbGyurDlBczDLyrl23l20yiuEhpuUm1sjyC42y9FgyM
```

If you don't have ML-DSA-44 support, you can forego quantum resistance with a
Yubikey 5 or newer (it needs FIDO2 support), and generate the type of key that
your hardware supports.

Run `axsh-keygen --list` to see the algorithms advertised by each detected
FIDO device. Use `--device /dev/hidrawN` to query just one device.

### Select a signature algorithm

Pass `--algorithm` to `axsh-keygen` for software or FIDO2 identities.
FIDO2 enrollment requests the chosen algorithm from the authenticator.

| Flag value | COSE ID | Algorithm |
| --- | ---: | --- |
| `mldsa44` (default) | -48 | ML-DSA-44 |
| `mldsa65` | -49 | ML-DSA-65 |
| `mldsa87` | -50 | ML-DSA-87 |
| `es256` | -7 | ECDSA P-256 with SHA-256 |
| `es384` | -35 | ECDSA P-384 with SHA-384 |
| `es512` | -36 | ECDSA P-521 with SHA-512 |
| `eddsa` (alias `ed25519`) | -8 | Ed25519 |
| `mldsa44-es256` | -54 (draft) | Composite ML-DSA-44 and ECDSA P-256 |
| `mldsa65-es256` | -55 (draft) | Composite ML-DSA-65 and ECDSA P-256 |
| `mldsa65-es384` | -56 (draft) | Composite ML-DSA-65 and ECDSA P-384 |
| `mldsa87-es384` | -57 (draft) | Composite ML-DSA-87 and ECDSA P-384 |
| `mldsa44-ed25519` | -58 (draft) | Composite ML-DSA-44 and Ed25519 |

The four classical algorithms provide classical handshake authentication.
Both peers must recognize the algorithm encoded in each trusted identity.

### Experimental composite software identities

Generate an ML-DSA-44 plus ECDSA P-256 identity with
`axsh-keygen --algorithm mldsa44-es256 composite.key`. Use the usual
`axsh-pubkey`, trust files, and `-k` option. Both peers need a version of
axsh that supports the composite identity. Either side can still use an
existing ML-DSA-44 identity for proving its identity, they don't have to use the
same algorithm.

The composite signature follows
[draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07),
which proposes COSE IDs `-54` through `-58`. axsh uses these algorithms
inside its existing handshake packet format.

### Run server

Both `axshd` and `axsh` accept `--agw-port` to select the radio port on
their local AGW server. It defaults to 1.

```shell
$ axshd \
    -k server.key \
    -v trace \
    -a authorized_keys \
    --agw-addr 127.0.0.1:8010 \
    -l M0QQQ-1
```

### Run client

```shell
$ axsh \
    -k client.key \
    -v info \
    -s M0QQQ-2 \
    --agw-addr 127.0.0.1:8000 \
    M0QQQ-1
[…]
The authenticity of host 'M0QQQ-1' can't be established.
axsh-mldsa44-v1 key fingerprint is SHA256:LbGyurDlBczDLyrl23l20yiuEhpuUm1sjyC42y9FgyM
Are you sure you want to continue connecting (yes/no)? yes
Warning: Permanently added 'M0QQQ-1' (axsh-mldsa44-v1) to the list of known hosts.
[…]
INFO Handshake successful
echo hello world
hello world
>>> Exit status 0
```

That last line means `echo` ran successfully.

## Security

### Authentication (who is the other side?)

Authentication depends on the long-term connection key and the peer's
enrollment. A client enrolled as a hardware identity must present a signed
FIDO user-presence flag. Use a token configured to enforce physical touch;
axsh can check the signed flag but cannot inspect the token's button policy.

### Hijack

The bandwidth overhead of ML-DSA signatures is too high to use on every packet.
Therefore the actual payload is secured with only ed25519 signatures.

This means that someone with a quantum computer can hijack a connection already
in progress, if they crack the key during the lifetime of the connection.

A protection against this is to re-key periodically, which is currently not
implemented.

In the future I hope we can replace ed25519 with something both quantum safe and
short.

### Replay

Connection signing (in `ClientHello` and `ServerComplete`) is protected against
replay using a random 64bit integer, so handshakes can't be replayed.

Packet signatures use a counter to prevent replay and reorder within a
connection. The counter is not sent, but is part of what is signed.

## Testing

For local testing it's easier and faster to run over TCP. This is done by
running `axsh` and `axshd` without `--agw-addr`.

```shell
$ axshd -k server.key -a authorized_keys

# and in another terminal:
$ axsh -k client.key -s M0QQQ-1 localhost:12345
```

## Memory safety

This code depends on aws-lc-sys, which in turn is written in C. It should be
possible to replace it with the ml-dsa, sha2, and ed25519 crates.

## Key testing

To exercise one physical token with both role credentials, run:

```sh
AXSH_TEST_CLIENT_IDENTITY=client.key AXSH_TEST_SERVER_IDENTITY=server.key \
  AXSH_TEST_DEVICE=/dev/hidrawN cargo test physical_fido2_when_configured -- --nocapture
```

## For 0.8.0 semver breaking

* Switch `ConnSign::enroll_with_algorithm` and `for_role` to use `PathBuf`
* Un-pub `LogLevel`,`SHA256_DIGEST_LEN`, and anything else doc(hidden)
* Switch from anyhow to thiserror, at least for the library parts
* Newtype pub and priv keys
