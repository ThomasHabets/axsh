# axsh

<https://github.com/ThomasHabets/axsh>

axsh runs shell commands over authenticated amateur radio connections.
**Traffic is signed, not encrypted** per amateur radio license requirements.

Anyone listening can read commands and their output, or for other applications,
any other payload data. Where encryption is permitted and bandwidth allows,
prefer SSH. It doesn't have to be a TCP/IP link; I've run [SSH over
bluetooth](https://blog.habets.se/2022/02/SSH-over-Bluetooth-cleanly.html).

Use `axsh` and `axshd` for remote commands, or build your own application with
the [axsh Rust library](https://docs.rs/axsh/). For trust assumptions and wire
details, see
[Security](https://github.com/ThomasHabets/axsh/blob/main/SECURITY.md) and
[Protocol](https://github.com/ThomasHabets/axsh/blob/main/PROTOCOL.md).

## Installation

```shell
cargo install --locked axsh
```

This installs the client, server and key management tools.

## Choosing a transport

Use TCP for local testing or IP over radio. On slow links such as 1200 bps Bell
202 or 300 bps Bell 103, use AX.25 directly through an AGW server such as [Dire
Wolf](https://github.com/wb2osz/direwolf) or
[rax25](https://crates.io/crates/rax25) with
[rrmodem](https://crates.io/crates/rrmodem). This avoids TCP/IP overhead. See
[the AX.25 stack
illustrated](https://blog.habets.se/2026/12/The-complete-AX.25-stack.html).

## Performance

With the default ML-DSA-44 identities and a cached server key, a handshake takes
about 5,050 bytes, mostly signatures. That's roughly 34 seconds at 1200 bps or 4
seconds at 9600 bps before link overhead. Each subsequent record after the
handshake carries a 64-byte Ed25519 signature, adding about 0.43 seconds or 53
milliseconds respectively.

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

| Flag value | Algorithm |
| --- | --- |
| `mldsa44` (default) | ML-DSA-44 |
| `mldsa65` | ML-DSA-65 |
| `mldsa87` | ML-DSA-87 |
| `es256` | ECDSA P-256 with SHA-256 |
| `es384` | ECDSA P-384 with SHA-384 |
| `es512` | ECDSA P-521 with SHA-512 |
| `eddsa` (alias `ed25519`) | Ed25519 |
| `mldsa44-es256` | Composite ML-DSA-44 and ECDSA P-256 |
| `mldsa65-es256` | Composite ML-DSA-65 and ECDSA P-256 |
| `mldsa65-es384` | Composite ML-DSA-65 and ECDSA P-384 |
| `mldsa87-es384` | Composite ML-DSA-87 and ECDSA P-384 |
| `mldsa44-ed25519` | Composite ML-DSA-44 and Ed25519 |

The four classical algorithms (the ones without `mldsa` in them) provide
classical handshake authentication.

### Experimental composite software identities

Generate an ML-DSA-44 plus ECDSA P-256 identity with `axsh-keygen --algorithm
mldsa44-es256 composite.key`. Use the usual `axsh-pubkey`, trust files, and `-k`
option. Either side can still use an existing ML-DSA-44 or other identity for
proving its identity, the two sides don't have to use the same algorithm.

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

Before accepting a new host, compare its fingerprint with the one obtained
from the server over a trusted channel.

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

### Local TCP testing

For local testing it's easier and faster to run over TCP. This is done by
running `axsh` and `axshd` without `--agw-addr`.

```shell
$ axshd -k server.key -a authorized_keys -l 127.0.0.1:12345

# and in another terminal:
$ axsh -k client.key 127.0.0.1:12345
```

For hardware tests and planned API changes, see
[Development](https://github.com/ThomasHabets/axsh/blob/main/DEVELOPMENT.md).
