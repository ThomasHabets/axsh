# Security

axsh authenticates peers and protects stream integrity. It provides no
confidentiality: anyone on the link can read or record all application data.
Do not send secrets. Operators are responsible for local radio rules.

## Peer authentication

A signature proves possession of a key, not ownership of a callsign.
Verify the server fingerprint independently on first use and protect the
known-hosts file against changes. Only authorize clients you trust to run
commands as the server process's user.

Authentication depends on the long-term connection key and the peer's
enrollment. A client enrolled as a hardware identity must present a signed
FIDO user-presence flag. Use a token configured to enforce physical touch;
axsh can check the signed flag but cannot inspect the token's button policy.

## Session hijacking

Each peer chooses its own long-term identity algorithm. ML-DSA-44 is the
default. A classical (non-ML-DSA) identity does not provide post-quantum
authentication.

The bandwidth overhead of ML-DSA signatures is too high to use on every packet.
Therefore the actual payload is secured with only ed25519 signatures.

This means that someone with a quantum computer can hijack a connection already
in progress, if they crack the key during the lifetime of the connection.  But
cannot establish a new connection under a false identity.

To limit the time that the Ed25519 key is exposed, each session uses fresh
Ed25519 signing keys for stream records. Even with post-quantum identities, an
attacker who can break Ed25519 during a session could forge records. There is no
periodic rekeying implemented yet.

In the future I hope we can replace Ed25519 with something both quantum safe and
has short signatures.

## Replay and truncation

Connection signing (in `ClientHello` and `ServerComplete`) is protected against
replay using a random 64bit integer, so handshakes can't be replayed.

Packet signatures use a counter to prevent replay and reorder within a
connection. The counter is not sent, but is part of what is signed.

See the [protocol](PROTOCOL.md) for the exact signed fields.

## Memory safety

This code depends on aws-lc-sys, which in turn is written in C. It should be
possible to replace it with the ml-dsa, sha2, and ed25519 crates.
