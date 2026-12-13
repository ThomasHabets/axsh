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
default, but a classical identity does not provide post-quantum authentication.

To limit airtime, each session uses fresh Ed25519 signing keys for stream
records. Even with post-quantum identities, an attacker who can break
Ed25519 during a session could forge records. There is no periodic rekeying.

## Replay and truncation

Handshake proofs bind fresh challenges to the session keys. Per-direction
counters and signed record types protect against replay, reordering and
substitution. A signed end-of-stream distinguishes a clean shutdown from
a dropped connection. An attacker can still interrupt communication.

See the [protocol](PROTOCOL.md) for the exact signed fields.

## Memory safety

This code depends on aws-lc-sys, which in turn is written in C. It should be
possible to replace it with the ml-dsa, sha2, and ed25519 crates.
