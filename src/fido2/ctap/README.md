# Vendored CTAP subset

Based on [keyroost-ctap 0.17.0](https://crates.io/crates/keyroost-ctap/0.17.0). The upstream license texts are retained here.
The CBOR codec, authenticator data reader, and Linux CTAPHID framing are
trimmed to the operations axsh uses. The PIN token flow uses the existing
AWS-LC dependency for P-256 ECDH, HKDF, AES-CBC, and HMAC.
