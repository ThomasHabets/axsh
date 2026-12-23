# Development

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
* Add `#[must_use]` to `PacketSign::sign`
* Change `known_hosts` and maybe other stuff to default to `~/.axsh/`
