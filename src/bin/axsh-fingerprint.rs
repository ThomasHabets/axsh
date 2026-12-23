//! axsh public key fingerprinter.
#![allow(clippy::unnecessary_debug_formatting)]
use clap::Parser;

/// axsh public key fingerprinter.
///
/// Takes a public key and prints the checksum of it.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Public key file, or - to read from standard input.
    input: std::path::PathBuf,
}

/// Load one public key from an authorized-key or known-hosts line.
fn load_public_key(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let contents = if path.as_os_str() == "-" {
        std::io::read_to_string(std::io::stdin())?
    } else {
        std::fs::read_to_string(path).map_err(|err| {
            std::io::Error::new(
                err.kind(),
                format!("failed to read public key file {path:?}: {err}"),
            )
        })?
    };
    let mut public_key = None;

    for (lineno, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let key = match line.split_whitespace().count() {
            2 => axsh::parse_authorized_conn_key(line),
            3 => axsh::parse_known_host(line).map(|(_, key)| key),
            _ => Err(anyhow::anyhow!(
                "expected '<key-type> <base64>' or '<host> <key-type> <base64>'"
            )),
        }
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{path:?}:{}: {e}", lineno + 1),
            )
        })?;

        if public_key.replace(key).is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{path:?}: expected exactly one public key entry"),
            ));
        }
    }

    public_key.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{path:?}: no public key entry found"),
        )
    })
}

fn main() -> std::io::Result<()> {
    let args = Args::parse();
    let public_key = load_public_key(&args.input)?;
    println!("{}", axsh::format_sha256_fingerprint(&public_key));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time went backwards")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "axsh-fingerprint-{name}-{}-{nanos}.txt",
            std::process::id()
        ))
    }

    #[test]
    fn load_public_key_parses_authorized_key_line() {
        let path = unique_test_path("authorized");
        let expected = axsh::ConnSign::new().unwrap().public_key_bytes().unwrap();
        std::fs::write(&path, axsh::format_authorized_conn_key(&expected))
            .expect("failed to write public key file");

        let public_key = load_public_key(&path).expect("failed to load public key");
        assert_eq!(public_key, expected);

        std::fs::remove_file(path).expect("failed to remove public key file");
    }

    #[test]
    fn load_public_key_parses_known_host_line() {
        let path = unique_test_path("known-host");
        let expected = axsh::ConnSign::new().unwrap().public_key_bytes().unwrap();
        std::fs::write(&path, axsh::format_known_host("example:12345", &expected))
            .expect("failed to write public key file");

        let public_key = load_public_key(&path).expect("failed to load public key");
        assert_eq!(public_key, expected);

        std::fs::remove_file(path).expect("failed to remove public key file");
    }

    #[test]
    fn load_public_key_rejects_multiple_entries() {
        let path = unique_test_path("multiple");
        let line = axsh::format_authorized_conn_key(
            &axsh::ConnSign::new().unwrap().public_key_bytes().unwrap(),
        );
        std::fs::write(&path, format!("{line}\n{line}\n"))
            .expect("failed to write public key file");

        let err = load_public_key(&path).expect_err("loaded multiple public key entries");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        std::fs::remove_file(path).expect("failed to remove public key file");
    }
}
