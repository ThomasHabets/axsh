//! axsh secure shell server.
#![allow(clippy::unnecessary_debug_formatting)]
use std::collections::HashMap;
use std::process::Stdio;
use std::str::FromStr;
use std::sync::Arc;

use agw::r#async::AGW;
use anyhow::anyhow;
use clap::Parser;
use futures_util::{StreamExt, stream::FuturesUnordered};
use log::info;
mod common;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
};

use axsh::{
    ConnSign, LogLevel, SHA256_DIGEST_LEN, ServerStreamBuilder, init_logging,
    parse_authorized_conn_key, sha256_bytes,
};

/// axsh secure shell server.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address of AGW server, if using AX.25.
    #[arg(long)]
    agw_addr: Option<String>,

    /// Radio port on the AGW server (1–255).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..), requires = "agw_addr")]
    agw_port: u8,

    /// Address to listen to. E.g. `M0QQQ-9` or `[::]:12345`.
    #[arg(short, long)]
    listen: Option<String>,

    /// File containing server private key.
    #[arg(short = 'k', long = "key", default_value = "axshd-conn-sign.pk8")]
    key_path: std::path::PathBuf,

    /// File containing authorized public keys.
    #[arg(short = 'a', long = "authorized-keys")]
    authorized_keys_path: std::path::PathBuf,

    /// Log level for stderr diagnostics.
    #[arg(short = 'v', long = "log-level", value_enum, default_value = "info")]
    log_level: LogLevel,

    /// Handshake timeout in seconds.
    #[arg(long = "handshake-timeout", default_value = axsh::DEFAULT_HANDSHAKE_TIMEOUT_STR, value_parser = axsh::parse_duration)]
    handshake_timeout_secs: std::time::Duration,

    /// FIDO2 hidraw device path for a hardware identity.
    #[arg(long)]
    device: Option<String>,
}

/// Load authorized keys from file. One typed pubkey per line.
fn load_authorized_keys(
    path: &std::path::Path,
) -> std::io::Result<HashMap<[u8; SHA256_DIGEST_LEN], Vec<u8>>> {
    let contents = std::fs::read_to_string(path).map_err(|err| {
        std::io::Error::new(
            err.kind(),
            format!("failed to read authorized_keys file {path:?}: {err}"),
        )
    })?;
    let mut keys = HashMap::new();
    for (lineno, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let key = parse_authorized_conn_key(line).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{path:?}:{}: {e}", lineno + 1),
            )
        })?;
        let digest = sha256_bytes(&key);
        if keys.insert(digest, key).is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{path:?}:{}: duplicate authorized key digest", lineno + 1),
            ));
        }
    }
    Ok(keys)
}

// Signal the whole command group before Tokio drops and reaps the shell.
struct CommandGroup(Option<u32>);

impl Drop for CommandGroup {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let Ok(pgid) = libc::pid_t::try_from(pid) else {
                log::warn!("invalid command group ID {pid}");
                return;
            };
            // SAFETY: process_group(0) made the child its own group leader.
            // Never pass zero, which would signal the daemon's own group.
            if pgid > 0 && unsafe { libc::killpg(pgid, libc::SIGKILL) } == -1 {
                let err = std::io::Error::last_os_error();
                log::warn!("could not stop command group {pid}: {err}");
            }
        }
    }
}

/// Run one shell command line and stream its stdout and stderr to the client.
async fn run_command_line<W: tokio::io::AsyncWrite + Unpin>(
    write: &mut W,
    command: &str,
) -> std::io::Result<()> {
    let mut child = Command::new("/bin/sh")
        .arg("-lc")
        .arg(command)
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut group = CommandGroup(child.id());
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("child stdout was not captured"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("child stderr was not captured"))?;
    let mut stdout_open = true;
    let mut stderr_open = true;
    let mut stdout_buf = [0u8; 4096];
    let mut stderr_buf = [0u8; 4096];

    while stdout_open || stderr_open {
        tokio::select! {
            read_result = stdout.read(&mut stdout_buf), if stdout_open => {
                let n = read_result?;
                if n == 0 {
                    stdout_open = false;
                } else {
                    write.write_all(&stdout_buf[..n]).await?;
                    write.flush().await?;
                }
            }
            read_result = stderr.read(&mut stderr_buf), if stderr_open => {
                let n = read_result?;
                if n == 0 {
                    stderr_open = false;
                } else {
                    write.write_all(&stderr_buf[..n]).await?;
                    write.flush().await?;
                }
            }
        }
    }

    let status = child.wait().await?;
    group.0 = None;
    let exit_status = status
        .code()
        .map_or_else(|| format!("unknown ({status})"), |code| code.to_string());
    write
        .write_all(format!(">>> Exit status {exit_status}\n").as_bytes())
        .await?;
    write.flush().await?;
    Ok(())
}

/// Handle one connected client.
async fn handle_connection(
    stream: impl AsyncReadWrite,
    conn_sign: Arc<ConnSign>,
    authorized_keys_path: &std::path::Path,
    handshake_timeout: std::time::Duration,
) -> std::io::Result<()> {
    let authorized_keys = load_authorized_keys(authorized_keys_path)?;
    let stream = ServerStreamBuilder::new()
        .handshake_timeout(handshake_timeout)
        .build(stream, conn_sign.as_ref(), &authorized_keys)
        .await?;
    serve_commands(stream).await?;
    log::info!("client disconnected");
    Ok(())
}

async fn serve_commands(stream: impl AsyncReadWrite) -> std::io::Result<()> {
    let (read, mut write) = tokio::io::split(stream);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    // A read failure cancels the running command. Clean EOF drains the queue.
    let receive = async move {
        let mut reader = tokio::io::BufReader::new(read);
        while let Some(command) = common::read_command(&mut reader).await? {
            tx.send(command)
                .await
                .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
        }
        Ok::<(), std::io::Error>(())
    };
    let execute = async move {
        while let Some(command) = rx.recv().await {
            log::info!("executing command from client: {command}");
            run_command_line(&mut write, &command).await?;
        }
        write.shutdown().await
    };
    tokio::try_join!(receive, execute)?;
    Ok(())
}

trait AsyncReadWrite: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

const ACCEPT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_logging(args.log_level).map_err(std::io::Error::other)?;
    let handshake_timeout = args.handshake_timeout_secs;
    let conn_sign = Arc::new(
        ConnSign::from_file(&args.key_path)
            .map_err(std::io::Error::other)?
            .for_role(axsh::Role::Server, args.device)
            .map_err(std::io::Error::other)?,
    );

    if let Some(agw_addr) = args.agw_addr {
        let Some(my_addr) = args.listen else {
            return Err(anyhow!("Must provide a -l listen address"));
        };
        let my_addr = &agw::Call::from_str(&my_addr).map_err(std::io::Error::other)?;
        let mut restarting = false;
        loop {
            if restarting {
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
            }
            let agw = match AGW::new(&agw_addr).await {
                Ok(agw) => agw,
                Err(e) if restarting => {
                    log::warn!("AGW reconnect failed: {e}");
                    continue;
                }
                Err(e) => return Err(std::io::Error::other(e).into()),
            };
            let mut listener = match agw.listen(agw::Port(args.agw_port), my_addr).await {
                Ok(listener) => listener,
                Err(e) if restarting => {
                    log::warn!("AGW re-registration failed: {e}");
                    continue;
                }
                Err(e) => return Err(std::io::Error::other(e).into()),
            };
            info!("Listening on AGW port {} as {my_addr}", args.agw_port);
            let mut sessions = FuturesUnordered::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let stream = match accepted {
                            Ok(stream) => stream,
                            Err(e) => {
                                // A closed AGW accept channel cannot be reused.
                                log::warn!("AGW accept failed: {e}; reconnecting");
                                restarting = true;
                                break;
                            }
                        };
                        let addr = stream.dst().clone();
                        info!("Got connection from {addr}");
                        let conn_sign = Arc::clone(&conn_sign);
                        let authorized_keys_path = args.authorized_keys_path.clone();
                        sessions.push(async move {
                            if let Err(e) = handle_connection(stream, conn_sign, &authorized_keys_path, handshake_timeout).await {
                                log::error!("connection {addr} error: {e}");
                            }
                        });
                    }
                    _ = sessions.next(), if !sessions.is_empty() => {}
                }
            }
        }
    }

    let Some(my_addr) = args.listen else {
        return Err(anyhow!("Must provide a -l listen address"));
    };
    let listener = TcpListener::bind(my_addr).await?;
    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(connection) => connection,
            Err(e) => {
                log::warn!("TCP accept failed: {e}; retrying");
                // Avoid spinning while file descriptors are exhausted.
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                continue;
            }
        };
        let conn_sign = Arc::clone(&conn_sign);

        let authorized_keys_path = args.authorized_keys_path.clone();
        tokio::spawn(async move {
            if let Err(e) =
                handle_connection(stream, conn_sign, &authorized_keys_path, handshake_timeout).await
            {
                log::error!("connection {addr} error: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    // TODO: use a real temp file generator.
    fn unique_test_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time went backwards")
            .as_nanos();
        std::env::temp_dir().join(format!("axshd-{name}-{}-{nanos}.txt", std::process::id()))
    }

    #[test]
    fn load_authorized_keys_parses_base64_lines() {
        let path = unique_test_path("authorized");
        let first = ConnSign::new().unwrap().public_key_bytes().unwrap();
        let second = ConnSign::new().unwrap().public_key_bytes().unwrap();
        std::fs::write(
            &path,
            format!(
                "# comment\n{}\n\n{}\n",
                axsh::format_authorized_conn_key(&first),
                axsh::format_authorized_conn_key(&second)
            ),
        )
        .unwrap();
        let keys = load_authorized_keys(&path).unwrap();
        let expected = HashMap::from([
            (sha256_bytes(&first), first),
            (sha256_bytes(&second), second),
        ]);
        assert_eq!(keys, expected);

        std::fs::remove_file(path).expect("failed to remove allowlist");
    }

    #[test]
    fn load_authorized_keys_rejects_invalid_base64() {
        let path = unique_test_path("invalid-authorized");
        std::fs::write(&path, "axsh-mldsa44-v1 not-base64!\n").expect("failed to write allowlist");

        let err = load_authorized_keys(&path).expect_err("loaded invalid allowlist");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        std::fs::remove_file(path).expect("failed to remove allowlist");
    }

    #[test]
    fn load_authorized_keys_rejects_wrong_key_type() {
        let path = unique_test_path("wrong-type");
        std::fs::write(&path, "ed25519 Zg==\n").expect("failed to write allowlist");

        let err = load_authorized_keys(&path).expect_err("loaded wrong key type");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        std::fs::remove_file(path).expect("failed to remove allowlist");
    }

    #[test]
    fn load_authorized_keys_rejects_duplicate_digest() {
        let path = unique_test_path("duplicate-authorized");
        let line =
            axsh::format_authorized_conn_key(&ConnSign::new().unwrap().public_key_bytes().unwrap());
        std::fs::write(&path, format!("{line}\n{line}\n")).expect("failed to write allowlist");

        let err = load_authorized_keys(&path).expect_err("loaded duplicate allowlist");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        std::fs::remove_file(path).expect("failed to remove allowlist");
    }

    #[tokio::test]
    async fn failed_output_stops_command_group() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("survived");
        let command = format!("(sleep 1; touch '{}') & echo ready; wait", marker.display());
        let (mut writer, reader) = tokio::io::duplex(16);
        drop(reader);
        let error = run_command_line(&mut writer, &command).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        assert!(!marker.exists());
        Ok(())
    }

    #[tokio::test]
    async fn run_command_line_streams_output() {
        let (mut read, mut write) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            run_command_line(&mut write, "printf 'out\\n'; printf 'err\\n' >&2")
                .await
                .expect("command failed");
        });

        let mut output = Vec::new();
        read.read_to_end(&mut output)
            .await
            .expect("failed to read command output");
        writer.await.expect("writer task panicked");

        let output = String::from_utf8(output).expect("output was not utf-8");
        assert!(
            output.contains("out\n"),
            "missing stdout output: {output:?}"
        );
        assert!(
            output.contains("err\n"),
            "missing stderr output: {output:?}"
        );
        assert!(
            output.contains(">>> Exit status 0\n"),
            "missing exit status output: {output:?}"
        );
    }
}
