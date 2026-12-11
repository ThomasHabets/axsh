use std::{process::Stdio, time::Duration};

use agw::test_server::TestServer;
use anyhow::{Context, Result, ensure};
use axsh::{ConnSign, format_authorized_conn_key, format_known_host};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

#[tokio::test]
async fn concurrent_agw_shells() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), exercise_shells())
        .await
        .context("AGW shell test timed out")?
}

async fn exercise_shells() -> Result<()> {
    let server = TestServer::start()?;
    let addr = server.local_addr().to_string();
    let dir = tempfile::tempdir()?;
    let client_key = ConnSign::new()?;
    let server_key = ConnSign::new()?;
    client_key.write_to_file(dir.path().join("client.key"))?;
    server_key.write_to_file(dir.path().join("server.key"))?;
    std::fs::write(
        dir.path().join("authorized"),
        format_authorized_conn_key(&client_key.public_key_bytes()?),
    )?;
    std::fs::write(
        dir.path().join("known"),
        format_known_host("Service", &server_key.public_key_bytes()?),
    )?;

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_axshd"))
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args([
            "--agw-addr",
            &addr,
            "--agw-port",
            "2",
            "--listen",
            "SERVICE",
            "-k",
            "server.key",
            "-a",
            "authorized",
        ])
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut logs = BufReader::new(daemon.stderr.take().unwrap()).lines();
    loop {
        let line = logs
            .next_line()
            .await?
            .context("daemon exited before registering")?;
        if line.contains("Listening on AGW port 2 as SERVICE") {
            break;
        }
    }

    let mut clients = Vec::new();
    for call in ["FIRST", "SECOND"] {
        let mut client = Command::new(env!("CARGO_BIN_EXE_axsh"))
            .current_dir(dir.path())
            .args([
                "--agw-addr",
                &addr,
                "--agw-port",
                "2",
                "-s",
                call,
                "-k",
                "client.key",
                "--known-hosts",
                "known",
                "SERVICE",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut output = BufReader::new(client.stdout.take().unwrap()).lines();
        client
            .stdin
            .as_mut()
            .unwrap()
            .write_all(format!("echo {call}\n").as_bytes())
            .await?;
        assert_eq!(output.next_line().await?.as_deref(), Some(call));
        assert_eq!(
            output.next_line().await?.as_deref(),
            Some(">>> Exit status 0")
        );
        // Keep the first shell open while the second connects and runs a command.
        clients.push(client);
    }
    for client in &mut clients {
        drop(client.stdin.take());
    }
    for mut client in clients {
        ensure!(
            client.wait().await?.success(),
            "client failed at disconnect"
        );
    }
    daemon.kill().await?;
    Ok(())
}
