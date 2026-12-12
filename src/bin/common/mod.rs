use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

const MAX_COMMAND_BYTES: usize = 64 * 1024;

/// Read one command, allowing space for the optional CRLF terminator.
pub(super) async fn read_command(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> io::Result<Option<String>> {
    let mut line = String::new();
    let mut limited = reader.take(MAX_COMMAND_BYTES as u64 + 2);
    if limited.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    if line.len() > MAX_COMMAND_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "command exceeds 64 KiB",
        ));
    }
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn command_limit_excludes_line_ending() -> io::Result<()> {
        let full = "x".repeat(MAX_COMMAND_BYTES);
        let input = format!("{full}\r\nend");
        let mut reader = input.as_bytes();
        assert_eq!(read_command(&mut reader).await?, Some(full.clone()));
        assert_eq!(read_command(&mut reader).await?.as_deref(), Some("end"));
        assert_eq!(read_command(&mut reader).await?, None);
        let oversized = format!("{full}xxx");
        assert_eq!(
            read_command(&mut oversized.as_bytes())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    }
}
