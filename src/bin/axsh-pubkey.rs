//! axsh public key extractor.
use clap::Parser;

/// axsh public key extractor.
///
/// Extracts the public key from a long lived on disk `ConnSign` key file.
#[derive(Parser)]
#[command(version)]
struct Args {
    input: Vec<std::path::PathBuf>,
}

fn main() -> std::io::Result<()> {
    let args = Args::parse();
    for f in &args.input {
        let key = axsh::ConnSign::from_file(f).map_err(std::io::Error::other)?;
        let public_key = key.public_key_bytes().map_err(std::io::Error::other)?;
        println!("{}", axsh::format_authorized_conn_key(&public_key));
    }
    Ok(())
}
