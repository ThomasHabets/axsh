//! Generate a long-term axsh ML-DSA-44 identity.
use axsh::{Algorithm, ConnSign, Role};
use clap::Parser;

#[derive(Parser)]
#[command(version)]
struct Args {
    output: std::path::PathBuf,
    /// Signature algorithm (default: mldsa44).
    #[arg(long, value_enum)]
    algorithm: Option<Algorithm>,
    /// Enroll a FIDO2 hardware credential.
    #[arg(long, requires = "role")]
    fido2: bool,
    #[arg(long, value_enum, requires = "fido2")]
    role: Option<Role>,
    /// FIDO2 hidraw device path.
    #[arg(long, requires = "fido2")]
    device: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let algorithm = args.algorithm.unwrap_or_default();
    let key = if let Some(role) = args.role {
        anyhow::ensure!(!args.output.try_exists()?, "output already exists");
        ConnSign::enroll_with_algorithm(role, args.device, algorithm).await?
    } else if algorithm == Algorithm::Mldsa44Es256 {
        ConnSign::new_composite()?
    } else {
        ConnSign::new()?
    };
    key.write_to_file(&args.output)?;
    println!("wrote {}", args.output.display());
    Ok(())
}
