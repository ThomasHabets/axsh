//! Generate a long-term axsh connection identity.
use axsh::{Algorithm, ConnSign, Role, fido2_algorithms, fido2_devices};
use clap::{ArgGroup, Parser, ValueEnum};

#[derive(Parser)]
#[command(version, group(ArgGroup::new("fido2_action").args(["role", "list"])))]
struct Args {
    #[arg(required_unless_present = "list")]
    output: Option<std::path::PathBuf>,
    /// List COSE signature algorithms on all detected FIDO devices.
    #[arg(long, conflicts_with_all = ["output", "algorithm"])]
    list: bool,
    /// Signature algorithm (default: mldsa44).
    #[arg(long, value_enum)]
    algorithm: Option<Algorithm>,
    /// Enroll a FIDO2 hardware credential.
    #[arg(long, requires = "fido2_action")]
    fido2: bool,
    #[arg(long, value_enum, requires = "fido2")]
    role: Option<Role>,
    /// FIDO2 hidraw device path.
    #[arg(long, requires = "fido2_action")]
    device: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    #[allow(clippy::unnecessary_debug_formatting)]
    let device_string = args
        .device
        .map(|x| x.into_os_string().into_string())
        .transpose()
        .map_err(|p| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid UTF-8 in path: {p:?}"),
            )
        })?;
    if args.list {
        return list_algorithms(device_string).await;
    }
    let output = args.output.expect("clap requires an output unless listing");
    let algorithm = args.algorithm.unwrap_or_default();
    let key = if let Some(role) = args.role {
        anyhow::ensure!(!output.try_exists()?, "output already exists");
        ConnSign::enroll_with_algorithm(role, device_string, algorithm).await?
    } else {
        ConnSign::new_with_algorithm(algorithm)?
    };
    key.write_to_file(&output)?;
    println!("wrote {}", output.display());
    Ok(())
}

async fn list_algorithms(device: Option<String>) -> anyhow::Result<()> {
    let devices = match device {
        Some(device) => vec![device],
        None => fido2_devices()?
            .into_iter()
            .map(|path| path.display().to_string())
            .collect(),
    };
    anyhow::ensure!(!devices.is_empty(), "no FIDO HID devices found");
    let mut queried = false;
    for device in devices {
        println!("{device}");
        let algorithms = match fido2_algorithms(Some(device.clone())).await {
            Ok(algorithms) => algorithms,
            Err(err) => {
                println!("  Error: {err:#}");
                continue;
            }
        };
        queried = true;
        match algorithms {
            Some(ids) if !ids.is_empty() => {
                for id in ids {
                    if let Some(name) = Algorithm::from_cose_id(id)
                        .and_then(|algorithm| algorithm.to_possible_value())
                    {
                        println!("  {id}\t{}", name.get_name());
                    } else {
                        println!("  {id}");
                    }
                }
            }
            Some(_) => println!("  The device advertised an empty algorithm list."),
            None => println!("  The device did not advertise an algorithm list."),
        }
    }
    anyhow::ensure!(queried, "could not query any FIDO device");
    Ok(())
}
