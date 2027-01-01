use serde_json::json;
use sinter_measure::measure;
use sinterd::rules;
use std::fs::File;
use std::io::{self, Write};

const USAGE: &str = "Usage: sinterctl inspect FILE
       sinterctl check-policy";

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let command = command.as_deref().and_then(|s| s.to_str());
    let mut out = io::stdout();
    match (command, args.next(), args.next()) {
        (Some("--help" | "-h"), None, None) => writeln!(out, "{USAGE}"),
        (Some("check-policy"), None, None) => {
            let config = sinterd::config::Config::load()?;
            if !rules::Rules::load()?.has_baseline() {
                return Err(io::Error::other("no system-wide approvals"));
            }
            writeln!(
                out,
                "Policy parsed. Configured mode: {:?}, require_trusted_publisher = {}. At least one system approval exists. Boot and login coverage still require review.",
                config.client.mode, config.policy.require_trusted_publisher
            )
        }
        (Some("inspect"), Some(path), None) => {
            let hash = measure(&File::open(path)?)?;
            writeln!(
                out,
                "{}",
                json!({"event":"inspect", "sha256":hex::encode(hash)})
            )
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sinterctl: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
