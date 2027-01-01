mod boot;
mod builds;
mod dialog;
mod enforce;
mod rules;
use enforce::Client;
use sinter_fanotify::{Event, Monitor};
use sinter_measure::measure;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

const USAGE: &str = "Usage: sinterd inspect FILE
       sinterd check-policy
       sinterd monitor MOUNT_PATH
       sinterd lockdown MOUNT_PATH
       sinterd standalone MOUNT_PATH UID
       sinterd interactive MOUNT_PATH UID
       sinterd developer MOUNT_PATH UID
       sinterd service MOUNT_PATH

Each mount command covers the entire containing mount.
Monitor only observes. Lockdown, standalone, interactive and developer block immediately.
Service monitors until reboot, standalone confirmation and desktop readiness.";

fn audit(event: Event) -> Value {
    match event {
        Event::Overflow => json!({"event": "queue_overflow", "coverage": "incomplete"}),
        Event::Open { pid, file } => {
            let path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok();
            let mut record = json!({
                "event": "open_exec",
                "pid": pid,
                "path_hint": path.as_ref().map(|p| p.to_string_lossy()),
            });
            match measure(&file) {
                Ok(hash) => record["sha256"] = json!(hex::encode(hash)),
                Err(err) => record["measurement_error"] = json!(err.to_string()),
            }
            record
        }
    }
}

fn log_observation(event: Event, rules: Option<&rules::Rules>) -> io::Result<()> {
    let mut record = audit(event);
    if let Some(digest) = record["sha256"]
        .as_str()
        .and_then(|v| hex::decode(v).ok())
        .and_then(|v| rules::Hash::try_from(v).ok())
    {
        record["system_policy"] = json!(match rules {
            Some(r) if r.deny.contains(&digest) => "blocked",
            Some(r) if r.system_approved(&digest) => "approved",
            Some(_) => "unknown",
            None => "unavailable",
        });
    }
    let mut out = io::stdout().lock();
    writeln!(out, "{record}")?;
    out.flush()
}

fn monitor(path: &Path) -> io::Result<()> {
    let rules = rules::Rules::load().ok();
    let mut monitor = Monitor::new(path)?;
    loop {
        log_observation(monitor.next_event()?, rules.as_ref())?
    }
}

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let command = command.as_deref().and_then(|s| s.to_str());
    let mut out = io::stdout();
    match (command, args.next(), args.next()) {
        (Some("--help" | "-h"), None, None) => writeln!(out, "{USAGE}"),
        (Some("check-policy"), None, None) => {
            if !rules::Rules::load()?.has_baseline() {
                return Err(io::Error::other("no system-wide approvals"));
            }
            writeln!(
                out,
                "Policy parsed. At least one system approval exists. Boot and login coverage still require review."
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
        (Some("monitor"), Some(path), None) => monitor(Path::new(&path)),
        (Some("service"), Some(path), None) => enforce::service(Path::new(&path)),
        (Some("lockdown"), Some(path), None) => {
            enforce::run(Path::new(&path), rules::Rules::load()?, Client::Lockdown)
        }
        (Some(mode @ ("standalone" | "interactive" | "developer")), Some(path), Some(user))
            if args.next().is_none() =>
        {
            let uid = rules::account(user.to_str().unwrap_or(""))?;
            enforce::run(
                Path::new(&path),
                rules::Rules::load()?,
                match mode {
                    "standalone" => Client::Standalone(uid),
                    "interactive" => Client::Interactive(uid),
                    _ => Client::Developer(uid),
                },
            )
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sinterd: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_overflow_and_failed_measurements() {
        assert_eq!(audit(Event::Overflow)["coverage"], "incomplete");
        let record = audit(Event::Open {
            pid: 15,
            file: File::open(".").unwrap(),
        });
        assert!(record["measurement_error"].is_string());
        assert!(record.get("sha256").is_none());
    }

    #[test]
    fn records_the_open_file_digest() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let expected = hex::encode(measure(&file).unwrap());
        let record = audit(Event::Open { pid: 42, file });
        assert_eq!(record["pid"], 42);
        assert_eq!(record["sha256"], expected);
    }
}
