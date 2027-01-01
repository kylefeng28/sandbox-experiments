mod boot;
mod builds;
mod dialog;
mod enforce;
use enforce::Client;
use serde_json::{Value, json};
use sinter_fanotify::{Event, Monitor};
use sinter_measure::measure;
use sinter_policy::Mode;
use sinterd::{config::Config, rules};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

const USAGE: &str = "Usage: sinterd run MOUNT_PATH [UID]
       sinterd monitor MOUNT_PATH
       sinterd lockdown MOUNT_PATH [--developer UID]
       sinterd standalone MOUNT_PATH UID
       sinterd service MOUNT_PATH

Each mount command covers the entire containing mount.
Run reads /etc/sinter/config.toml. Standalone requires a non-root UID.
Monitor only observes. Foreground lockdown and standalone block immediately.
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

fn lockdown(path: &Path, developer: Option<u32>) -> io::Result<()> {
    enforce::run(
        path,
        rules::Rules::load()?,
        Client::Lockdown { developer },
        Config::load()?.policy,
    )
}

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let command = command.as_deref().and_then(|s| s.to_str());
    let mut out = io::stdout();
    match (command, args.next(), args.next()) {
        (Some("--help" | "-h"), None, None) => writeln!(out, "{USAGE}"),
        (Some("monitor"), Some(path), None) => monitor(Path::new(&path)),
        (Some("service"), Some(path), None) => enforce::service(Path::new(&path)),
        (Some("interactive"), ..) => Err(io::Error::other(
            "use standalone with [policy] require_trusted_publisher = true in /etc/sinter/config.toml",
        )),
        (Some("lockdown"), Some(path), Some(flag)) if flag == "--developer" => {
            let user = args.next().ok_or_else(|| io::Error::other(USAGE))?;
            if args.next().is_some() {
                return Err(io::Error::other(USAGE));
            }
            let uid = rules::account(user.to_str().unwrap_or(""))?;
            lockdown(Path::new(&path), Some(uid))
        }
        // Preserve the old opt-in invocation without a separate client mode.
        (Some("developer"), Some(path), Some(user)) if args.next().is_none() => lockdown(
            Path::new(&path),
            Some(rules::account(user.to_str().unwrap_or(""))?),
        ),
        (Some(command @ ("run" | "standalone" | "lockdown")), Some(path), user)
            if args.next().is_none() =>
        {
            let config = Config::load()?;
            let path = Path::new(&path);
            let mode = match command {
                "standalone" => Mode::Standalone,
                "lockdown" => Mode::Lockdown,
                _ => config.client.mode,
            };
            let client = match (mode, user) {
                (Mode::Monitor, None) => return monitor(path),
                (Mode::Lockdown, None) => Client::Lockdown { developer: None },
                (Mode::Standalone, Some(user)) => {
                    Client::Standalone(rules::account(user.to_str().unwrap_or(""))?)
                }
                _ => return Err(io::Error::other(USAGE)),
            };
            enforce::run(path, rules::Rules::load()?, client, config.policy)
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
    use std::fs::File;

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
