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
use std::path::{Path, PathBuf};

const USAGE: &str = "Usage: sinterd run MOUNT_PATH [UID]
       sinterd monitor MOUNT_PATH
       sinterd lockdown MOUNT_PATH [--developer UID]
       sinterd standalone MOUNT_PATH UID
       sinterd service MOUNT_PATH

Each mount command covers the entire containing mount.
Run reads /etc/sinter/config.toml. Standalone requires a non-root UID.
Monitor only observes. Foreground lockdown and standalone block immediately.
Service monitors until reboot, standalone confirmation and desktop readiness.";

struct Execution {
    pid: i32,
    path_hint: Option<PathBuf>,
    digest: io::Result<rules::Hash>,
}

impl Execution {
    fn capture(pid: i32, file: &std::fs::File) -> Self {
        Self {
            pid,
            path_hint: std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok(),
            digest: measure(file),
        }
    }

    fn record(&self, mode: Mode, rules: Option<&rules::Rules>, allow: bool, reason: &str) -> Value {
        let digest = self.digest.as_ref().ok();
        let system_policy = match (rules, digest) {
            (Some(r), Some(d)) if r.deny.contains(d) => "blocked",
            (Some(r), Some(d)) if r.system_approved(d) => "approved",
            (Some(_), Some(_)) => "unknown",
            _ => "unavailable",
        };
        let mut record = json!({
            "event": "open_exec",
            "mode": mode,
            "system_policy": system_policy,
            "decision": if allow { "allow" } else { "deny" },
            "reason": reason,
            "pid": self.pid,
            "path_hint": self.path_hint.as_ref().map(|p| p.to_string_lossy()),
            "sha256": digest.map(hex::encode),
        });
        if let Err(err) = &self.digest {
            record["measurement_error"] = json!(err.to_string());
        }
        record
    }
}

fn audit(event: Event, rules: Option<&rules::Rules>) -> Value {
    match event {
        Event::Overflow => json!({"event": "queue_overflow", "coverage": "incomplete"}),
        Event::Open { pid, file } => {
            Execution::capture(pid, &file).record(Mode::Monitor, rules, true, "monitor")
        }
    }
}

fn log_observation(event: Event, rules: Option<&rules::Rules>) -> io::Result<()> {
    let record = audit(event, rules);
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
        assert_eq!(audit(Event::Overflow, None)["coverage"], "incomplete");
        let record = audit(
            Event::Open {
                pid: 15,
                file: File::open(".").unwrap(),
            },
            None,
        );
        assert!(record["measurement_error"].is_string());
        assert_eq!(record.get("sha256"), Some(&Value::Null));
        assert_eq!(record["system_policy"], "unavailable");
        assert_eq!(record["decision"], "allow");
        let failed = Execution::capture(15, &File::open(".").unwrap()).record(
            Mode::Lockdown,
            Some(&rules::Rules::default()),
            false,
            "measurement_failed",
        );
        assert_eq!(failed["decision"], "deny");
        assert_eq!(failed["system_policy"], "unavailable");
        assert_eq!(failed.get("sha256"), Some(&Value::Null));
        assert_eq!(failed["measurement_error"], record["measurement_error"]);
        assert_eq!(failed["path_hint"], record["path_hint"]);
    }

    #[test]
    fn decisions_keep_the_observed_path_and_digest_after_close() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let execution = Execution::capture(42, &file);
        let mut rules = rules::Rules::default();
        let digest = *execution.digest.as_ref().unwrap();
        rules.allow.insert(digest);
        rules.deny.insert(digest);
        let observed = audit(Event::Open { pid: 42, file }, Some(&rules));
        assert_eq!(observed["mode"], "monitor");
        assert_eq!(observed["system_policy"], "blocked");
        assert_eq!(observed["decision"], "allow");
        assert_eq!(observed["reason"], "monitor");
        assert_eq!(
            observed["path_hint"],
            std::env::current_exe().unwrap().to_string_lossy().as_ref()
        );
        let denied = execution.record(Mode::Lockdown, Some(&rules), false, "blocked");
        assert_eq!(denied["mode"], "lockdown");
        assert_eq!(denied["system_policy"], "blocked");
        assert_eq!(denied["decision"], "deny");
        rules.deny.clear();
        let allowed = execution.record(Mode::Standalone, Some(&rules), true, "local_exception");
        assert_eq!(allowed["mode"], "standalone");
        assert_eq!(allowed["system_policy"], "approved");
        assert_eq!(allowed["decision"], "allow");
        for (decision, reason) in [(allowed, "local_exception"), (denied, "blocked")] {
            for key in ["pid", "path_hint", "sha256"] {
                assert_eq!(decision[key], observed[key]);
            }
            assert_eq!(decision["event"], "open_exec");
            assert!(decision.get("allow").is_none());
            assert_eq!(decision["reason"], reason);
        }
    }

    #[test]
    fn unavailable_path_is_explicitly_null() {
        let execution = Execution {
            pid: 42,
            path_hint: None,
            digest: Ok([0; 32]),
        };
        let record = execution.record(
            Mode::Standalone,
            Some(&rules::Rules::default()),
            true,
            "once",
        );
        assert_eq!(record.get("path_hint"), Some(&Value::Null));
        assert_eq!(record["decision"], "allow");
        assert_eq!(record["system_policy"], "unknown");
        assert!(record["sha256"].is_string());
    }

    #[test]
    fn records_the_open_file_digest() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let expected = hex::encode(measure(&file).unwrap());
        let record = audit(Event::Open { pid: 42, file }, None);
        assert_eq!(record["system_policy"], "unavailable");
        assert_eq!(record["pid"], 42);
        assert_eq!(record["sha256"], expected);
    }
}
