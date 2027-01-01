use sinter_fanotify::{Event, Monitor};
use sinter_measure::measure;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

const USAGE: &str = "Usage: sinterd inspect FILE | sinterd monitor MOUNT_PATH\nmonitor observes the entire containing mount and does not block execution.";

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

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let command = command.as_deref().and_then(|s| s.to_str());
    let mut out = io::stdout().lock();
    match (command, args.next(), args.next()) {
        (Some("--help" | "-h"), None, None) => writeln!(out, "{USAGE}"),
        (Some("inspect"), Some(path), None) => {
            let hash = measure(&File::open(path)?)?;
            writeln!(
                out,
                "{}",
                json!({"event":"inspect", "sha256":hex::encode(hash)})
            )
        }
        (Some("monitor"), Some(path), None) => {
            let mut monitor = Monitor::new(Path::new(&path))?;
            loop {
                writeln!(out, "{}", audit(monitor.next_event()?))?;
                out.flush()?;
            }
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
