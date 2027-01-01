//! Experimental, account-delegated build mode. Fanotify correlations are
//! best effort, never a publisher signature or a boundary against the builder.
use crate::{
    enforce::uid,
    rules::{Hash, Rules},
};
use sinter_fanotify::{WriterEvent, WriterMonitor};
use sinter_measure::measure;
use sinter_policy::{CompilerOutput, CompilerRule};
use std::{
    collections::HashMap,
    fs::{self, File},
    io,
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

type Key = (u64, u64);
fn key(file: &File) -> Option<Key> {
    file.metadata().ok().map(|m| (m.dev(), m.ino()))
}
fn start_time(pid: i32) -> Option<u64> {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()?
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Writer {
    pid: i32,
    start: u64,
    exe: Key,
    rule: CompilerRule,
}
impl Writer {
    fn live(self) -> bool {
        uid(self.pid) == Some(self.rule.uid)
            && start_time(self.pid) == Some(self.start)
            && fs::metadata(format!("/proc/{}/exe", self.pid))
                .is_ok_and(|m| (m.dev(), m.ino()) == self.exe)
    }
}
#[derive(Default)]
struct History {
    launches: HashMap<i32, Writer>,
    writes: HashMap<Key, Writer>,
    grants: HashMap<Key, CompilerOutput>,
}
impl History {
    fn bounded(&mut self) {
        if self.launches.len() + self.writes.len() + self.grants.len() >= 8192 {
            *self = Self::default()
        }
    }
}
pub struct Builds {
    user: u32,
    rules: Vec<CompilerRule>,
    history: Arc<Mutex<History>>,
}
impl Builds {
    pub fn start(path: &Path, user: u32, policy: &Rules) -> io::Result<Self> {
        let rules: Vec<_> = policy
            .compilers
            .iter()
            .copied()
            .filter(|r| r.uid == user && policy.system_approved(&r.writer_sha256))
            .collect();
        if rules.is_empty() {
            return Err(io::Error::other(
                "no explicitly allowed compiler for developer UID",
            ));
        }
        let mut monitor = WriterMonitor::new(path)?;
        let history = Arc::new(Mutex::new(History::default()));
        let shared = history.clone();
        thread::spawn(move || {
            while let Ok(event) = monitor.next_event() {
                observe(&shared, event);
            }
            *shared.lock().unwrap() = History::default();
            eprintln!("sinterd: writer tracking stopped, discarding compiler grants");
        });
        Ok(Self {
            user,
            rules,
            history,
        })
    }
    pub fn launch(&self, pid: i32, user: u32, digest: Hash, file: &File) {
        let mut h = self.history.lock().unwrap();
        h.bounded();
        // A dynamic loader can produce another execution open in the
        // same process. Validate /proc/PID/exe on the actual writer events.
        if self.user != user {
            return;
        }
        if let (Some(rule), Some(start), Some(exe)) = (
            self.rules.iter().find(|r| r.writer_sha256 == digest),
            start_time(pid),
            key(file),
        ) {
            h.launches.insert(
                pid,
                Writer {
                    pid,
                    start,
                    exe,
                    rule: *rule,
                },
            );
        }
    }
    pub fn lookup(&self, file: &File, user: u32, digest: Hash) -> Option<CompilerOutput> {
        if user != self.user || file.metadata().ok()?.uid() != user {
            return None;
        }
        let id = key(file)?;
        let until = Instant::now() + Duration::from_millis(100);
        loop {
            if let Some(output) = self.history.lock().ok()?.grants.get(&id).copied() {
                return (output.output_sha256 == digest).then_some(output);
            }
            if Instant::now() >= until {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn observe(history: &Mutex<History>, event: WriterEvent) {
    let (pid, file, modified) = match event {
        WriterEvent::Open { pid, file } => {
            // Some linkers populate a new file through mmap. Require a
            // zeroed header on the inode before the same writer closes an ELF.
            if !history.lock().unwrap().launches.contains_key(&pid) {
                return;
            }
            let mut header = [0u8; 4];
            if !file.metadata().is_ok_and(|m| m.is_file())
                || file.read_at(&mut header, 0).is_err()
                || header != [0; 4]
            {
                return;
            }
            (pid, file, true)
        }
        WriterEvent::Modify { pid, file } => (pid, file, true),
        WriterEvent::Close { pid, file } => (pid, file, false),
        WriterEvent::Ambiguous { file } => {
            if let Some(id) = key(&file) {
                let mut h = history.lock().unwrap();
                h.writes.remove(&id);
                h.grants.remove(&id);
            }
            return;
        }
        WriterEvent::Overflow => {
            *history.lock().unwrap() = History::default();
            return;
        }
    };
    let Some(id) = key(&file) else { return };
    let mut h = history.lock().unwrap();
    h.bounded();
    h.grants.remove(&id);
    let previous = h.writes.remove(&id);
    let Some(writer) = h.launches.get(&pid).copied() else {
        return;
    };
    if !writer.live()
        || !file
            .metadata()
            .is_ok_and(|m| m.uid() == writer.rule.uid && m.is_file())
    {
        return;
    }
    if modified {
        h.writes.insert(id, writer);
        return;
    }
    if previous != Some(writer) {
        return;
    }
    drop(h);
    let mut magic = [0; 4];
    if file.read_exact_at(&mut magic, 0).is_err() || &magic != b"\x7fELF" {
        return;
    }
    if let Ok(output_sha256) = measure(&file) {
        history.lock().unwrap().grants.insert(
            id,
            CompilerOutput {
                rule_at_write: writer.rule,
                output_sha256,
                eligible: true,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changed_digest_wrong_account_and_event_loss_void_grants() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let id = key(&file).unwrap();
        let user = file.metadata().unwrap().uid();
        let rule = CompilerRule {
            uid: user,
            writer_sha256: [2; 32],
            generation: 1,
        };
        let grant = CompilerOutput {
            rule_at_write: rule,
            output_sha256: [1; 32],
            eligible: true,
        };
        let builds = Builds {
            user,
            rules: vec![rule],
            history: Arc::new(Mutex::new(History::default())),
        };
        for event in [
            WriterEvent::Ambiguous {
                file: file.try_clone().unwrap(),
            },
            WriterEvent::Overflow,
        ] {
            builds.history.lock().unwrap().grants.insert(id, grant);
            assert!(builds.lookup(&file, user, [1; 32]).is_some());
            assert!(builds.lookup(&file, user ^ 1, [1; 32]).is_none());
            assert!(builds.lookup(&file, user, [2; 32]).is_none());
            observe(&builds.history, event);
            assert!(builds.history.lock().unwrap().grants.is_empty());
        }
    }
}
