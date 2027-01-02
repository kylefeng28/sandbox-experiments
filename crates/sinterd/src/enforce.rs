use crate::{
    Execution, boot,
    builds::Builds,
    dialog::{self, Answer},
    rules::{Hash, Rules},
};
use sinter_fanotify::{Enforcer, Monitor, PermissionEvent};
use sinter_measure::measure;
use sinter_policy::{Decision, Mode, Request, evaluate_with_compilers};
use sinterd::config::{Config, Policy};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Client {
    Lockdown { developer: Option<u32> },
    Standalone(u32),
}

impl Client {
    fn mode(self) -> Mode {
        match self {
            Self::Standalone(_) => Mode::Standalone,
            Self::Lockdown { .. } => Mode::Lockdown,
        }
    }
}

fn service_policy() -> Option<Policy> {
    match Config::load() {
        Ok(config) if config.client.mode == Mode::Standalone => return Some(config.policy),
        Ok(config) => eprintln!(
            "sinterd: configured {:?}, guarded service will only monitor",
            config.client.mode
        ),
        Err(e) => eprintln!("sinterd: invalid configuration ({e}), monitoring only"),
    }
    None
}

pub fn service(path: &Path) -> io::Result<()> {
    if service_policy().is_none() {
        return crate::monitor(path);
    }
    let Some(user) = boot::standalone_uid() else {
        return crate::monitor(path);
    };
    eprintln!("sinterd: monitor mode until the standalone desktop agent for UID {user} responds");
    let mut monitor = Monitor::new(path)?;
    let baseline = Rules::load().ok();
    let mut next_probe = std::time::Instant::now();
    loop {
        if std::time::Instant::now() >= next_probe {
            if dialog::ready(user).unwrap_or(false) {
                break;
            }
            next_probe = std::time::Instant::now() + std::time::Duration::from_secs(1);
        }
        if monitor.ready_within_second()? {
            crate::log_observation(monitor.next_event()?, baseline.as_ref())?;
        }
    }
    drop(monitor);
    // Consent or policy may have changed while the machine was at the greeter.
    if let (true, Some(policy)) = (boot::standalone_uid() == Some(user), service_policy()) {
        match Rules::load() {
            Ok(rules) if rules.has_baseline() => {
                return run(path, rules, Client::Standalone(user), policy);
            }
            Ok(_) => eprintln!("sinterd: missing bootstrap rules, monitoring only"),
            Err(e) => eprintln!("sinterd: cannot load policy ({e}), monitoring only"),
        }
    }
    crate::monitor(path)
}

// Restrict account grants to ordinary processes and non-privileged executables.
pub fn uid(pid: i32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    let ids = field("Uid:")?
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let user = *ids.first()?;
    if ids != [user; 4]
        || user == 0
        || user == u32::MAX
        || u64::from_str_radix(field("CapPrm:")?, 16).ok()? != 0
    {
        return None;
    }
    Some(user)
}
fn ordinary(file: &File) -> bool {
    if !file.metadata().is_ok_and(|m| m.mode() & 0o6000 == 0) {
        return false;
    }
    // SAFETY: valid fd and C string. A zero-length request only checks existence.
    let n = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA)
}

struct State {
    rules: Rules,
    client: Client,
    policy: Policy,
    builds: Option<Builds>,
    saved: Mutex<Vec<(u32, String, Hash)>>,
    prompting: AtomicBool,
}

impl State {
    fn decide(&self, file: &File, pid: i32, digest: Hash) -> (bool, &'static str) {
        let r = &self.rules;
        if r.deny.contains(&digest) {
            return (false, "blocked");
        }
        let account = uid(pid).filter(|_| ordinary(file));
        if r.allow.contains(&digest) {
            if let (Some(builds), Some(user)) = (&self.builds, account) {
                builds.launch(pid, user, digest, file);
            }
            return (true, "local_exception");
        }
        let publisher = r.publisher(&digest);
        // Removing a publisher from the trust set must not turn its known
        // digests into unsigned candidates for standalone prompts.
        if publisher.is_none() && r.has_provenance(&digest) {
            return (false, "inactive_publisher");
        }
        let mode = match self.client {
            Client::Standalone(uid) if account == Some(uid) => Mode::Standalone,
            _ => Mode::Lockdown,
        };
        let request = Request {
            block: None,
            sha256: Some(digest),
            trusted_publisher: publisher,
            uid: account.unwrap_or(0),
            can_prompt: mode == Mode::Standalone,
            require_trusted_publisher: self.policy.require_trusted_publisher,
        };
        let output = account.and_then(|user| self.builds.as_ref()?.lookup(file, user, digest));
        let approvals = r.approvals(&digest);
        let decision = evaluate_with_compilers(mode, &request, &approvals, &r.compilers, output);
        match decision {
            Decision::Allow => {
                if let (Some(builds), Some(user)) = (&self.builds, account) {
                    builds.launch(pid, user, digest, file);
                }
                return (true, "approved");
            }
            Decision::AllowCompilerOutput => return (true, "developer_build"),
            _ => (),
        }
        let Some(user) = account else {
            return (false, "unapproved");
        };
        let signer = match publisher {
            Some(key) => key,
            None if decision == Decision::Prompt => {
                if r.standalone.contains(&(user, digest)) {
                    return (true, "standalone_saved");
                }
                ""
            }
            None => return (false, "unapproved"),
        };
        if self
            .saved
            .lock()
            .unwrap()
            .iter()
            .any(|(u, p, d)| *u == user && p == signer && *d == digest)
        {
            return (true, "saved");
        }
        if decision != Decision::Prompt || self.prompting.swap(true, Ordering::AcqRel) {
            return (false, "no_prompt");
        }
        let answer = dialog::ask(user, pid, signer, digest, file).unwrap_or(Answer::No);
        let result = if answer == Answer::No
            || uid(pid) != Some(user)
            || !ordinary(file)
            || measure(file).ok() != Some(digest)
        {
            (false, "declined_or_expired")
        } else if answer == Answer::Always {
            if dialog::save(user, signer, digest).is_ok() {
                self.saved
                    .lock()
                    .unwrap()
                    .push((user, signer.to_owned(), digest));
                (true, "always")
            } else {
                (false, "save_failed")
            }
        } else {
            (true, "once")
        };
        self.prompting.store(false, Ordering::Release);
        result
    }
}

pub fn run(path: &Path, rules: Rules, client: Client, policy: Policy) -> io::Result<()> {
    let builds = match client {
        Client::Lockdown {
            developer: Some(uid),
        } => Some(Builds::start(path, uid, &rules)?),
        _ => None,
    };
    let state = Arc::new(State {
        rules,
        client,
        policy,
        builds,
        saved: Mutex::default(),
        prompting: AtomicBool::new(false),
    });
    eprintln!(
        "WARNING: {client:?} enforcing on the entire mount containing {path:?}. Missing rules may prevent login or recovery."
    );
    let group = Arc::new(Enforcer::new(path)?);
    let (send, recv) = std::sync::mpsc::sync_channel::<(i32, File)>(64);
    let recv = Arc::new(Mutex::new(recv));
    for _ in 0..4 {
        let (group, state, recv) = (group.clone(), state.clone(), recv.clone());
        thread::spawn(move || {
            loop {
                let Ok((pid, file)) = recv.lock().unwrap().recv() else {
                    return;
                };
                let execution = Execution::capture(pid, &file);
                let (allow, reason) = execution
                    .digest
                    .as_ref()
                    .map(|&d| state.decide(&file, pid, d))
                    .unwrap_or((false, "measurement_failed"));
                if let Err(e) = group.respond(file, allow) {
                    eprintln!("sinterd: response failed: {e}");
                    std::process::exit(1);
                }
                let _ = writeln!(
                    io::stdout(),
                    "{}",
                    execution.record(state.client.mode(), Some(&state.rules), allow, reason)
                );
            }
        });
    }
    loop {
        match group.next_event()? {
            PermissionEvent::Overflow => {
                eprintln!("sinterd: permission queue overflow, coverage incomplete")
            }
            PermissionEvent::Open { pid, file } => {
                if let Err(e) = send.try_send((pid, file)) {
                    use std::sync::mpsc::TrySendError::{Disconnected, Full};
                    let (Full((_, file)) | Disconnected((_, file))) = e;
                    group.respond(file, false)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admin_block_overrides_local_and_signed_approvals() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let hash = measure(&file).unwrap();
        let d = hex::encode(hash);
        let p = "aa".repeat(32);
        let mut rules = Rules::default();
        rules
            .parse(
                &format!("publisher {p}\nverified {p} {d}\napprove {p} {d}"),
                false,
            )
            .unwrap();
        let mut state = State {
            rules,
            client: Client::Lockdown { developer: None },
            policy: Policy::default(),
            builds: None,
            saved: Mutex::default(),
            prompting: AtomicBool::new(false),
        };
        assert_eq!(state.decide(&file, 0, hash), (true, "approved"));
        assert!(!state.decide(&file, 0, [0; 32]).0);
        state.rules.allow.insert(hash);
        assert_eq!(state.decide(&file, 0, hash), (true, "local_exception"));
        state.rules.deny.insert(hash);
        assert_eq!(state.decide(&file, 0, hash), (false, "blocked"));
    }
}
