//! Linux mount-scoped observation and permission checks. Only an Enforcer
//! can hold a launch for a decision. An execution open never proves success.

#![cfg(target_os = "linux")]

use libc::fanotify_event_metadata as Metadata;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[derive(Debug)]
pub enum Event {
    Open {
        pid: i32,
        file: File,
    },
    /// At least one notification was lost.
    Overflow,
}

/// Observe execution opens without blocking callers.
pub struct Monitor(Group);

impl Monitor {
    /// Watch the containing mount, excluding nested mounts. Requires CAP_SYS_ADMIN.
    pub fn new(path: &Path) -> io::Result<Self> {
        Group::new(path, libc::FAN_CLASS_NOTIF, libc::FAN_OPEN_EXEC).map(Self)
    }

    /// Let a service periodically check for its desktop agent on an idle mount.
    pub fn ready_within_second(&self) -> io::Result<bool> {
        let mut fd = libc::pollfd {
            fd: self.0.group.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized descriptor remains valid for the call.
        match unsafe { libc::poll(&mut fd, 1, 1000) } {
            -1 => Err(io::Error::last_os_error()),
            0 => Ok(false),
            _ if fd.revents & libc::POLLIN != 0 => Ok(true),
            _ => Err(io::Error::other("monitor descriptor unavailable")),
        }
    }
    pub fn next_event(&mut self) -> io::Result<Event> {
        self.0.read()
    }
}

/// Modification and writable-close telemetry. These events can merge, omit
/// memory-mapped writes, or outlive the reported PID. They cannot by themselves
/// establish final-writer identity or compiler provenance.
pub struct WriterMonitor(Group);

#[derive(Debug)]
pub enum WriterEvent {
    Open {
        pid: i32,
        file: File,
    },
    Modify {
        pid: i32,
        file: File,
    },
    Close {
        pid: i32,
        file: File,
    },
    /// Invalidate evidence for this inode when notifications merge.
    Ambiguous {
        file: File,
    },
    /// A queue overflow lost the ordering evidence for the entire mount.
    Overflow,
}

const WRITES: u64 = libc::FAN_OPEN | libc::FAN_MODIFY | libc::FAN_CLOSE_WRITE;

impl WriterMonitor {
    pub fn new(path: &Path) -> io::Result<Self> {
        Group::new(path, libc::FAN_CLASS_NOTIF, WRITES).map(Self)
    }

    pub fn next_event(&mut self) -> io::Result<WriterEvent> {
        let (meta, file) = self.0.read_record()?;
        decode_writer(meta, file)
    }
}

fn decode_writer(meta: Metadata, file: Option<File>) -> io::Result<WriterEvent> {
    let mask = meta.mask;
    match decode(WRITES, meta, file)? {
        Event::Open { pid, file } if mask == libc::FAN_OPEN => Ok(WriterEvent::Open { pid, file }),
        Event::Open { pid, file } if mask == libc::FAN_MODIFY => {
            Ok(WriterEvent::Modify { pid, file })
        }
        Event::Open { pid, file } if mask == libc::FAN_CLOSE_WRITE => {
            Ok(WriterEvent::Close { pid, file })
        }
        Event::Open { file, .. } => Ok(WriterEvent::Ambiguous { file }),
        Event::Overflow => Ok(WriterEvent::Overflow),
    }
}

/// A permission group. Closing its final descriptor releases pending
/// requests as allowed. Do not rely on fanotify to fail closed on crashes.
pub struct Enforcer(Group);

#[derive(Debug)]
#[must_use = "respond to each pending execution before dropping its file"]
pub enum PermissionEvent {
    Open { pid: i32, file: File },
    Overflow,
}

impl Enforcer {
    /// Immediately gate execution on the entire containing mount. Prepare
    /// policy and any helper processes before registering this mark.
    pub fn new(path: &Path) -> io::Result<Self> {
        Group::new(path, libc::FAN_CLASS_CONTENT, libc::FAN_OPEN_EXEC_PERM).map(Self)
    }

    /// Block for one request. A shared reference lets a separate worker
    /// respond while the reader waits. Treat read errors as fatal to the group.
    pub fn next_event(&self) -> io::Result<PermissionEvent> {
        match self.0.read()? {
            Event::Open { pid, file } => Ok(PermissionEvent::Open { pid, file }),
            Event::Overflow => Ok(PermissionEvent::Overflow),
        }
    }

    /// Consume the original file exactly once, including on policy errors.
    /// The kernel identifies a pending event by this descriptor number, so a
    /// clone is not interchangeable. On failure tear down the group rather
    /// than reusing an fd number which may still identify a pending request.
    pub fn respond(&self, file: File, allow: bool) -> io::Result<()> {
        let verdict = if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        };
        // struct fanotify_response consists of a native s32 and a native u32.
        const _: () = assert!(size_of::<libc::fanotify_response>() == 8);
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&file.as_raw_fd().to_ne_bytes());
        bytes[4..].copy_from_slice(&verdict.to_ne_bytes());

        // A response is a single kernel record. Never send a partial tail
        // as another response. EINTR before any transfer is retryable.
        loop {
            match (&self.0.group).write(&bytes) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
                Ok(n) if n == bytes.len() => return Ok(()),
                Ok(_) => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "short fanotify response",
                    ));
                }
            }
        }
    }
}

struct Group {
    group: File,
    mask: u64,
}

impl Group {
    fn new(path: &Path, class: libc::c_uint, mask: u64) -> io::Result<Self> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: Only integer flags are supplied. No optional event records
        // are requested, so each read below can use one fixed-size header.
        let fd = unsafe {
            libc::fanotify_init(
                class | libc::FAN_CLOEXEC,
                (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE | libc::O_NONBLOCK)
                    as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: A successful fanotify_init returns a new, owned descriptor.
        let group = unsafe { File::from_raw_fd(fd) };
        // SAFETY: The group and nul-terminated path outlive this call.
        let result = unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                mask,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { group, mask })
    }

    fn read(&self) -> io::Result<Event> {
        let (meta, file) = self.read_record()?;
        decode(self.mask, meta, file)
    }

    fn read_record(&self) -> io::Result<(Metadata, Option<File>)> {
        // Reading a single event keeps ownership of queued descriptors in
        // the kernel even if the caller stops immediately after this read.
        let mut bytes = [0u8; size_of::<Metadata>()];
        let count = loop {
            match (&self.group).read(&mut bytes) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if count != bytes.len() {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "short fanotify event",
            ));
        }
        // SAFETY: Metadata contains only integers and bytes covers one
        // complete record. The buffer has no alignment requirement.
        let meta = unsafe { bytes.as_ptr().cast::<Metadata>().read_unaligned() };
        if meta.vers != libc::FANOTIFY_METADATA_VERSION {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "unknown fanotify ABI",
            ));
        }
        // SAFETY: The private group supplies a fresh descriptor for every
        // nonnegative fd. Take ownership before any further validation.
        let file = (meta.fd >= 0).then(|| unsafe { File::from_raw_fd(meta.fd) });
        Ok((meta, file))
    }
}

fn decode(mask: u64, meta: Metadata, file: Option<File>) -> io::Result<Event> {
    if meta.event_len as usize != size_of::<Metadata>()
        || meta.metadata_len as usize != size_of::<Metadata>()
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid fanotify length",
        ));
    }
    match (meta.mask, file) {
        (kind, Some(file)) if kind != 0 && kind & !mask == 0 => Ok(Event::Open {
            pid: meta.pid,
            file,
        }),
        (libc::FAN_Q_OVERFLOW, None) => Ok(Event::Overflow),
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "unexpected fanotify event",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(meta: Metadata, file: Option<File>) -> io::Result<Event> {
        super::decode(libc::FAN_OPEN_EXEC, meta, file)
    }

    #[test]
    fn writer_events_preserve_separate_masks_and_reject_ambiguous_order() {
        let file = || Some(File::open("/dev/null").unwrap());
        assert!(decode(header(libc::FAN_CLOSE_WRITE), file()).is_err());
        assert!(decode_writer(header(libc::FAN_OPEN_EXEC), file()).is_err());
        assert!(matches!(
            decode_writer(header(libc::FAN_MODIFY), file()),
            Ok(WriterEvent::Modify { pid: 1234, .. })
        ));
        assert!(matches!(
            decode_writer(header(libc::FAN_CLOSE_WRITE), file()),
            Ok(WriterEvent::Close { pid: 1234, .. })
        ));
        assert!(matches!(
            decode_writer(header(WRITES), file()),
            Ok(WriterEvent::Ambiguous { .. })
        ));
        assert!(matches!(
            decode_writer(header(libc::FAN_Q_OVERFLOW), None),
            Ok(WriterEvent::Overflow)
        ));
    }

    #[test]
    fn permission_masks_are_separate_from_notification_masks() {
        let file = || Some(File::open("/dev/null").unwrap());
        let permission = libc::FAN_OPEN_EXEC_PERM;
        assert!(decode(header(permission), file()).is_err());
        assert!(super::decode(permission, header(libc::FAN_OPEN_EXEC), file()).is_err());
        assert!(matches!(
            super::decode(permission, header(permission), file()),
            Ok(Event::Open { pid: 1234, .. })
        ));
        assert!(matches!(
            super::decode(permission, header(libc::FAN_Q_OVERFLOW), None),
            Ok(Event::Overflow)
        ));
    }

    #[test]
    fn permission_response_has_original_fd_and_exact_verdict() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let (sender, mut receiver) = UnixStream::pair().unwrap();
        let enforcer = Enforcer(Group {
            group: File::from(OwnedFd::from(sender)),
            mask: libc::FAN_OPEN_EXEC_PERM,
        });
        for (allow, expected) in [(true, libc::FAN_ALLOW), (false, libc::FAN_DENY)] {
            let file = File::open("/dev/null").unwrap();
            let fd = file.as_raw_fd();
            enforcer.respond(file, allow).unwrap();
            let mut record = [0; 8];
            receiver.read_exact(&mut record).unwrap();
            assert_eq!(record[..4], fd.to_ne_bytes());
            assert_eq!(record[4..], expected.to_ne_bytes());
        }
    }

    #[test]
    fn permission_response_propagates_write_failure() {
        let enforcer = Enforcer(Group {
            group: File::open("/dev/null").unwrap(),
            mask: libc::FAN_OPEN_EXEC_PERM,
        });
        let file = File::open("/dev/null").unwrap();
        assert!(enforcer.respond(file, false).is_err());
    }

    fn header(mask: u64) -> Metadata {
        Metadata {
            event_len: size_of::<Metadata>() as u32,
            vers: libc::FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: size_of::<Metadata>() as u16,
            mask,
            fd: -1,
            pid: 1234,
        }
    }

    #[test]
    fn open_preserves_pid_and_file() {
        let original = File::open("/dev/null").unwrap();
        let fd = original.as_raw_fd();
        let Event::Open { pid, file } =
            decode(header(libc::FAN_OPEN_EXEC), Some(original)).unwrap()
        else {
            panic!("expected execution event");
        };
        assert_eq!(pid, 1234);
        assert_eq!(file.as_raw_fd(), fd);
    }

    #[test]
    fn overflow_needs_no_file() {
        assert!(matches!(
            decode(header(libc::FAN_Q_OVERFLOW), None),
            Ok(Event::Overflow)
        ));
    }

    #[test]
    fn rejects_missing_file_wrong_mask_and_invalid_lengths() {
        assert!(decode(header(libc::FAN_OPEN_EXEC), None).is_err());
        assert!(
            decode(
                header(libc::FAN_OPEN),
                Some(File::open("/dev/null").unwrap())
            )
            .is_err()
        );
        let mut meta = header(libc::FAN_Q_OVERFLOW);
        meta.event_len += 1;
        assert!(decode(meta, None).is_err());
        meta = header(libc::FAN_Q_OVERFLOW);
        meta.metadata_len = 0;
        assert!(decode(meta, None).is_err());
    }

    #[test]
    fn rejects_interior_nul_before_opening_a_group() {
        let err = Monitor::new(Path::new("/tmp\0other")).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
}
