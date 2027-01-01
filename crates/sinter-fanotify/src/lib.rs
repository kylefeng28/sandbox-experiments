//! Linux execution-open notifications. This group never blocks an execution
//! pending a policy response and cannot tell whether the launch succeeded.

#![cfg(target_os = "linux")]

use libc::fanotify_event_metadata as Metadata;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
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

pub struct Monitor {
    group: File,
}

impl Monitor {
    /// Watch the entire mount containing `path`, excluding nested mounts.
    /// This requires CAP_SYS_ADMIN. Dropping the monitor removes its mark.
    pub fn new(path: &Path) -> io::Result<Self> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: Only integer flags are supplied. No optional event records
        // are requested, so each read below can use one fixed-size header.
        let fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC,
                (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE) as libc::c_uint,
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
                libc::FAN_OPEN_EXEC,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { group })
    }

    /// Block until one notification is available. The caller owns its file.
    pub fn next_event(&mut self) -> io::Result<Event> {
        // Reading a single event keeps ownership of queued descriptors in
        // the kernel even if the caller stops immediately after this read.
        let mut bytes = [0u8; size_of::<Metadata>()];
        let count = loop {
            match self.group.read(&mut bytes) {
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
        decode(meta, file)
    }
}

fn decode(meta: Metadata, file: Option<File>) -> io::Result<Event> {
    if meta.event_len as usize != size_of::<Metadata>()
        || meta.metadata_len as usize != size_of::<Metadata>()
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid fanotify length",
        ));
    }
    match (meta.mask, file) {
        (libc::FAN_OPEN_EXEC, Some(file)) => Ok(Event::Open {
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
