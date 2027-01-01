//! One short-lived connection per request. Only the selected account can answer.
use crate::rules::{Hash, SAVED};
use serde_json::json;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::OpenOptionsExt, net::UnixStream},
    },
    time::Duration,
};

#[derive(PartialEq, Debug)]
pub enum Answer {
    Once,
    Always,
    No,
}

fn peer(stream: &UnixStream) -> io::Result<u32> {
    let mut creds = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: both output buffers are sized to the Linux SO_PEERCRED ABI.
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut creds as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if ret != 0 || size as usize != size_of::<libc::ucred>() {
        return Err(io::Error::other("cannot identify agent"));
    }
    Ok(creds.uid)
}

fn exchange(mut stream: UnixStream, uid: u32, request: &str) -> io::Result<Answer> {
    if peer(&stream)? != uid {
        return Err(io::Error::other("wrong agent account"));
    }
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    writeln!(stream, "{request}")?;
    let mut response = [0];
    stream.read_exact(&mut response)?;
    Ok(match response[0] {
        b'1' => Answer::Once,
        b'A' => Answer::Always,
        _ => Answer::No,
    })
}

pub fn ask(uid: u32, pid: i32, publisher: &str, digest: Hash, file: &File) -> io::Result<Answer> {
    let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let request=json!({"path":path.to_string_lossy(),"pid":pid,"uid":uid,"publisher":publisher,"sha256":hex::encode(digest)}).to_string();
    exchange(connect(uid)?, uid, &request)
}

pub fn ready(uid: u32) -> io::Result<bool> {
    let mut stream = connect(uid)?;
    if peer(&stream)? != uid {
        return Ok(false);
    }
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    writeln!(stream, "{}", json!({"uid":uid,"probe":true}))?;
    let mut answer = [0];
    stream.read_exact(&mut answer)?;
    Ok(answer[0] == b'R')
}

fn connect(uid: u32) -> io::Result<UnixStream> {
    // A stalled agent can fill its listen backlog. Never wait for a slot.
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    socket.connect(&socket2::SockAddr::unix(format!(
        "/run/user/{uid}/sinterd.sock"
    ))?)?;
    socket.set_nonblocking(false)?;
    let stream = UnixStream::from(std::os::fd::OwnedFd::from(socket));
    Ok(stream)
}

pub fn save(uid: u32, publisher: &str, digest: Hash) -> io::Result<()> {
    // The parent directory is checked at startup. Only the daemon writes here.
    let mut file = File::options()
        .append(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(SAVED)?;
    let record = if publisher.is_empty() {
        format!("user-hash {uid} {}\n", hex::encode(digest))
    } else {
        format!("user {uid} {publisher} {}\n", hex::encode(digest))
    };
    file.write_all(record.as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn answers_require_matching_peer_and_known_choice() {
        for (byte, answer) in [
            (b'1', Answer::Once),
            (b'A', Answer::Always),
            (b'?', Answer::No),
        ] {
            let (a, mut b) = UnixStream::pair().unwrap();
            let uid = peer(&a).unwrap();
            b.write_all(&[byte]).unwrap();
            assert_eq!(exchange(a, uid, "{}").unwrap(), answer);
        }
        let (a, _b) = UnixStream::pair().unwrap();
        let wrong = peer(&a).unwrap() ^ 1;
        assert!(exchange(a, wrong, "{}").is_err());
    }
}
