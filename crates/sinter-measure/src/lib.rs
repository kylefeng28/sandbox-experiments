//! Measure the file opened by the kernel without resolving its pathname.

use sha2::{Digest, Sha256};
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};

/// Hash a regular file from offset zero without disturbing its shared cursor.
///
/// Length and timestamp checks catch common concurrent modifications. They
/// cannot guarantee an immutable snapshot or prevent writes after measurement.
pub fn measure(file: &File) -> io::Result<[u8; 32]> {
    measure_from(file, file.metadata()?)
}

fn measure_from(file: &File, before: Metadata) -> io::Result<[u8; 32]> {
    if !before.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }

    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut offset = 0;
    // Do not chase a writer that keeps extending the file.
    while offset < before.len() {
        let count = (before.len() - offset).min(buffer.len() as u64) as usize;
        file.read_exact_at(&mut buffer[..count], offset)?;
        digest.update(&buffer[..count]);
        offset += count as u64;
    }

    // Some virtual files claim zero size despite returning data.
    let extra = file.read_at(&mut buffer[..1], offset)?;
    let after = file.metadata()?;
    if extra != 0
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file changed or reported an inconsistent size during measurement",
        ));
    }

    Ok(digest.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Seek, SeekFrom};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(bytes: &[u8]) -> (Self, File) {
            static ID: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "sinter-measure-{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            let file = File::options()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            file.write_all_at(bytes, 0).unwrap();
            (Self(path), file)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn hashes_open_file_even_after_path_replacement() {
        let (original, mut file) = Fixture::new(b"abc");
        let (replacement, _) = Fixture::new(b"different");
        fs::rename(&replacement.0, &original.0).unwrap();
        file.seek(SeekFrom::Start(2)).unwrap();
        let actual = measure(&file).unwrap();
        assert_eq!(actual.as_slice(), &Sha256::digest(b"abc")[..]);
        assert_eq!(file.stream_position().unwrap(), 2);
    }

    #[test]
    fn handles_empty_and_multiple_chunks() {
        for bytes in [vec![], vec![42; 150_000]] {
            let (_path, file) = Fixture::new(&bytes);
            assert_eq!(
                measure(&file).unwrap().as_slice(),
                &Sha256::digest(&bytes)[..]
            );
        }
    }

    #[test]
    fn rejects_directory() {
        let dir = File::open(".").unwrap();
        assert_eq!(
            measure(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn rejects_growth_and_truncation_after_initial_stat() {
        let (_path, file) = Fixture::new(b"abc");
        let before = file.metadata().unwrap();
        file.set_len(4).unwrap();
        assert_eq!(
            measure_from(&file, before).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let before = file.metadata().unwrap();
        file.set_len(2).unwrap();
        assert_eq!(
            measure_from(&file, before).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
