//! Persistent service interlock. A reboot alone never authorizes enforcement.
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const STATE: &str = "/var/lib/sinter/service-guard";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

// Both records contain the installation nonce followed by a boot ID. The
// installation and confirmation must come from different boots. Consent
// remains valid on later boots until explicitly revoked or reinstalled.
fn authorized(current: &str, installed: &str, confirmed: &str) -> bool {
    let Some((nonce, initial)) = installed.split_once(' ') else {
        return false;
    };
    let Some((approval, observed)) = confirmed.split_once(' ') else {
        return false;
    };
    [nonce, initial, observed, current].into_iter().all(uuid)
        && nonce == approval
        && initial != observed
        && initial != current
}

fn read_record(path: &Path) -> io::Result<String> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file()
        || info.uid() != 0
        || info.mode() & 0o7777 != 0o600
        || info.nlink() != 1
        || info.len() != 74
    {
        return Err(io::Error::other("unsafe or malformed service record"));
    }
    let mut value = fs::read_to_string(path)?;
    if value.pop() != Some('\n') {
        return Err(io::Error::other("incomplete service record"));
    }
    Ok(value)
}

fn check() -> io::Result<bool> {
    let state = Path::new(STATE);
    // Walk from root down, rejecting symlinks and writable ancestors before
    // accessing anything inside. Only root may replace the checked records.
    for path in state.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let info = fs::symlink_metadata(path)?;
        if !info.is_dir()
            || info.uid() != 0
            || info.mode() & 0o022 != 0
            || (path == state && info.mode() & 0o7777 != 0o700)
        {
            return Err(io::Error::other("unsafe service state directory"));
        }
    }
    let installed = read_record(&state.join("installed"))?;
    let confirmed = read_record(&state.join("confirmed"))?;
    let current = fs::read_to_string(BOOT_ID)?;
    Ok(authorized(
        current.strip_suffix('\n').unwrap_or(""),
        &installed,
        &confirmed,
    ))
}

/// Any failure must leave the system able to boot and log in.
pub fn service_should_enforce() -> bool {
    match check() {
        Ok(true) => return true,
        Ok(false) => eprintln!("sinterd: service approval invalid or reboot still required"),
        Err(error) => eprintln!("sinterd: service approval unavailable ({error})"),
    }
    eprintln!(
        "sinterd: monitoring only. Reboot, review login and recovery coverage, then explicitly confirm before enabling blocking."
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const C: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";

    #[test]
    fn requires_reboot_and_explicit_consent_for_this_install() {
        let installed = format!("{C} {A}");
        let confirmed = format!("{C} {B}");
        assert!(!authorized(A, &installed, &confirmed));
        assert!(!authorized(B, &installed, ""));
        assert!(!authorized(B, &installed, &installed));
        assert!(!authorized(B, &format!("{A} {A}"), &confirmed));
        assert!(authorized(B, &installed, &confirmed));
        assert!(authorized(C, &installed, &confirmed));
    }

    #[test]
    fn rejects_corruption_in_any_record() {
        let installed = format!("{C} {A}");
        let confirmed = format!("{C} {B}");
        for bad in [
            "",
            "garbage",
            " ",
            "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
            "x\n",
        ] {
            assert!(!authorized(bad, &installed, &confirmed));
            assert!(!authorized(B, &format!("{C} {bad}"), &confirmed));
            assert!(!authorized(B, &installed, &format!("{C} {bad}")));
        }
    }
}
