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
fn authorized(current: &str, installed: &str, confirmed: &str) -> Option<u32> {
    let (nonce, initial) = installed.split_once(' ')?;
    // Namespace consent so that copying a legacy guard directory cannot arm Sinter.
    let (uid, record) = confirmed
        .strip_prefix("sinter-v1 standalone ")?
        .split_once(' ')?;
    let user = crate::rules::account(uid).ok()?;
    let (approval, observed) = record.split_once(' ')?;
    ([nonce, initial, observed, current].into_iter().all(uuid)
        && nonce == approval
        && initial != observed
        && initial != current)
        .then_some(user)
}

fn read_record(path: &Path) -> io::Result<String> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file()
        || info.uid() != 0
        || info.mode() & 0o7777 != 0o600
        || info.nlink() != 1
        || info.len() > 128
    {
        return Err(io::Error::other("unsafe or malformed service record"));
    }
    let mut value = fs::read_to_string(path)?;
    if value.pop() != Some('\n') {
        return Err(io::Error::other("incomplete service record"));
    }
    Ok(value)
}

fn check() -> io::Result<Option<u32>> {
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
pub fn standalone_uid() -> Option<u32> {
    match check() {
        Ok(Some(uid)) => return Some(uid),
        Ok(None) => eprintln!("sinterd: service approval invalid or reboot still required"),
        Err(error) => eprintln!("sinterd: service approval unavailable ({error})"),
    }
    eprintln!(
        "sinterd: monitoring only. Reboot, review login and recovery coverage, then explicitly confirm before enabling blocking."
    );
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const C: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";

    #[test]
    fn requires_reboot_and_mode_specific_consent_for_this_install() {
        let installed = format!("{C} {A}");
        let confirmed = format!("sinter-v1 standalone 1000 {C} {B}");
        assert_eq!(authorized(A, &installed, &confirmed), None);
        assert_eq!(authorized(B, &installed, &confirmed), Some(1000));
        assert_eq!(authorized(C, &installed, &confirmed), Some(1000));
        assert_eq!(authorized(B, &format!("{A} {A}"), &confirmed), None);
        for bad in [
            String::new(),
            format!("{C} {B}"),
            format!("standalone 1000 {C} {B}"),
            format!("sinter-v1 standalone 1000 {C} {A}"),
            format!("sinter-v1 standalone 0 {C} {B}"),
            format!("lockdown 1000 {C} {B}"),
            format!("{confirmed} extra"),
        ] {
            assert_eq!(authorized(B, &installed, &bad), None);
        }
    }
    #[test]
    fn rejects_corruption_in_any_record() {
        let installed = format!("{C} {A}");
        let confirmed = format!("sinter-v1 standalone 1000 {C} {B}");
        for bad in [
            "",
            "garbage",
            " ",
            "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
            "x\n",
        ] {
            assert_eq!(authorized(bad, &installed, &confirmed), None);
            assert_eq!(authorized(B, &format!("{C} {bad}"), &confirmed), None);
            assert_eq!(
                authorized(
                    B,
                    &installed,
                    &format!("sinter-v1 standalone 1000 {C} {bad}")
                ),
                None
            );
        }
    }
}
