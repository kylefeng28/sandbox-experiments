use sinter_policy::{Approval, CompilerRule, Scope};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
};
pub type Hash = [u8; 32];
pub const CONFIG: &str = "/etc/sinter/policy";
pub const SAVED: &str = "/etc/sinter/approvals";

#[derive(Default)]
pub struct Rules {
    pub allow: HashSet<Hash>,
    pub deny: HashSet<Hash>,
    pub standalone: HashSet<(u32, Hash)>,
    publishers: HashSet<String>,
    verified: HashMap<Hash, String>,
    approvals: HashMap<Hash, Vec<(String, Scope)>>,
    pub compilers: Vec<CompilerRule>,
}

fn hash(value: &str) -> io::Result<Hash> {
    let mut result = [0; 32];
    hex::decode_to_slice(value, &mut result).map_err(io::Error::other)?;
    Ok(result)
}
fn signer(value: &str) -> io::Result<String> {
    hash(value).map(hex::encode)
}

pub(crate) fn protected(path: &Path) -> io::Result<String> {
    for item in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(item)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other(format!(
                "{} must be a root-owned directory without group or other write access",
                item.display()
            )));
        }
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.nlink() != 1 {
        return Err(io::Error::other(format!(
            "{} must be a root-owned regular file with one link and no group or other write access",
            path.display()
        )));
    }
    fs::read_to_string(path)
}

fn policy_error(error: io::Error) -> io::Error {
    let hint = if error.kind() == io::ErrorKind::NotFound {
        ". Create a baseline policy through enrollment, then run 'sudo sinterctl check-policy'"
    } else {
        ""
    };
    io::Error::new(
        error.kind(),
        format!("cannot read policy {CONFIG}: {error}{hint}"),
    )
}

impl Rules {
    pub fn load() -> io::Result<Self> {
        let mut rules = Self::default();
        rules.parse(&protected(Path::new(CONFIG)).map_err(policy_error)?, false)?;
        match protected(Path::new(SAVED)) {
            Ok(text) => rules.parse(&text, true)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        if rules.allow.is_empty() && rules.verified.is_empty() {
            return Err(io::Error::other(format!(
                "{CONFIG} contains no allow or verified rules"
            )));
        }
        Ok(rules)
    }

    pub fn parse(&mut self, text: &str, saved: bool) -> io::Result<()> {
        for (index, line) in text.lines().enumerate() {
            let fields: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
            match fields.as_slice() {
                [] => (),
                ["allow", d] if !saved => {
                    self.allow.insert(hash(d)?);
                }
                ["deny", d] if !saved => {
                    self.deny.insert(hash(d)?);
                }
                ["publisher", p] if !saved => {
                    self.publishers.insert(signer(p)?);
                }
                ["verified", p, d] if !saved => {
                    let key = signer(p)?;
                    if self
                        .verified
                        .insert(hash(d)?, key.clone())
                        .is_some_and(|prev| prev != key)
                    {
                        return Err(io::Error::other("conflicting signer for digest"));
                    }
                }
                ["approve", p, d] if !saved => self
                    .approvals
                    .entry(hash(d)?)
                    .or_default()
                    .push((signer(p)?, Scope::System)),
                ["user-hash", uid, d] if saved => {
                    self.standalone.insert((account(uid)?, hash(d)?));
                }
                ["user", uid, p, d] if saved => self
                    .approvals
                    .entry(hash(d)?)
                    .or_default()
                    .push((signer(p)?, Scope::Account(account(uid)?))),
                ["compiler", uid, d, generation] if !saved => self.compilers.push(CompilerRule {
                    uid: account(uid)?,
                    writer_sha256: hash(d)?,
                    generation: generation.parse().map_err(io::Error::other)?,
                }),
                _ => {
                    return Err(io::Error::other(format!(
                        "invalid policy line {}",
                        index + 1
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn has_provenance(&self, d: &Hash) -> bool {
        self.verified.contains_key(d)
    }
    pub fn publisher(&self, d: &Hash) -> Option<&str> {
        self.verified
            .get(d)
            .filter(|p| self.publishers.contains(*p))
            .map(String::as_str)
    }
    pub fn has_baseline(&self) -> bool {
        self.allow
            .iter()
            .chain(self.approvals.keys())
            .any(|d| self.system_approved(d))
    }
    pub fn system_approved(&self, d: &Hash) -> bool {
        !self.deny.contains(d)
            && (self.allow.contains(d)
                || self
                    .approvals(d)
                    .iter()
                    .any(|a| a.scope == Scope::System && self.publisher(d) == Some(a.publisher)))
    }
    pub fn approvals(&self, d: &Hash) -> Vec<Approval<'_>> {
        self.approvals
            .get(d)
            .into_iter()
            .flatten()
            .map(|(publisher, scope)| Approval {
                publisher,
                sha256: *d,
                scope: *scope,
            })
            .collect()
    }
}
pub fn account(value: &str) -> io::Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|v| *v != 0 && *v != u32::MAX)
        .ok_or_else(|| io::Error::other("expected non-root numeric UID"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_policy_points_to_enrollment_and_validation() {
        let error = policy_error(io::Error::from_raw_os_error(2));
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let message = error.to_string();
        assert!(message.contains("/etc/sinter/policy"));
        assert!(message.contains("enrollment"));
        assert!(message.contains("sinterctl check-policy"));

        let denied = policy_error(io::ErrorKind::PermissionDenied.into());
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        assert!(!denied.to_string().contains("enrollment"));
    }
    #[test]
    fn requires_both_provenance_and_enrollment() {
        let mut r = Rules::default();
        let p = "ab".repeat(32);
        let d = "00".repeat(32);
        r.parse(&format!("verified {p} {d}\napprove {p} {d}"), false)
            .unwrap();
        assert!(r.publisher(&[0; 32]).is_none());
        assert!(!r.has_baseline());
        r.parse(&format!("publisher {p}"), false).unwrap();
        assert_eq!(r.publisher(&[0; 32]), Some(p.as_str()));
        assert!(r.has_baseline());
        r.parse(&format!("deny {d}"), false).unwrap();
        assert!(!r.has_baseline());
        assert!(r.parse(&format!("verified {d} {d}"), false).is_err());
    }
    #[test]
    fn standalone_grants_are_not_bootstrap_or_signed_approvals() {
        let mut rules = Rules::default();
        let d = "00".repeat(32);
        rules.parse(&format!("user-hash 1000 {d}"), true).unwrap();
        assert!(rules.standalone.contains(&(1000, [0; 32])));
        assert!(!rules.standalone.contains(&(1001, [0; 32])));
        assert!(!rules.has_baseline());
        assert!(rules.approvals(&[0; 32]).is_empty());
        assert!(rules.parse(&format!("user-hash 0 {d}"), true).is_err());
    }
    #[test]
    fn saved_decisions_cannot_create_administrator_rules() {
        let mut r = Rules::default();
        for line in [
            "allow garbage",
            "compiler 0 invalid 1",
            "user 0 invalid invalid",
            "allow 00",
        ] {
            assert!(r.parse(line, false).is_err());
        }
        assert!(
            r.parse(&format!("allow {}", "ab".repeat(32)), true)
                .is_err()
        );
    }
}
