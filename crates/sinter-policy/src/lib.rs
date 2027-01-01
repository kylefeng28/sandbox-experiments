//! Stateless execution policy. The caller verifies provenance, resolves blocks,
//! and authenticates the session before constructing a request. This crate
//! neither grants trust from observation nor persists interactive decisions.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Report what lockdown would do, without prompting or denying execution.
    #[default]
    Monitor,
    Lockdown,
    Interactive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Administrator,
    RevokedSigner,
    BlockedDigest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Account(u32),
    System,
}

#[derive(Debug)]
pub struct Approval<'a> {
    /// Canonical signer identity, never the publisher's display name.
    pub publisher: &'a str,
    pub sha256: [u8; 32],
    pub scope: Scope,
}

#[derive(Debug)]
pub struct Request<'a> {
    pub block: Option<Block>,
    /// None for missing, failed or unstable measurements.
    pub sha256: Option<[u8; 32]>,
    /// Present only if an allowed signer vouched for these exact bytes.
    pub trusted_publisher: Option<&'a str>,
    pub uid: u32,
    /// False for ineligible sessions and after an unanswered prompt.
    pub can_prompt: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Blocked(Block),
    MissingMeasurement,
    UntrustedPublisher,
    MissingApproval,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(Denial),
    /// Suspend this event until resolved. A prompt is never an approval.
    Prompt,
    /// Allow the event while recording why lockdown would have denied it.
    MonitorOnly(Denial),
}

/// Evaluate a single event against a consistent, current policy snapshot.
/// Callers must handle lookup failures separately from empty rule sets.
#[must_use]
pub fn evaluate(mode: Mode, request: &Request<'_>, approvals: &[Approval<'_>]) -> Decision {
    let deny = |reason| match mode {
        Mode::Monitor => Decision::MonitorOnly(reason),
        _ => Decision::Deny(reason),
    };

    if let Some(block) = request.block {
        return deny(Denial::Blocked(block));
    }
    let Some(digest) = request.sha256 else {
        return deny(Denial::MissingMeasurement);
    };
    let Some(signer) = request.trusted_publisher.filter(|id| !id.trim().is_empty()) else {
        return deny(Denial::UntrustedPublisher);
    };

    if approvals.iter().any(|approval| {
        approval.sha256 == digest
            && approval.publisher == signer
            && (approval.scope == Scope::System || approval.scope == Scope::Account(request.uid))
    }) {
        return Decision::Allow;
    }
    if mode == Mode::Interactive && request.can_prompt {
        return Decision::Prompt;
    }
    deny(Denial::MissingApproval)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: Request<'static> = Request {
        block: None,
        sha256: Some([42; 32]),
        trusted_publisher: Some("rpm:key-a"),
        uid: 1000,
        can_prompt: true,
    };
    const APPROVAL: Approval<'static> = Approval {
        publisher: "rpm:key-a",
        sha256: [42; 32],
        scope: Scope::Account(1000),
    };

    #[test]
    fn blocks_override_approval_and_missing_evidence() {
        for block in [
            Block::Administrator,
            Block::RevokedSigner,
            Block::BlockedDigest,
        ] {
            for sha256 in [None, REQUEST.sha256] {
                let request = Request {
                    block: Some(block),
                    sha256,
                    ..REQUEST
                };
                let reason = Denial::Blocked(block);
                for mode in [Mode::Lockdown, Mode::Interactive] {
                    assert_eq!(
                        evaluate(mode, &request, &[APPROVAL]),
                        Decision::Deny(reason)
                    );
                }
                assert_eq!(
                    evaluate(Mode::Monitor, &request, &[APPROVAL]),
                    Decision::MonitorOnly(reason)
                );
            }
        }
    }

    #[test]
    fn missing_evidence_never_prompts() {
        let unmeasured = Request {
            sha256: None,
            ..REQUEST
        };
        assert_eq!(
            evaluate(Mode::Interactive, &unmeasured, &[APPROVAL]),
            Decision::Deny(Denial::MissingMeasurement)
        );
        for trusted_publisher in [None, Some(""), Some(" ")] {
            let request = Request {
                trusted_publisher,
                ..REQUEST
            };
            assert_eq!(
                evaluate(Mode::Interactive, &request, &[APPROVAL]),
                Decision::Deny(Denial::UntrustedPublisher)
            );
        }
    }

    #[test]
    fn approvals_match_all_three_fields_on_one_record() {
        let mismatches = [
            Approval {
                publisher: "rpm:key-b",
                ..APPROVAL
            },
            Approval {
                sha256: [43; 32],
                ..APPROVAL
            },
            Approval {
                scope: Scope::Account(1001),
                ..APPROVAL
            },
        ];
        assert_eq!(
            evaluate(Mode::Lockdown, &REQUEST, &mismatches),
            Decision::Deny(Denial::MissingApproval)
        );
        for scope in [Scope::System, Scope::Account(1000)] {
            for mode in [Mode::Monitor, Mode::Lockdown, Mode::Interactive] {
                assert_eq!(
                    evaluate(mode, &REQUEST, &[Approval { scope, ..APPROVAL }]),
                    Decision::Allow
                );
            }
        }
    }

    #[test]
    fn only_eligible_interactive_misses_prompt() {
        let reason = Denial::MissingApproval;
        assert_eq!(
            evaluate(Mode::default(), &REQUEST, &[]),
            Decision::MonitorOnly(reason)
        );
        assert_eq!(
            evaluate(Mode::Lockdown, &REQUEST, &[]),
            Decision::Deny(reason)
        );
        assert_eq!(evaluate(Mode::Interactive, &REQUEST, &[]), Decision::Prompt);
        let unavailable = Request {
            can_prompt: false,
            ..REQUEST
        };
        assert_eq!(
            evaluate(Mode::Interactive, &unavailable, &[]),
            Decision::Deny(reason)
        );
    }
}
