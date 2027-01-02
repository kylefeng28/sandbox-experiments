//! Stateless execution policy. The caller verifies provenance, resolves blocks,
//! and authenticates the session before constructing a request. This crate
//! neither grants trust from observation nor persists interactive decisions.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Report what lockdown would do, without prompting or denying execution.
    #[default]
    Monitor,
    Lockdown,
    /// Prompt for eligible unknowns according to the publisher requirement.
    Standalone,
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

/// One explicitly authorized writer for one account. Supply only current,
/// enabled rules. Never reuse a generation after revoking a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompilerRule {
    pub writer_sha256: [u8; 32],
    pub uid: u32,
    pub generation: u64,
}

/// A trusted observer must attribute the final bytes to the direct writer
/// under this rule. Omit evidence on tracking gaps or ambiguous attribution.
#[derive(Clone, Copy, Debug)]
pub struct CompilerOutput {
    pub rule_at_write: CompilerRule,
    pub output_sha256: [u8; 32],
    /// The caller has checked that this output and execution context are
    /// currently eligible for the exception, including privilege restrictions.
    pub eligible: bool,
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
    /// Require verified provenance before allowing a user decision.
    pub require_trusted_publisher: bool,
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
    /// This grant does not authorize the program to produce trusted outputs.
    AllowCompilerOutput,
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
    evaluate_with_compilers(mode, request, approvals, &[], None)
}

/// Opt into an exception for verified local builds. Only an explicit current
/// writer rule can confer trust. Mismatches fall back to normal publisher policy.
#[must_use]
pub fn evaluate_with_compilers(
    mode: Mode,
    request: &Request<'_>,
    approvals: &[Approval<'_>],
    active_rules: &[CompilerRule],
    output: Option<CompilerOutput>,
) -> Decision {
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
    if output.is_some_and(|evidence| {
        evidence.eligible
            && evidence.output_sha256 == digest
            && evidence.rule_at_write.uid == request.uid
            && active_rules.contains(&evidence.rule_at_write)
    }) {
        return Decision::AllowCompilerOutput;
    }

    let Some(signer) = request.trusted_publisher.filter(|id| !id.trim().is_empty()) else {
        if mode == Mode::Standalone
            && request.can_prompt
            && !request.require_trusted_publisher
            && request.trusted_publisher.is_none()
        {
            return Decision::Prompt;
        }
        return deny(Denial::UntrustedPublisher);
    };

    if approvals.iter().any(|approval| {
        approval.sha256 == digest
            && approval.publisher == signer
            && (approval.scope == Scope::System || approval.scope == Scope::Account(request.uid))
    }) {
        return Decision::Allow;
    }
    if mode == Mode::Standalone && request.can_prompt {
        return Decision::Prompt;
    }
    deny(Denial::MissingApproval)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_prompts_for_unknown_hashes_only_when_eligible() {
        let mut request = Request {
            require_trusted_publisher: false,
            trusted_publisher: None,
            ..REQUEST
        };
        assert_eq!(evaluate(Mode::Standalone, &request, &[]), Decision::Prompt);
        assert_eq!(
            evaluate(Mode::Lockdown, &request, &[]),
            Decision::Deny(Denial::UntrustedPublisher)
        );
        request.block = Some(Block::Administrator);
        assert_eq!(
            evaluate(Mode::Standalone, &request, &[]),
            Decision::Deny(Denial::Blocked(Block::Administrator))
        );
        request.block = None;
        request.can_prompt = false;
        assert_eq!(
            evaluate(Mode::Standalone, &request, &[]),
            Decision::Deny(Denial::UntrustedPublisher)
        );
    }
    const REQUEST: Request<'static> = Request {
        block: None,
        sha256: Some([42; 32]),
        trusted_publisher: Some("rpm:key-a"),
        uid: 1000,
        can_prompt: true,
        require_trusted_publisher: true,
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
                for mode in [Mode::Lockdown, Mode::Standalone] {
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
            evaluate(Mode::Standalone, &unmeasured, &[APPROVAL]),
            Decision::Deny(Denial::MissingMeasurement)
        );
        for trusted_publisher in [None, Some(""), Some(" ")] {
            let request = Request {
                trusted_publisher,
                ..REQUEST
            };
            assert_eq!(
                evaluate(Mode::Standalone, &request, &[APPROVAL]),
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
            for mode in [Mode::Monitor, Mode::Lockdown, Mode::Standalone] {
                assert_eq!(
                    evaluate(mode, &REQUEST, &[Approval { scope, ..APPROVAL }]),
                    Decision::Allow
                );
            }
        }
    }

    #[test]
    fn only_eligible_standalone_misses_prompt() {
        let reason = Denial::MissingApproval;
        assert_eq!(
            evaluate(Mode::default(), &REQUEST, &[]),
            Decision::MonitorOnly(reason)
        );
        assert_eq!(
            evaluate(Mode::Lockdown, &REQUEST, &[]),
            Decision::Deny(reason)
        );
        assert_eq!(evaluate(Mode::Standalone, &REQUEST, &[]), Decision::Prompt);
        let unavailable = Request {
            can_prompt: false,
            ..REQUEST
        };
        assert_eq!(
            evaluate(Mode::Standalone, &unavailable, &[]),
            Decision::Deny(reason)
        );
    }

    const RULE: CompilerRule = CompilerRule {
        writer_sha256: [1; 32],
        uid: 1000,
        generation: 2,
    };
    const OUTPUT: CompilerOutput = CompilerOutput {
        rule_at_write: RULE,
        output_sha256: [42; 32],
        eligible: true,
    };
    const UNSIGNED: Request<'static> = Request {
        trusted_publisher: None,
        ..REQUEST
    };

    #[test]
    fn local_builds_require_both_opt_in_and_verified_evidence() {
        let deny = Decision::Deny(Denial::UntrustedPublisher);
        assert_eq!(evaluate(Mode::Lockdown, &UNSIGNED, &[]), deny);
        for (rules, evidence) in [
            (&[][..], Some(OUTPUT)),
            (&[RULE][..], None),
            (
                &[RULE][..],
                Some(CompilerOutput {
                    eligible: false,
                    ..OUTPUT
                }),
            ),
            (
                &[RULE][..],
                Some(CompilerOutput {
                    output_sha256: [43; 32],
                    ..OUTPUT
                }),
            ),
        ] {
            assert_eq!(
                evaluate_with_compilers(Mode::Standalone, &UNSIGNED, &[], rules, evidence),
                deny
            );
        }
        assert_eq!(
            evaluate_with_compilers(Mode::Lockdown, &UNSIGNED, &[], &[RULE], Some(OUTPUT)),
            Decision::AllowCompilerOutput
        );
    }

    #[test]
    fn compiler_grants_never_override_blocks_or_missing_measurements() {
        let check = |request: Request<'_>| {
            evaluate_with_compilers(Mode::Lockdown, &request, &[], &[RULE], Some(OUTPUT))
        };
        for block in [
            Block::Administrator,
            Block::BlockedDigest,
            Block::RevokedSigner,
        ] {
            assert_eq!(
                check(Request {
                    block: Some(block),
                    ..UNSIGNED
                }),
                Decision::Deny(Denial::Blocked(block))
            );
        }
        assert_eq!(
            check(Request {
                sha256: None,
                ..UNSIGNED
            }),
            Decision::Deny(Denial::MissingMeasurement)
        );
        assert_eq!(
            check(Request {
                uid: 1001,
                ..UNSIGNED
            }),
            Decision::Deny(Denial::UntrustedPublisher)
        );
    }

    #[test]
    fn writer_account_and_generation_must_match_one_current_rule() {
        let mismatches = [
            CompilerRule {
                generation: 3,
                ..RULE
            },
            CompilerRule { uid: 1001, ..RULE },
            CompilerRule {
                writer_sha256: [2; 32],
                ..RULE
            },
        ];
        assert_eq!(
            evaluate_with_compilers(Mode::Lockdown, &UNSIGNED, &[], &mismatches, Some(OUTPUT)),
            Decision::Deny(Denial::UntrustedPublisher)
        );
        // An approved output cannot confer trust on a second generation.
        let child = CompilerOutput {
            rule_at_write: CompilerRule {
                writer_sha256: OUTPUT.output_sha256,
                ..RULE
            },
            output_sha256: [99; 32],
            eligible: true,
        };
        let request = Request {
            sha256: Some(child.output_sha256),
            ..UNSIGNED
        };
        assert_eq!(
            evaluate_with_compilers(Mode::Lockdown, &request, &[], &[RULE], Some(child)),
            Decision::Deny(Denial::UntrustedPublisher)
        );
    }
}
