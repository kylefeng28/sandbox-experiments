# Sinter architecture

Sinter aims to answer two questions before launching a program. Who vouched for these bytes? Has this exact version been approved for this user? Both answers must be affirmative. A trusted publisher can ship a compromised update, and a familiar filename can point to entirely different code.

This is the target design. [TASKS.md](TASKS.md) tracks what actually works. Start on a disposable Fedora or RHEL VM with local filesystems and direct executable launches. Monitor mode is the default. Enforcement requires explicit operator action after reviewing coverage and bootstrap rules.

## Decision contract

Evaluate rows in order. Monitor mode records the proposed outcome and permits the operation. Missing evidence never becomes an approval. Seeing a file in the audit log grants no trust.

| First matching condition | Enforced result |
| --- | --- |
| Administrator block, revoked signer or blocked digest | Deny |
| Cannot reliably identify the bytes or verify an allowed publisher | Deny without prompting |
| Matching approval for publisher, SHA-256 and authorized scope | Allow |
| New digest from a trusted publisher, eligible interactive session | Ask in interactive mode |
| Anything else, including an unanswered prompt or lockdown cache miss | Deny |

A new build gets a new decision even when installed in place. A copied file needs valid provenance at its new location. Renaming alone cannot establish trust. Keep policy, persistent approvals, cached measurements and audit history separate. On policy changes re-evaluate pending requests and invalidate stale decisions. Never cache a one-time grant.

## Components and flow

1. A small Rust Linux adapter watches explicitly selected mounts. Start with nonblocking-to-the-caller notification events (FAN_OPEN_EXEC) for observation. For enforcement use FAN_OPEN_EXEC_PERM, which suspends the caller until a response. An open for execution does not prove a successful launch.
2. The privileged sinterd service takes ownership of the event descriptor. Measure SHA-256 from that descriptor with bounded resources. Treat paths and process names as untrusted display hints. Reject unstable measurements. Metadata checks alone cannot guarantee immutability through execution.
3. A provenance provider matches measured bytes to authenticated package records. For RPM, verify the package with configured keys during ingestion, bind each expected file digest to its signer and package version, and protect that index. A package database lookup or a repository name alone is insufficient. A distribution signer vouches for packaging and may differ from the upstream author.
4. A pure Rust policy engine evaluates verified facts. The service owns a protected SQLite store for rules and approvals. Use transactions for durable changes and keep privileged writes behind authenticated IPC. Administrator policy always wins.
5. An already-running GTK4 desktop agent displays eligible requests via authenticated system D-Bus (zbus). The daemon checks caller credentials, session membership and request lifetime. Use Polkit for machine-wide changes. A CLI supports inspection, policy administration and recovery.
6. The service returns one kernel response per permission event, closes the descriptor and records the outcome and reason. Use structured journald output with restricted access and retention limits. Avoid command lines, environment variables and file contents.

Use systemd for supervision. Prefer a dedicated fanotify service because it can own the lifetime of an interactive request. Stock [fapolicyd rules](https://github.com/linux-application-whitelisting/fapolicyd/blob/main/doc/fapolicyd.rules.5) support trust and digest checks but lack an interactive decision. A separate allow cannot override another enforcer's denial. Test coexistence before deployment.

## First launch experience

Show the escaped executable path, verified signer, package and version when available, full digest, requesting account, launcher when reliable, and why approval is needed. Mark unknown fields explicitly. Explain that publisher verification does not guarantee safety.

| Choice | Effect |
| --- | --- |
| Run once | Allow only the pending event. Concurrent launches require separate decisions. |
| Always allow | Persist this publisher and digest for this account after authorization. Explain how to revoke it. |
| No | Deny this attempt. A later launch can ask again. |

Bind responses to unique expiring requests. Reject replay, wrong-session replies and stale policy versions. Deny on timeout, disconnect or failed persistence. Never route privileged or background jobs to an arbitrary desktop. Rate-limit requests and bound outstanding descriptors. Keep unrelated launches moving while a user decides.

## Security boundaries and rollout

- **Availability.** Preapprove a reviewed baseline of exact system, login, daemon, UI and recovery binaries. Stage updates before switching versions. Never depend on starting a blocked helper to resolve a prompt. Keep a tested offline rescue path.
- **Failure semantics.** Closing a [fanotify group](https://man7.org/linux/man-pages/man7/fanotify.7.html) allows pending requests. Queue overflow can lose events. Report degraded coverage, monitor queue pressure and test crashes. A service restart cannot guarantee continuous enforcement.
- **Coverage.** Track mount changes and namespaces. Test overlay filesystems, removable media and containers separately. Executable opens do not comprehensively cover interpreter inputs, shared libraries, anonymous memory or JIT code. A trusted shell can still execute commands. Treat these as separate policy problems.
- **Integrity.** Protect the daemon, keys and database with strict ownership and SELinux policy. Evaluate IMA appraisal or [IPE and fs-verity](https://docs.kernel.org/admin-guide/LSM/ipe.html) for a kernel-enforced integrity baseline that survives daemon failure. Keep interactive decisions in userspace. Consider BPF LSM only for measured gaps. A custom kernel build is outside the initial scope.
- **Threat model.** Target unauthorized launches by unprivileged local users and accidental execution. A compromised kernel, unrestricted host administrator or compromised approving session can defeat assumptions. Same-account IPC authentication alone does not prove human consent. Require stronger authentication where that matters.

Before enabling lockdown, replay representative workloads, verify update and rollback behavior, test malformed events and concurrent prompts, measure cold and warm launch latency and exercise failure recovery in a VM. Do not automatically promote observed files into a trusted baseline.
