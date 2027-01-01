# Sinter architecture

Sinter aims to answer two questions before launching a program. Who vouched for these bytes? Has this exact version been approved for this user? Standalone can require both with `policy.require_trusted_publisher = true`. A compiler rule with output tracking enabled can explicitly delegate approval of local builds. A trusted publisher can ship a compromised update, and a familiar filename can point to entirely different code.

This is the target design. [TASKS.md](TASKS.md) tracks what actually works. The current prototype uses protected text files, Unix peer credentials and a Python GTK 4 agent. See [enforcement](ENFORCEMENT.md) and [package enrollment](ENROLLMENT.md) for the implemented behavior. SQLite, D-Bus, Polkit and RPM support remain design goals. Start on a disposable VM with local filesystems and direct executable launches. The service starts in monitor mode. Enforcement requires explicit operator action after reviewing coverage and bootstrap rules.

## Decision contract

Evaluate rows in order. Monitor allows everything and logs system-wide policy status when available. Standalone prompts for eligible unknown hashes. Lockdown denies unknown executions without prompting. See [Santa client modes](https://northpole.dev/features/binary-authorization/#client-mode) and the [Linux service guard](SERVICE.md). Missing evidence never becomes an approval. Seeing a file in the audit log grants no trust.

| First matching condition | Enforced result |
| --- | --- |
| Administrator block, revoked signer or blocked digest | Deny |
| Explicit local administrator digest exception or eligible developer build | Allow within the authorized scope |
| Measurement failed or recorded publisher disabled | Deny without prompting |
| No publisher record, eligible standalone account and publisher requirement off | Honor a matching account hash grant or prompt |
| No publisher record in all other cases | Deny without prompting |
| Matching approval for publisher, SHA-256 and authorized scope | Allow |
| New digest from a trusted publisher, eligible interactive session | Ask in standalone |
| Anything else, including an unanswered prompt or lockdown cache miss | Deny |

A new build gets a new decision even when installed in place. Package and local approvals follow the digest across paths. A developer build grant also requires the original inode. Renaming alone cannot establish trust. Keep policy, persistent approvals, cached measurements and audit history separate. On policy changes re-evaluate pending requests and invalidate stale decisions. Never cache a one-time grant.

## Components and flow

1. A small Rust Linux adapter watches explicitly selected mounts. Start with nonblocking-to-the-caller notification events (FAN_OPEN_EXEC) for observation. For enforcement use FAN_OPEN_EXEC_PERM, which suspends the caller until a response. An open for execution does not prove a successful launch.
2. The privileged sinterd service takes ownership of the event descriptor. Measure SHA-256 from that descriptor with bounded resources. Treat paths and process names as untrusted display hints. Reject unstable measurements. Metadata checks alone cannot guarantee immutability through execution.
3. A provenance provider matches measured bytes to authenticated package records. For RPM, verify the package with configured keys during ingestion, bind each expected file digest to its signer and package version, and protect that index. A package database lookup or a repository name alone is insufficient. A distribution signer vouches for packaging and may differ from the upstream author.
4. A pure Rust policy engine evaluates verified facts. The service owns a protected SQLite store for rules and approvals. Use transactions for durable changes and keep privileged writes behind authenticated IPC. Administrator policy always wins.
5. An already-running GTK4 desktop agent displays eligible requests via authenticated system D-Bus (zbus). The daemon checks caller credentials, session membership and request lifetime. Use Polkit for machine-wide changes. A CLI supports inspection, policy administration and recovery.
6. The service returns one kernel response per permission event, closes the descriptor and records the outcome and reason. Use structured journald output with restricted access and retention limits. Avoid command lines, environment variables and file contents.

Use systemd for supervision. Prefer a dedicated fanotify service because it can own the lifetime of an interactive request. Stock [fapolicyd rules](https://github.com/linux-application-whitelisting/fapolicyd/blob/main/doc/fapolicyd.rules.5) support trust and digest checks but lack an interactive decision. A separate allow cannot override another enforcer's denial. Test coexistence before deployment.

## First launch experience

The [session-aware approval proposal](SESSION_APPROVALS.md) covers desktop and SSH routing, terminal ownership, tmux and editor integrations.

Show the escaped executable path, verified signer, package and version when available, full digest, requesting account, launcher when reliable, and why approval is needed. Mark unknown fields explicitly. Explain that publisher verification does not guarantee safety.

| Choice | Effect |
| --- | --- |
| Run once | Allow only the pending event. Concurrent launches require separate decisions. |
| Always allow | Persist this publisher and digest for this account after authorization. Explain how to revoke it. |
| No | Deny this attempt. A later launch can ask again. |

Bind responses to unique expiring requests. Reject replay, wrong-session replies and stale policy versions. Deny on timeout, disconnect or failed persistence. Never route privileged or background jobs to an arbitrary desktop. Rate-limit requests and bound outstanding descriptors. Keep unrelated launches moving while a user decides.

## Compiler output trust and transitive allowlisting

Developer workstations rebuild tools frequently. For example, a Neovim or VS Code extension may compile and immediately start a new helper after every update. An administrator can opt a particular account and toolchain into **transitive allowlisting**. This is a deliberate exception to the two normal checks. A verified local build can substitute for both vendor provenance and manual hash approval. Keep it off by default.

Apply administrator blocks and revocations first. After successful measurement, allow a matching verified build record under an active compiler rule before checking ordinary publisher approvals. Otherwise continue through the standard table. A compiler's permission to run never by itself grants authority to approve outputs. A generated program receives execution rights only.

### Establishing build provenance

1. Enroll an approved toolchain for one account with exact writer digests and a rule generation. Show the warning that anyone who controls build inputs can create runnable code. Permit administrators to disable this feature entirely.
2. Trace representative builds in observation mode. Following the [North Pole cookbook](https://northpole.dev/cookbook/transitive/), identify the process that actually produced the final bytes. GCC and Clang may delegate to ld or lld, rustc may invoke a system linker, and Go may use its own link tool or an external linker. Discover these per toolchain. Never grant this power to the editor, a directory, an entire process tree or a generic copy utility.
3. Require reliable attribution of the final writer and its build context. Correlate process lifetime, executable identity and file identity across writable handles, temporary outputs and atomic installation. A close event alone cannot prove the last writer. A rename alone cannot confer trust. Evaluate kernel instrumentation or an isolated build service before enabling grants.
4. After finalization, measure stable output bytes. Store the output digest, account, writer digest, rule generation and audit evidence in daemon-owned storage. On execution remeasure and check current policy. If an immediate launch races finalization, wait only within a bounded deadline. On ambiguous writes, tracking loss or timeout, withhold the exception.
5. Reject stale evidence after rule changes or writer revocation. Expire unused records and provide an inspection and purge command. Show “Allowed by local build” with writer and digest in history. New verified builds need no dialog. Downloaded plugin binaries take the ordinary approval path.

This feature weakens isolation from untrusted source code and build scripts. A linker can process arbitrary inputs. Restrict developer exceptions to appropriate accounts and exclude privilege-changing launches. A kernel integrity policy that mandates vendor signatures must explicitly accommodate local builds before this mode can work.

## Security boundaries and rollout

- **Availability.** Preapprove a reviewed baseline of exact system, login, daemon, UI and recovery binaries. Stage updates before switching versions. Never depend on starting a blocked helper to resolve a prompt. Keep a tested offline rescue path.
- **Failure semantics.** Closing a [fanotify group](https://man7.org/linux/man-pages/man7/fanotify.7.html) allows pending requests. Queue overflow can lose events. Report degraded coverage, monitor queue pressure and test crashes. A service restart cannot guarantee continuous enforcement.
- **Coverage.** Track mount changes and namespaces. Test overlay filesystems, removable media and containers separately. Executable opens do not comprehensively cover interpreter inputs, shared libraries, anonymous memory or JIT code. A trusted shell can still execute commands. Treat these as separate policy problems.
- **Integrity.** Protect the daemon, keys and database with strict ownership and SELinux policy. Evaluate IMA appraisal or [IPE and fs-verity](https://docs.kernel.org/admin-guide/LSM/ipe.html) for a kernel-enforced integrity baseline that survives daemon failure. Keep interactive decisions in userspace. Consider BPF LSM only for measured gaps. A custom kernel build is outside the initial scope.
- **Threat model.** Target unauthorized launches by unprivileged local users and accidental execution. A compromised kernel, unrestricted host administrator or compromised approving session can defeat assumptions. Same-account IPC authentication alone does not prove human consent. Require stronger authentication where that matters.

Before enabling lockdown, replay representative workloads, verify update and rollback behavior, test malformed events and concurrent prompts, measure cold and warm launch latency and exercise failure recovery in a VM. Do not automatically promote observed files into a trusted baseline.
