# Sinter milestones

See [architecture](ARCHITECTURE.md) for the decision contract. Check off work after review and verification. When a capability ships, update the [README](../README.md) and [changelog](CHANGELOG.md) in the same change. Keep VM validation separate from unit tests.

## M1 — Observe execution safely

- [x] Build a Rust workspace and document local testing.
- [x] Measure SHA-256 from an open file descriptor and test replacement and offset behavior.
- [x] Observe execution opens on an explicitly selected Linux mount and report queue overflow.
- [x] Connect the monitor to structured audit output and test without privileges.
- [x] Verify real launch events, cleanup and coverage in a disposable privileged VM.

Exit when a known executable produces its expected digest without blocking launches and observation failures are visible.

VM smoke test passed on Linux 6.18.69 under QEMU. BusyBox launches on the root mount matched the independently computed digest. A nested tmpfs launch was excluded, and execution continued after monitor termination. Overflow handling was unit tested.

## M2 — Evaluate trust offline

- [x] Implement the pure policy decision table with precedence tests.
- [ ] Verify signed RPMs and index authenticated file digests. Test tampering, key rotation and revocation.
- [ ] Add protected SQLite storage, migrations, scoped approvals and administrative CLI.
- [ ] Replay monitor records against policy and review bootstrap and recovery rules.

Exit when a changed binary loses approval and an untrusted signer cannot be approved through a prompt.

## M3 — Enforce lockdown in a VM

- [ ] Implement permission responses, bounded workers, deadlines and descriptor cleanup.
- [ ] Test startup, package upgrades, mount changes, overflow, daemon failure and offline rollback.
- [ ] Package systemd and SELinux configuration and benchmark launch latency.

Exit when approved launches succeed, other covered launches fail and operators can recover from bad policy.

## M4 — Ask the right user

- [ ] Authenticate IPC and bind expiring requests to sessions. Add Polkit authorization.
- [ ] Build the desktop dialog and approval revocation UI.
- [ ] Test parallel launches, replay, disconnects, timeout and privileged jobs.

Exit when Run once cannot authorize a second launch and Always allow survives restart only in its approved scope.

## M5 — Developer builds without repeated prompts

- [x] Add opt-in policy tests for account, writer digest, generation, block precedence and changed output.
- [ ] Trace GCC, Clang, Rust/Cargo and Go builds including external linkers, temporary files and atomic renames.
- [ ] Prototype reliable final-writer attribution and stable measurement. Reject ambiguous writes, event loss and PID reuse.
- [ ] Persist scoped build evidence. Add enrollment, revocation, expiry, audit reasons and a purge command.
- [ ] Exercise VS Code and Neovim helper rebuilds and immediate launches. Test downloads, edits, other accounts, privilege transitions and recursive grants.

Exit when successive verified local rebuilds execute without prompts and unrelated files receive no exception. See [developer mode](ARCHITECTURE.md#developer-mode-and-transitive-allowlisting).

## M6 — Harden coverage

- [ ] Document verified scope for interpreters, libraries, memory-backed code, containers and new mounts.
- [ ] Evaluate IMA, IPE, fs-verity and BPF LSM against identified gaps.
- [ ] Exercise kernel integrity enforcement during daemon failure and document remaining risks.
