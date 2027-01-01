# Sinter milestones

See [architecture](ARCHITECTURE.md) for the decision contract. Check off work after review and verification. Keep VM validation separate from unit tests.

## M1 — Observe execution safely

- [ ] Build a Rust workspace and document local testing.
- [ ] Measure SHA-256 from an open file descriptor and test replacement and offset behavior.
- [ ] Observe execution opens on an explicitly selected Linux mount and report queue overflow.
- [ ] Connect the monitor to structured audit output and test without privileges.
- [ ] Verify real launch events, cleanup and coverage in a disposable privileged VM.

Exit when a known executable produces its expected digest without blocking launches and observation failures are visible.

## M2 — Evaluate trust offline

- [ ] Implement the pure policy decision table with precedence tests.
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

## M5 — Harden coverage

- [ ] Document verified scope for interpreters, libraries, memory-backed code, containers and new mounts.
- [ ] Evaluate IMA, IPE, fs-verity and BPF LSM against identified gaps.
- [ ] Exercise kernel integrity enforcement during daemon failure and document remaining risks.
