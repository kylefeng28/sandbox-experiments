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
- [x] Review installed package groups in priority order and enroll local or verified hashes.
- [x] Support pinned Arch archives, signed APT metadata and Cosign manifests.
- [ ] Test real Debian and Ubuntu archives and a production Cosign transparency bundle.
- [ ] Verify signed RPMs and index authenticated file digests. Test tampering, key rotation and revocation.
- [ ] Add protected SQLite storage, migrations, scoped approvals and administrative CLI.
- [ ] Replay monitor records against policy and review bootstrap and recovery rules.

Exit when a changed binary loses approval and an untrusted signer cannot be approved through a prompt.

## M3 — Enforce lockdown in a VM

- [x] Implement permission responses, bounded workers and descriptor cleanup. Exercise allow and deny in QEMU.
- [x] Standardize [execution logs](LOG_SCHEMA.md) across monitor, standalone and lockdown. Test path hints, measurement failures, policy status and decisions.
- [x] Add systemd installation, reboot and explicit consent checks, policy preflight and recovery instructions.
- [x] Consolidate prompts under standalone and gate unsigned prompts and saved account grants with `require_trusted_publisher`.
- [x] Default the service to guarded standalone with a desktop readiness probe and separate account hash grants.
- [ ] Test a complete systemd reboot, graphical login and offline recovery.
- [ ] Bound slow file reads and logging latency.
- [ ] Test startup, package upgrades, mount changes, overflow, daemon failure and offline rollback.
- [ ] Package SELinux configuration and benchmark launch latency.

Exit when approved launches succeed, other covered launches fail and operators can recover from bad policy.

## M4 — Ask the right user

- [x] Authenticate Unix peers, limit concurrent prompts and expire unanswered requests.
- [x] Build GTK 4 dialog and verify No, Run once, Always allow, restart persistence and UID scope.
- [ ] Bind requests to the correct desktop session and add Polkit authorization.
- [ ] Prototype the [foreground approval runner](SESSION_APPROVALS.md) for interactive SSH and local consoles.
- [ ] Run the [session isolation and terminal recovery tests](SESSION_APPROVALS.md#acceptance-tests) before enabling automatic routing.
- [ ] Build an approval revocation UI.
- [ ] Test parallel launches, replay, disconnects, timeout and privileged jobs.

Exit when Run once cannot authorize a second launch and Always allow survives restart only in its approved scope.

## M5 — Developer builds without repeated prompts

- [x] Add opt-in policy tests for account, writer digest, generation, block precedence and changed output.
- [x] Correlate writer launches, output file events and ELF digests. Test Rust LLD in a VM.
- [ ] Trace GCC, Clang, Rust/Cargo and Go builds including external linkers, temporary files and atomic renames.
- [ ] Establish exclusive final-writer attribution beyond the current best-effort fanotify correlation. Test concurrent writers and PID reuse.
- [ ] Persist scoped build evidence. Add enrollment, revocation, expiry, audit reasons and a purge command.
- [ ] Exercise VS Code and Neovim helper rebuilds and immediate launches. Test downloads, edits, other accounts, privilege transitions and recursive grants.

Exit when successive verified local rebuilds execute without prompts and unrelated files receive no exception. See [compiler output trust](ARCHITECTURE.md#compiler-output-trust-and-transitive-allowlisting).

## M6 — Harden coverage

- [ ] Document verified scope for interpreters, libraries, memory-backed code, containers and new mounts.
- [ ] Evaluate IMA, IPE, fs-verity and BPF LSM against identified gaps.
- [ ] Exercise kernel integrity enforcement during daemon failure and document remaining risks.


## Validation notes

A QEMU guest exercised real execution opens with a scripted peer for all three dialog answers. A saved decision survived restart and did not extend to root. Separate GTK tests exercised each button. The service command stayed observational on a same-boot record and activated standalone only after a simulated earlier installation boot, explicit standalone approval and an agent handshake. Old lockdown consent was ignored. Foreground lockdown and publisher-required standalone each rejected a saved unsigned grant. The service stayed in monitor mode with lockdown selected or malformed TOML. Rust LLD produced two accepted outputs with and without its mmap output option. These checks used a test mount and synthetic policy. They do not establish full desktop or boot coverage.
