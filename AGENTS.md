# Working on Sinter

Sinter is an experimental Linux execution monitor and application control daemon. It uses fanotify, SHA-256 measurements, package provenance and user approvals. Protecting the ability to boot, log in and recover is a core design goal.

## Start here

- Read the [README](README.md) for working commands and [TASKS](docs/TASKS.md) for current milestones, validation gaps and open work.
- Use the [architecture](docs/ARCHITECTURE.md) for design intent. Check the code and operational guides for shipped behavior. SQLite, D-Bus, Polkit and kernel integrity enforcement are future work.
- Review [enforcement](docs/ENFORCEMENT.md) for rule syntax and approval scope, [enrollment](docs/ENROLLMENT.md) for signature verification, and [service setup and recovery](docs/SERVICE.md) before changing startup behavior.
- The [session-aware approval design](docs/SESSION_APPROVALS.md) is a proposal. SSH prompts, terminal routing and tmux or editor integration are unimplemented.

## Code map

The Cargo workspace uses Rust edition 2024. Use [sinterd](crates/sinterd/src/main.rs) for monitoring and enforcement and [sinterctl](crates/sinterd/src/bin/sinterctl.rs) for inspection and policy validation. Both share the policy parser. Review [migration](docs/MIGRATION.md) before changing installed paths.

| Area | Implementation |
| --- | --- |
| Kernel notifications, permission responses and writer events | [sinter-fanotify](crates/sinter-fanotify/src/lib.rs) |
| Descriptor-based SHA-256 and file stability checks | [sinter-measure](crates/sinter-measure/src/lib.rs) |
| Pure decisions over caller-supplied trust evidence | [sinter-policy](crates/sinter-policy/src/lib.rs) |
| Policy parsing, account checks, worker queue and live decisions | [rules.rs](crates/sinterd/src/rules.rs), [enforce.rs](crates/sinterd/src/enforce.rs) |
| Compiler output attribution | [builds.rs](crates/sinterd/src/builds.rs) |
| Unix socket protocol and GTK 4 agent | [dialog.rs](crates/sinterd/src/dialog.rs), [sinter-dialog.py](tools/sinter-dialog.py) |
| Package inventory, verification and policy generation | [enroll.py](tools/enroll.py) |
| Reboot guard, installer and systemd units | [boot.rs](crates/sinterd/src/boot.rs), [service helper](packaging/sinterd-service), [system unit](packaging/sinterd.service), [user unit](packaging/sinter-dialog.service) |

## Behavior to preserve

- **Monitor** allows all executions, including explicitly blocked hashes, and reports system policy status when available. Observation never creates trust.
- **Standalone** prompts the selected ordinary account for eligible unknown binaries, including unsigned ones by default. The [publisher setting](packaging/config.toml.example) gates both prompts and saved unsigned grants. **Lockdown** denies unknowns without prompting. Explicit digest denies take precedence in every enforcing mode.
- **Service startup** begins in monitor mode. Standalone activation requires a different boot from installation, explicit installation-specific consent for a non-root UID, a usable policy and a responding desktop agent. Missing or legacy consent leaves monitoring active. Losing the agent after activation does not disable enforcement. Keep strict lockdown an explicit foreground choice.
- **Approvals** bind Run once to one pending event. Always allow persists an account-scoped decision. Unsigned grants apply only in standalone. Authenticate both Unix peers, recheck the file and caller before approving, and deny on timeout or failed persistence. A matching UID alone cannot identify a login session or prove human presence.
- **Compiler output trust** (`lockdown --developer`) delegates to explicitly authorized final writers. Compiler permission alone grants no output trust. Correlation is best effort, grants are in memory and generated programs do not inherit compiler authority. Test changed bytes, account boundaries, merged events and overflow.

## Security and implementation notes

- A fanotify mark covers the entire containing mount and excludes nested mounts. A path under /tmp or /home may select the root filesystem. Run live enforcement tests in a disposable VM on a verified separate mount with console recovery. Avoid changing the host's policy, units or boot state during routine development.
- Measure the original event descriptor. Paths and process names are untrusted display hints. Respond exactly once using the original permission event descriptor and then close it. Closing the final group descriptor releases pending requests as allowed. Fanotify alone cannot guarantee continuous enforcement.
- Keep policy evaluation independent of filesystem and UI work. Test both the pure engine and daemon integration because local exceptions, account eligibility and saved grants are resolved in the daemon.
- Keep the root-owned policy and approval files separate. A package inventory establishes candidate paths only. Preserve the authenticated chain from signing key to file bytes. Local administrator exceptions bypass publisher checks. Never turn an observed inventory into automatic approvals.
- Coordinate changes across both sides of shared formats. Check the Python enrollment helper against the Rust parser, the installer against the boot guard, and the GTK agent against the daemon protocol. Test upgrades with old records and malformed input.

## Build and verify

Run from the repository root on Linux. These checks do not install or activate the service.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
python3 -B tools/enroll_test.py
python3 -B packaging/test_service.py
```

For documentation-only edits, check relative links, commands and `git diff --check`. For runtime changes, add regression tests and run the relevant checks above. Unix peer credential tests need working Linux socket APIs. GTK checks need PyGObject, GTK 4 and a display. Live fanotify tests need CAP_SYS_ADMIN. Report which checks used mocks, a VM or a real desktop. A simulated boot ID change does not validate an actual reboot and graphical login.

## Changes and commits

- Check `git status -sb` before editing. Preserve unrelated work and stage only intended paths. Keep generated artifacts, local policy, signing keys and test logs out of commits.
- Use **Conventional Commits** for every commit, including subagent commits. Write a short imperative subject with a lowercase type and optional scope. Examples include `feat(policy): support scoped approvals`, `fix(service): reject stale confirmation`, `docs: explain SSH routing` and `chore: refresh test fixtures`.
- Commit in meaningful, reviewable units. When a capability ships, update the [README](README.md), [changelog](docs/CHANGELOG.md), [milestones](docs/TASKS.md) and affected operational guides. Mark work complete only after verification.
