# Sinter

Sinter is an experimental Linux execution monitor. **The current build only observes activity.** It never blocks a launch or asks for approval.

## Current capabilities

| Capability | Status |
| --- | --- |
| SHA-256 inspection of a regular file | Available without root for readable files |
| Live execution-open events, process IDs and file hashes | Available on one selected mount per invocation |
| JSON Lines output, measurement errors and queue overflow reports | Available on standard output |
| Publisher, digest and account rules, including opt-in compiler output rules | Tested in the policy library only. The monitor does not evaluate rules. |
| Publisher verification, persistent approvals and live compiler output tracking | Planned |
| Execution blocking, desktop prompts and systemd service | Planned |

See the [milestones](docs/TASKS.md), [changelog](docs/CHANGELOG.md) and [architecture](docs/ARCHITECTURE.md).

## Build and inspect a file

Use Linux with a Rust toolchain supporting edition 2024. Run these commands from the repository root.

```sh
cargo build --release --locked
./target/release/sinterd inspect /usr/bin/true
sha256sum /usr/bin/true
```

The JSON `sha256` field should match the digest from `sha256sum`. Inspection reads the file without executing it. Run the test suite with `cargo test --workspace --locked`.

## Monitor execution

Try this in a disposable VM with Linux fanotify support and `CAP_SYS_ADMIN`. You can run the build directly without installing it.

```sh
sudo ./target/release/sinterd monitor /usr/bin
```

In a second terminal, run `/usr/bin/true`. Look for an `open_exec` line in the first terminal and compare its digest with the inspection result. Press **Ctrl+C** to stop.

- The path selects the **entire containing mount**. If /usr/bin is on the root mount, this also watches other directories on that mount. Nested mounts need separate monitor processes.
- Each JSON line describes an event. An execution open does not prove the launch succeeded. Notifications can merge. The `path_hint` may be missing, stale or lossy. Protect logs because paths can be sensitive.
- A `measurement_error` replaces the digest when hashing fails. A `queue_overflow` event means observations were lost. Synchronous hashing and slow output can cause a backlog.
- If startup reports “Operation not permitted”, check that the environment grants `CAP_SYS_ADMIN`. A restricted container may withhold it even when running as root.

## Install system-wide

After building, check that /usr/local/bin/sinterd is available or contains a previous installation you intend to replace. This installs only the executable. Start the monitor manually.

```sh
sudo install -Dm755 target/release/sinterd /usr/local/bin/sinterd
/usr/local/bin/sinterd --help
sudo /usr/local/bin/sinterd monitor /
```

## Uninstall

Stop any running monitors with **Ctrl+C**. If you installed the binary above, remove it with

```sh
sudo rm -- /usr/local/bin/sinterd
```

This leaves the repository, local build and any logs you saved intact.
