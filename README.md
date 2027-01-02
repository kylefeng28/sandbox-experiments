# Sinter

Sinter is an experimental application control system for Linux. It monitors execution attempts and can use publisher verification, SHA-256 rules and user approvals to decide what runs. Its name comes from Sinterklaas, a nod to the macOS Santa project that inspired it.

**Start with monitoring in a disposable VM.** Blocking the wrong mount can prevent boot, login or recovery. If you already use the previous Linux installation, follow the [migration guide](docs/MIGRATION.md) before installing Sinter.

## Current capabilities

| Feature | Status |
| --- | --- |
| File inspection and live JSON monitoring | Available on Linux, one mount per process |
| Foreground lockdown | Denies unapproved execution opens on the selected mount |
| [Package enrollment](docs/ENROLLMENT.md) | Prioritized review by package or group. Local exceptions, pinned Arch packages, APT metadata and Cosign manifests |
| [Standalone mode](docs/ENFORCEMENT.md#interactive-approvals) | Prompts one desktop account for unknown binaries, including unsigned binaries by default. |
| [Compiler output trust](docs/ENFORCEMENT.md#developer-builds) | Experimental, automatic in-memory grants for observed compiler outputs |
| [systemd service](docs/SERVICE.md) | Defaults to standalone after reboot, explicit confirmation and desktop readiness. Monitors while waiting. |
| Continuous kernel protection, fleet management and session-level authentication | Planned |

See the [milestones](docs/TASKS.md), [changelog](docs/CHANGELOG.md) and [architecture](docs/ARCHITECTURE.md).

## Client modes

`monitor` allows and logs execution. `standalone` asks the selected user about eligible unknown binaries. `lockdown` denies unknown binaries without prompting and is available only in the foreground.

The optional [configuration file](packaging/config.toml.example) at `/etc/sinter/config.toml` defaults to standalone with `require_trusted_publisher = false`. To keep the former `interactive` behavior, use standalone with these settings and restart the daemon.

```toml
[client]
mode = "standalone"

[policy]
require_trusted_publisher = true
```

This skips unsigned prompts and ignores saved unsigned account approvals. The [systemd safeguards](docs/SERVICE.md) still apply.

## Build and inspect a file

Use Linux with a Rust toolchain supporting edition 2024. Run these commands from the repository root. The build produces the sinterd daemon and the sinterctl administrative CLI.

```sh
cargo build --release --locked
./target/release/sinterd --help
./target/release/sinterctl --help
./target/release/sinterctl inspect /usr/bin/true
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
- A `queue_overflow` event means observations were lost. Synchronous hashing and slow output can cause a backlog.
- If startup reports “Operation not permitted”, check that the environment grants `CAP_SYS_ADMIN`. A restricted container may withhold it even when running as root.

## Execution logs

All three modes emit JSON Lines. See the [log schema](docs/LOG_SCHEMA.md) for examples, reason codes and migration from the old `allow` boolean.

| Field | Meaning |
| --- | --- |
| `event` | `open_exec` for an execution open |
| `mode` | `monitor`, `standalone` or `lockdown` |
| `system_policy` | System-wide digest status of `approved`, `blocked`, `unknown` or `unavailable` |
| `decision` | `allow` or `deny`. Monitor always allows, even for blocked digests. |
| `reason` | Why Sinter allowed or denied the open, such as `monitor`, `local_exception` or `blocked` |

Each open includes `pid`, `path_hint` and `sha256`. Failed measurements set the digest to null and add `measurement_error`. Paths may be null, stale or lossy. Protect logs because paths can be sensitive. Notifications can merge, and an execution open does not prove the launch succeeded.

## Install system-wide

For a fresh install, first check that both destinations are available. The following installs the executables and starts a foreground monitor. Stop with Ctrl+C.

```sh
sudo install -Dm755 target/release/sinterd /usr/local/bin/sinterd
sudo install -Dm755 target/release/sinterctl /usr/local/bin/sinterctl
/usr/local/bin/sinterd --help
sudo /usr/local/bin/sinterd monitor /
```

## Review installed packages

Preview the installed inventory without writing policy. The helper prioritizes core utilities, shells, login managers and desktop components.

```sh
python3 -I tools/enroll.py --group core --group shells --group login --group desktop
```

Follow [package enrollment](docs/ENROLLMENT.md) to verify signatures and select groups. For a local exception on a known-good test VM, the following prompts once per selected group and approves installed hashes system-wide without publisher verification. This example is insufficient for boot or login.

```sh
sudo python3 -I tools/enroll.py --package coreutils --package grep --local --apply
sudo /usr/local/bin/sinterctl check-policy
```

Policy validation only checks for a usable baseline. The [enforcement walkthrough](docs/ENFORCEMENT.md) tests blocking and dialogs on a separate mount. Foreground enforcement commands take effect immediately.

## Optional systemd service

After installing both executables, follow the [service guide](docs/SERVICE.md) for warnings, confirmation and offline recovery. To install in monitor mode on a test VM, run

```sh
sudo ./packaging/sinterd-service install
sudo journalctl -u sinterd.service -b
```

To run the GTK 4 desktop agent manually, use `python3 -I tools/sinter-dialog.py` as your desktop user. For automatic startup, install the [user unit](docs/SERVICE.md#desktop-agent) instead. Test a complete login after reboot. Rebooting alone never enables blocking. Never confirm until you have reviewed the policy and tested recovery.

## Uninstall

Stop foreground processes with **Ctrl+C**. Follow the [uninstall instructions](docs/SERVICE.md#uninstall) if you installed the user agent. If you installed the optional unit, run `sudo ./packaging/sinterd-service uninstall` before removing the executables. If you installed both binaries above, remove them with

```sh
sudo rm -- /usr/local/bin/sinterd /usr/local/bin/sinterctl
```

The repository, local build, policy, saved approvals and logs remain intact.
