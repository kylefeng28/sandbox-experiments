# Changelog

Record user-visible changes here as they land. Move unreleased entries under a version and date at release time. Track future work in [TASKS.md](TASKS.md).

## Unreleased

### Changed

- **Breaking log change.** All modes now emit [`open_exec` records](LOG_SCHEMA.md) with `mode`, `system_policy`, `decision`, `reason` and `path_hint`. Replace the enforcement `allow` boolean with `decision` values `allow` or `deny`. Failed measurements include `sha256: null` and `measurement_error`.

- Standalone handles all prompts. Replace `sinterd interactive` with `sinterd standalone` and enable [publisher verification for approvals](ENFORCEMENT.md#client-settings) to preserve the old behavior. The retired command exits with migration instructions.
- `sinterd run` reads the configured mode. Compiler output tracking is now an option on foreground lockdown. The previous `developer` command remains an alias.

- Sinter uses separate sinterd and sinterctl executables. Review the [upgrade and rollback instructions](MIGRATION.md) before moving policy or approvals. Service confirmation requires a fresh reboot and consent.

### Added

- `sinterctl inspect FILE` computes SHA-256 without executing the file.
- `sinterd monitor MOUNT_PATH` observes execution opens on one Linux mount and emits JSON Lines with process IDs, path hints and descriptor-based hashes. It reports measurement failures and queue overflow.
- Foreground lockdown evaluates local exceptions, explicit blocks, trusted signers and digest approvals before execution. The `sinterctl check-policy` command validates the policy and looks for a system-wide approval.
- The package helper prioritizes startup and desktop groups, verifies pinned Arch packages, APT repository evidence or Cosign manifests, and exports unsigned manifests for batch signing.
- Standalone supports one-time, persistent and negative decisions through a GTK 4 agent. Saved grants are account-specific.
- Experimental compiler tracking recognizes compiler outputs for one account and the lifetime of the daemon.
- The optional systemd unit starts in monitor mode. Standalone requires a later boot, explicit account confirmation, a usable policy, a subsequent start and a ready desktop agent. Old lockdown consent is ignored.
- Standalone prompts for previously unseen hashes, including unknown publishers. Unsigned approvals are account-specific and do not carry over to lockdown. Monitor records now include system policy status.
