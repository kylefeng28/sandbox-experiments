# Changelog

Record user-visible changes here as they land. Move unreleased entries under a version and date at release time. Track future work in [TASKS.md](TASKS.md).

## Unreleased

### Added

- `sinterd inspect FILE` computes SHA-256 without executing the file.
- `sinterd monitor MOUNT_PATH` observes execution opens on one Linux mount and emits JSON Lines with process IDs, path hints and descriptor-based hashes. It reports measurement failures and queue overflow.
- The standalone policy library evaluates block precedence, publisher and digest approvals, account scope and opt-in compiler output rules. It requires independently verified evidence and has no effect on live launches.
