# Enroll installed executables

Keep sinterd in monitor mode during setup. Compare the observed startup, login and recovery programs with the files you select. No package list guarantees a working boot or desktop. Include the approval agent's runtime and a way to recover offline.

## Preview and select packages

Run from a trusted checkout with Python 3. The default command only lists candidates.

```sh
python3 -I tools/enroll.py
python3 -I tools/enroll.py --group core --group shells
python3 -I tools/enroll.py --package coreutils --package grep
```

The helper reads pacman or dpkg inventory. It considers root-owned regular files with an execute bit and no group or other write permission. Symlink aliases are skipped. A file listed by a package can have been replaced since installation.

The review order is core utilities and system services, shells, login managers, desktops, recovery tools and other packages. These are name-based heuristics. Use exact package names from the preview to narrow a large group. A single group can include many powerful programs.

## Choose the trust source

### Local administrator exception

Only use this on a known-good system for a reviewed bootstrap set. Every selected digest becomes a system-wide `allow` exception that bypasses publisher checks. A modified installed file will also be approved. The following example is intentionally incomplete.

```sh
sudo python3 -I tools/enroll.py --local --apply --package coreutils --package grep
```

### Arch signed package cache

Obtain a current public keyring and independently verify the full primary fingerprint of each trusted packager. Supply one `--fingerprint` per authorized key. Check for key revocations before enrollment. An arbitrary key in the local keyring is insufficient.

```sh
python3 -I tools/enroll.py --package coreutils \
  --arch-keyring /usr/share/pacman/keyrings/archlinux.gpg \
  --fingerprint "$TRUSTED_PRIMARY_FINGERPRINT"
```

This checks a local copy of the installed version's cached package and detached signature with GnuPG. It requires a matching .pkg.tar.zst and .sig in /var/cache/pacman/pkg, plus bsdtar. The helper checks the signed package name, version and architecture, then compares each installed executable with the signed .MTREE SHA-256 entry. A missing archive, signature, pinned signer or digest aborts enrollment. The policy ID is SHA-256 of the GnuPG public-key export. Key updates can change that ID. The helper uses the supplied pins and keyring independently of [pacman's signature settings](https://man.archlinux.org/man/pacman.conf.5.en).

### Debian and Ubuntu signed repository metadata

[APT authenticates signed repository metadata](https://manpages.debian.org/bookworm/apt/apt-secure.8.en.html). On a dpkg host, supply the original InRelease, the exact Packages index it covers and cached .deb archives. Use the appropriate archive keyring and independently verified primary fingerprint. For example, on Debian run

```sh
python3 -I tools/enroll.py --package coreutils \
  --apt-keyring /usr/share/keyrings/debian-archive-keyring.gpg \
  --fingerprint "$TRUSTED_ARCHIVE_FINGERPRINT" \
  --apt-release /path/to/InRelease --apt-index /path/to/Packages.xz \
  --apt-archives /var/cache/apt/archives
```

On Ubuntu use the corresponding Ubuntu archive keyring. This mode uses GnuPG, dpkg-query and dpkg-deb. It checks the InRelease signature, Valid-Until when present, index size and SHA-256, installed package name/version/architecture, archive SHA-256 and executable bytes in the package payload. Files are streamed without extracting them onto the host. Packages, Packages.xz and Packages.gz are supported. APT's local recompressed .lz4 index cannot be used directly. Supply one matching repository index per invocation and keep release metadata current. The helper does not download missing artifacts, select a suite or detect rollback of a still-valid release. Do not mix repositories or suites. The archive signing key represents the repository.

### Signed manifest for any supported distro

[Cosign blob signing](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/) produces a separate bundle. It leaves installed executables unchanged. Use a trusted build or provisioning system to prepare a UTF-8 manifest in ordinary sha256sum format, with a lowercase digest, two spaces and an absolute path per line. The export command hashes each selected path on the reference host and refuses to overwrite an existing manifest. Review and sign the manifest on that trusted system. Check your signing configuration for public transparency log submission before signing.

```sh
python3 -I tools/enroll.py --package coreutils --export-manifest manifest.sha256
cosign sign-blob --key cosign.key --bundle manifest.sigstore manifest.sha256
```

Verify with a public key obtained through a trusted channel. Keep private signing keys off the enrolled host. The helper expects /usr/bin/cosign and uses its normal transparency verification. The policy ID is SHA-256 of the public key file bytes.

```sh
python3 -I tools/enroll.py --package coreutils \
  --manifest manifest.sha256 --bundle manifest.sigstore --key cosign.pub
```

A local signature attests to whoever signed the manifest. It cannot establish upstream authorship.

## Apply and maintain the policy

For any verified source, repeat the successful preview with sudo and `--apply`. The helper adds `publisher`, `verified` and system-wide `approve` records. Add `--verify-only` to omit new approvals. Existing grants remain active. Trusting a publisher can also reactivate existing records for that key.

At each group prompt, use **d** for paths, **y** to select the group or Enter to skip. **q** discards this run. After the last prompt the helper merges selected records into /etc/sinter/policy using an atomic replacement. Avoid concurrent edits and package updates. No policy is written on verification failure.

Review the file before restarting sinterd. Re-enroll after updates. Old hashes and trusted keys stay authorized until explicitly removed or blocked. A previously enrolled digest can run from a different path. Check for obsolete local exceptions before relying on publisher checks.

Run the helper tests with `python3 -B tools/enroll_test.py`.
