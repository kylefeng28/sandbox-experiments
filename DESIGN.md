# A signing and enforcement model for Linux desktops

## Security goal

Give a desktop a stable answer to two separate questions. Which exact bytes did this host approve, and what evidence links those bytes to a distributor or developer? The inventory distinguishes manually approved bytes, local package consistency and cryptographically verified package provenance. A future policy engine should make routine updates quiet, flag unexpected replacements and let developers run local builds without granting those builds the permissions of a trusted editor or shell.

Assume a trusted initial OS, administrator, package database, signing process and local key store. This version can detect changes during an audit if the signed baseline and verification key remain trustworthy. It cannot prevent execution, prove a clean initial state, defeat malicious root or maintainer scripts, or detect replay of an older valid inventory. Anyone controlling the online signing key can approve arbitrary content.

## Evidence from each distribution

| Platform | Upstream trust path | Local evidence used today |
| --- | --- | --- |
| Debian and Ubuntu | [APT](https://manpages.debian.org/stable/apt/apt-secure.8.en.html) authenticates signed Release metadata, which binds index hashes and then package hashes. Direct dpkg installation can bypass this chain. | dpkg-query installed status, binary package name, version and file list, with /var/lib/dpkg/info/*.md5sums. MD5 is only a consistency check and is weak against deliberate collisions. |
| Fedora, RHEL and relatives | DNF and yum can verify RPM signatures. Check repository and local package policies separately, including [DNF localpkg_gpgcheck](https://dnf.readthedocs.io/en/stable/conf_ref.html). Direct rpm transactions may use different settings. | The [RPM database](https://rpm.org/docs/latest/manual/tags) supplies name, architecture, epoch, version, release, filenames and file digests. Parallel versions share one name.arch decision. |
| Arch and derivatives | [Pacman SigLevel](https://man.archlinux.org/man/pacman.conf.5.en) and the configured keyring govern archive checks. Local packages can have different rules. | pacman -Q plus the local compressed mtree SHA-256 entries. Automatic enrollment also checks the desc validation marker for pgp. This marker is a historical database assertion. |

Keep native signature checks enabled and scope repository keys to the intended repositories. The tool neither edits native trust settings nor signs package archives on behalf of distributors. A digest supplied by an untrusted package can match perfectly. **Do not promote this local evidence to distributor-verified status.**

## Archive authentication

Level 1 records exact manually approved bytes. Level 2 compares package metadata before signing. Level 3 additionally streams a private copy of the exact authenticated archive through native readers, hashes each executable with SHA-256 and requires the executable set and hashes to match the installed package. No payload scripts are run. Verification checks the selected files against fresh archive evidence and pins the archive hash for Level 3 entries.

* Arch uses [pacman-key --verify](https://man.archlinux.org/man/pacman-key.8.en) on the adjacent detached signature and checks .PKGINFO name, version and architecture before streaming with bsdtar.
* Debian and Ubuntu use gpgv on InRelease with the installed Debian or Ubuntu archive keyring. The verifier checks Valid-Until when present and the size and SHA-256 of the decompressed Packages index. It selects the exact package, version and architecture and checks the .deb SHA-256 before streaming dpkg-deb output. This currently requires a signed uncompressed index hash and a matching local list. Third-party keyrings and separate Release.gpg files are outside this implementation.
* RPM uses [rpmkeys --checksig --verbose](https://rpm.org/docs/6.0.x/man/rpmkeys.8) and requires explicit success for a signature and a SHA-2 payload digest. The RPM name, epoch, version, release and architecture must match. Unrecognized verification output fails closed.

Level 3 trusts the configured package keys, including locally trusted keys in the pacman or RPM keyring. It cannot identify which repository originally installed the package. Cache removal or repository rotation may prevent repeat verification. Default automation can fall back for missing evidence except for packages explicitly pinned with strict enrollment. Network retrieval uses native tools including [apt-get download](https://manpages.debian.org/testing/apt/apt-get.8.en.html) and requires an explicit request.

For stronger automatic trust, capture the original archive and verification evidence before installation. For APT retain the signed metadata, repository identity, freshness checks, index and archive SHA-256 chain. For RPM and pacman validate the archive against an allowed signer fingerprint and record the keyring policy. Extract expected file digests from the authenticated archive in isolation and compare installed bytes after commit. Require review on missing evidence, signer changes, downgrades or unexpected post-install modifications. Retain a revocation list and bind approval to repository, package, architecture and update channel. Existing installs can be upgraded to this evidence level by fetching the exact matching authenticated archive when available.

## Local signing protocol

[Cosign sign-blob](https://docs.sigstore.dev/quickstart/quickstart-cosign/) supports a separate verification bundle. Embedding data in arbitrary ELF files or scripts would invalidate package checksums. This implementation uses an offline OpenSSL RSA-3072 key and a detached SHA-256/RSA PKCS#1 v1.5 signature stored alongside the payload in one JSON envelope. No identity provider, public log or network connection is needed.

* Schema 1 signs the Python JSON encoding of payload with sorted keys, ASCII escaping, no whitespace and UTF-8 bytes. The outer signature is standard base64. The payload binds manager, installed version lists, decisions, pending work, update time and approved files. Package approvals live in approved and manual path exceptions in manual. The strict list records package update requirements. A package may have zero executable files.
* Each file entry binds the path, SHA-256, expected package digest, numeric owner, group and mode. The package entry records manual or automatic selection. The digest length selects MD5, SHA-256 or SHA-512 for the package check. Every approved file gets SHA-256 regardless of the native algorithm.
* The state directory is private to its owner. Writers serialize with flock, verify the previous envelope, check the key pair and replace the envelope atomically. Pin public.pem independently before using the inventory outside the host. A production verifier needs a protected trust anchor, monotonic revision tracking and explicit key rotation. A hardware-backed key also needs a policy controlling who may request signatures.
* The scanner examines regular files with execute bits, ignores ordinary symlink aliases and never launches candidates. It rejects group/world-writable executables and in system mode rejects non-root owners. It opens with O_NOFOLLOW, checks inode identity and change time and compares content to package records. One scan error prevents a new approval for that package. A failed refresh of an unchanged version preserves its previous signed record for investigation.

## Transaction handling and gaps

A shared reconciliation timer covers apt and direct dpkg, DNF, yum and direct rpm, and pacman without injecting signing failures into package transactions. The script compares installed version sets before and after enrollment. On a version change it retires the prior approval and queues a new check unless skipped. Failed automatic checks stay pending. Unchanged packages are not rehashed by sync. Run verify for integrity audits. Identical-version reinstalls and installs removed between polls can be invisible. Downgrades count as version changes. The snapshot comparison cannot guarantee a transaction boundary. A future [dpkg post-invoke hook](https://manpages.debian.org/testing/dpkg/dpkg.1.en.html), [ALPM PostTransaction hook](https://man.archlinux.org/man/alpm-hooks.5.en) or RPM transaction integration could queue immediate reconciliation while retaining the timer for recovery.

Coverage excludes unmanaged files without manual approval, unlisted generated files, non-executable shared objects, scripts passed directly to interpreters without execute permission, JIT code and changes to capabilities or ACLs. Missing metadata, diversions, ghost files, locally edited configuration, unusual filenames and inaccessible paths can cause omissions or failed package checks. A removed execute bit before first review can hide a file. Parent symlinks and writable directories remain a race risk. File checks are point-in-time observations. The signed inventory is unsuitable as a path-only execution allowlist.

## Proposed enforcement stages

1. **Audit first.** Build a read-only index from verified approvals. Record digest, application identity, evidence level, decision and reason. Test boot, login, upgrades, rescue shells, development and remote administration. Keep sensitive paths and arguments out of telemetry. Model packages, applications and interpreters separately.
2. **Desktop launch decisions.** Prompt on first launch of an unknown download. Offer allow once, allow this digest, trust a verified publisher within a specific update channel, or deny. Expire digest exceptions on change. For local builds offer a per-user development profile scoped to an explicit workspace and time window. Never let an exception authorize privileged execution or silently inherit access to protected resources.
3. **Resource consent.** Bind camera, microphone, document and secret access to an application identity and sandbox boundary. Use desktop portals where available. A signed shell or interpreter must not confer its own identity on arbitrary scripts, plugins or subprocesses. Provide a visible grant list and revoke controls.
4. **System integrity.** Evaluate fanotify permission events or fapolicyd for user-space policy, BPF LSM bprm_check_security for execution decisions against a precomputed protected index, and IMA appraisal or fs-verity for content integrity. Bind decisions to the actual opened object, invalidate caches on mutation and cover executable mappings and interpreters separately. The JSON signature cannot serve directly as an IMA file signature. Protect policy, boot chain, keys and recovery tools before enabling mandatory rules.
5. **Recovery.** Stage policy updates alongside OS updates with a known-good rollback generation. Test service failure and unavailable key stores. Keep a documented administrative rescue path with authenticated, time-limited audit mode. Never put a GUI prompt on a boot-critical path.

None of these enforcement stages runs in this prototype.

## Additional distribution channels

* **Flatpak** should bind an allowed remote key, app ID, branch, architecture, deployed commit and runtime. Review permission expansion independently from updates.
* **AppImage** should hash the complete image and verify available embedded or detached signatures against a pinned publisher. Preserve the digest across moves and recheck replacements.
* **GitHub releases and bootstrap tools** should download to staging, verify a detached signature, authenticated checksum or Sigstore bundle with pinned identity and issuer, then install and record the final digest. Associate extracted binaries with the verified archive. Model self-updaters such as rustup, mise and uv as separate channels. A checksum from the same unauthenticated source adds no publisher assurance. Avoid executing a curl pipeline before verification. Where no evidence exists, offer explicit per-digest approval and show the source as unverified.
