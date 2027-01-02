# linux-tcc

Sign a local inventory of Linux executables and audit it on demand. No files are modified in place and no program is blocked. See [the design](DESIGN.md) for the evidence model, limitations and proposed enforcement stages.

## Install and try it

Use Python 3.10+, uv, OpenSSL 3+ and the native package manager. For development, install from the checkout with an editable link.

```sh
uv tool install --editable .
linux-tcc init
linux-tcc enroll coreutils
linux-tcc verify /usr/bin/ls
linux-tcc verify -v /usr/bin/ls /usr/bin/cat
linux-tcc verify --group base
```

If several backends are installed, pass `init --manager pacman`, `--manager dpkg` or `--manager rpm`. Use the exact package names from `linux-tcc status`, including architecture suffixes such as coreutils.x86_64. Run `linux-tcc enroll` without package names for prioritized group review. Use y for a group, p to pick names, Enter to skip or q to finish. Add `--yes` to accept selected packages without prompting.

A user inventory lives under `$XDG_STATE_HOME/linux-tcc` (default `~/.local/state/linux-tcc`). Root uses `/var/lib/linux-tcc`. Regular users without a personal state directory also use the system inventory for `verify` and `status` when it exists. Use `--system` to select it explicitly. Personal enrollment still requires a personal inventory. Override with `linux-tcc --state /trusted/private/directory COMMAND`. Keep one inventory per backend. Old inventories load as Level 2. A personal inventory trusts your own account. Root enrollment requires root-owned files. Keep all signing keys private.

## Verify the system inventory without sudo

```sh
linux-tcc --system status
linux-tcc --system verify /usr/bin/ls
linux-tcc --system verify --local /usr/bin/ls
```

The public inventory exposes package versions, approval decisions, hashes and any manually enrolled paths to all local users. Only root can initialize, enroll, exclude or sync system state. The private key and writer lock stay inside the root-only directory. Personal inventories remain private.

```text
/var/lib/linux-tcc/      root:root 0755
├── private/             root:root 0700
│   ├── private.pem      root:root 0600
│   └── lock             root:root 0600
├── public.pem           root:root 0644
└── inventory.json       root:root 0644
```

Readers need access to the target executable and any archive evidence used by the check. Regular users cannot use root's private download cache. For strict verification provide a readable `--archives DIR` or use `--download` for a temporary download. The `--local` example skips fresh archive verification.

## Choose the evidence

| Level | Example | What is checked |
| --- | --- | --- |
| 1 | `linux-tcc enroll --manual ./build/myapp` | Explicit approval of an executable path, SHA-256, owner, group and mode. Reapprove after rebuilding. Remove with `linux-tcc exclude ./build/myapp`. |
| 2 | `linux-tcc enroll --local coreutils` | Package database digest and signed local SHA-256. Locally installed unsigned packages can qualify. |
| 3 | `linux-tcc enroll --strict coreutils` | Exact authenticated archive, executable set, SHA-256 of each executable and local checks. |

By default, enrollment and sync try Level 3 from local caches and clearly report a Level 2 fallback when evidence is unavailable. Invalid signatures or mismatched contents fail the check. Automatic Level 2 Arch enrollment also requires recorded PGP validation. Explicit strict enrollment pins strict updates for that package until a successful explicit local re-enrollment. Start from a known-good installation.

To obtain missing packages, run `linux-tcc enroll --strict --download coreutils` or `linux-tcc verify --strict --download /usr/bin/ls`. Downloads are opt-in, retained under the state directory's archives folder, and limited to versions available from configured repositories. Supply `--archives DIR` for a trusted directory containing exact native filenames and any adjacent signatures. Repeat that option when verifying. All commands also search standard package caches.

* Arch requires pacman-key and bsdtar. Downloads use curl over HTTPS and need the matching .sig.
* Debian and Ubuntu require dpkg-deb, gpgv, a distribution archive keyring, current APT InRelease and Packages lists and apt-helper. Refresh stale indexes with your normal APT workflow. Downloads use apt-get download.
* RPM requires rpmkeys, rpm and bsdtar with RPM support. Fetching requires dnf download. An archive with only digest evidence fails strict verification.

## Read a verification result

`verify` checks the local signature first. Give it paths, package names or repeated `--group` options for base, shells, login, desktop, tools or other. Groups cover enrolled packages only. Use exact recorded paths, since symlink aliases are not automatically trusted. No arguments audits all enrolled records and checks inventory drift. Any failed target produces a nonzero exit.

The displayed trust level records enrollment. Distro signing describes the current check. The exact base64 signature covers the entire canonical inventory and is printed once per invocation. Verbose output adds diagnostic commands and the detached Arch signature when reverified. An explicit `verify --strict` requires fresh archive verification even for a Level 2 record, without changing its enrollment. Default verification also requires fresh archive evidence for Level 3 records. Use `verify --local` to intentionally skip archive checks. Manual exceptions pass only in the default mode.

## Install system-wide

Use a reviewed, non-editable installation owned by root. The service expects /usr/local/bin/linux-tcc and cannot access home directories. Run these commands with a trusted system uv and Python.

```sh
sudo env UV_TOOL_DIR=/usr/local/lib/linux-tcc-tools UV_TOOL_BIN_DIR=/usr/local/bin uv tool install --python /usr/bin/python3 .
sudo /usr/local/bin/linux-tcc init
sudo /usr/local/bin/linux-tcc enroll
sudo /usr/local/bin/linux-tcc verify
```

To opt into automatic signing of new packages and updates to approved packages, install the timer after reviewing the baseline.

```sh
sudo install -m 0644 systemd/linux-tcc.service systemd/linux-tcc.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now linux-tcc.timer
sudo systemctl start linux-tcc.service
systemctl list-timers linux-tcc.timer
sudo journalctl -u linux-tcc.service -n 30
```

The [timer](https://www.freedesktop.org/software/systemd/man/256/systemd.timer.html) runs about two minutes after boot and five minutes after each run finishes. Without systemd, schedule the same service command as root using your existing scheduler. Run it manually after a transaction for immediate reconciliation.

| Command after the script name | Effect |
| --- | --- |
| `status` | Verify the saved signature and display recorded decisions without scanning disk. |
| `enroll --yes coreutils grep` | Approve these exact names after file checks. On RPM use names such as coreutils.x86_64. |
| `enroll --yes` | Process all remaining packages except explicit exclusions. This includes manually installed packages. |
| `exclude example` | Withdraw approval and skip this identifier across upgrades and reinstalls. Explicitly enroll it by name to reverse. |
| `sync` | Sign new or changed eligible packages, retry pending ones and drop removed packages. |
| `verify` | Validate the signature, compare installed versions and remeasure approved packages. |

Skipped baseline packages stay skipped through upgrades. Explicit exclusions also stay out of bulk review. Review and exclusion commands can record unrelated package changes as pending until sync. A nonzero exit can indicate pending packages, a mismatch or an operational error. Successful package decisions may still have been saved. A failed initial manual review leaves that baseline package unapproved. Check stderr and status. Investigate failures against trusted archives before reinstalling or approving anything. On Arch, automatic approval requires recorded PGP validation. Explicit enrollment can accept an unsigned local build after digest checks.

Stop automatic enrollment with `sudo systemctl disable --now linux-tcc.timer` and let any running service finish. The signed inventory and keys remain under /var/lib/linux-tcc. Protect backups like the signing key. If key compromise is suspected, disable automation, restore trust in the host, archive the old state separately, initialize fresh state and review again. Never copy the private key to a verifier.

## Tests

Run `uv run python -m unittest discover -s tests`. Expected negative tests print digest and signature errors. Before deployment, exercise each target distro in a disposable VM. Start with a small approved package, install a second one, upgrade and remove it, and check status and verify after each timer run. Check the journal for read restrictions or missing metadata. Test local packages separately.
