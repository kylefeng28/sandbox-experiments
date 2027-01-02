# Linux desktop executable enrollment

This prototype signs a local inventory of package-owned executables and checks it on demand. It leaves package files, repository settings and execution permissions untouched. See [the design](DESIGN.md) for trust boundaries and the proposed enforcement model.

**Decide whether to trust the installed package database before enabling automation.** The machine signs its own observations. A locally installed, unsigned .deb or .rpm can qualify. A successful check does not establish publisher identity or make a compromised installation safe. Start on a known-good system. No program is blocked.

## Try a personal inventory

Use Python 3.10+, the OpenSSL 3+ CLI and the host package manager with its standard database paths. Run from this checkout without sudo. Keep the state under a private, trusted parent.

```sh
state="$HOME/.local/state/linux-tcc"
mkdir -p "$HOME/.local/state"
python3 -I enroll.py --state "$state" init
python3 -I enroll.py --state "$state" enroll
python3 -I enroll.py --state "$state" verify
```

If more than one backend is present, specify `init --manager dpkg`, `init --manager rpm` or `init --manager pacman`. Use one state directory per backend. A personal inventory is writable by your account and scans only accessible files. System enrollment also requires root-owned executable files.

## Install system-wide

Review the script and units first. The following commands assume systemd and a trusted root-owned /usr/local. Use a root-owned copy for privileged runs.

```sh
sudo install -D -m 0755 enroll.py /usr/local/lib/linux-tcc/enroll.py
sudo /usr/bin/python3 -I /usr/local/lib/linux-tcc/enroll.py init
sudo /usr/bin/python3 -I /usr/local/lib/linux-tcc/enroll.py enroll
sudo /usr/bin/python3 -I /usr/local/lib/linux-tcc/enroll.py verify
```

Initialization creates a key pair and records the installed versions without approving any packages. Review starts with base utilities, then shells, login managers, desktops, tools and the remainder. Use y for the group, p for a space-separated subset, Enter to skip or q to keep earlier choices and finish. Use the exact identifiers printed by `status`, including architecture suffixes where present.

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

Run `python3 -B -m unittest discover -s tests`. Expected negative tests print digest and signature errors. Before deployment, exercise each target distro in a disposable VM. Start with a small approved package, install a second one, upgrade and remove it, and check status and verify after each timer run. Check the journal for read restrictions or missing metadata. Test local packages separately.
