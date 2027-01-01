# Upgrade to Sinter

This guide applies to the former Santa Linux prototype. For a fresh installation use the [README](../README.md). Test the transition in a disposable VM with a recovery console first. Keep the matching old checkout, helper, unit files, binaries and a system snapshot until rollback is no longer needed. The old service helper compares its bundled unit with the installed unit.

## Retire the old installation

1. Stop foreground enforcers. From the **old checkout**, return the installed system service to monitoring, then uninstall it. If the service was never installed, skip these two commands.

   ```sh
   sudo ./packaging/santad-service monitor
   sudo ./packaging/santad-service uninstall
   ```

2. In each affected desktop account, stop manually launched agents and disable the previous user unit if installed.

   ```sh
   systemctl --user disable --now santa-dialog.service
   ```

3. Verify that the old service is inactive and disabled or absent, and that no foreground santad remains. Stop if a unit differs from the expected contents. Investigate the installation instead of overwriting it. Never run both enforcers at once. If the old system cannot start, use the old temporary kernel argument `systemd.mask=santad.service` to recover before migrating.

## Review and copy data

Back up the stopped installation's /etc/santa-linux directory to a private root-owned location. Review ownership, permissions, account numbers and rule contents. Require a root-owned directory with regular, non-symlink policy and approval files. Verify that numeric UIDs still represent the same people. Retire obsolete local exceptions and review compiler rules and signed approvals. Leave the original data intact.

The following example assumes a clean destination and a policy file. Run each step separately and **stop on any error**. The mkdir commands intentionally fail if the backup or destination already exists. If /etc/sinter exists, back it up separately and reconcile the records manually. Never overwrite an existing policy or approvals file.

```sh
sudo mkdir -m 0700 /root/pre-sinter-backup
sudo cp -a /etc/santa-linux /root/pre-sinter-backup/
sudo mkdir -m 0700 /etc/sinter
sudo install -o root -g root -m 0600 /etc/santa-linux/policy /etc/sinter/policy
sudo cmp /etc/santa-linux/policy /etc/sinter/policy
```

If the old approvals file exists, preserve it separately. Keep user-hash records scoped to standalone and user records bound to their publisher and account. Never convert these entries into system-wide allow rules.

```sh
sudo install -o root -g root -m 0600 /etc/santa-linux/approvals /etc/sinter/approvals
sudo cmp /etc/santa-linux/approvals /etc/sinter/approvals
```

Do not copy /var/lib/santa-linux/service-guard, confirmations, runtime sockets or locks. Keep the backup private. No startup approval transfers to Sinter.

## Start and verify

From the new checkout build and [install both executables](../README.md#install-system-wide). Run `sudo /usr/local/bin/sinterctl check-policy`. Check changed paths and hashes for the daemon, CLI, user agent and recovery tools. Follow the [service guide](SERVICE.md) to install the renamed units in monitor mode. Review the journal, reboot, verify a full login and check desktop readiness before confirming standalone again. The new recovery mask is `systemd.mask=sinterd.service`.

## Roll back

Use [Sinter recovery](SERVICE.md#return-to-monitoring-or-recover-offline) if necessary. Stop and [uninstall Sinter](SERVICE.md#uninstall) before restarting the old software. Save any new policy and approvals separately for review. Restore the previous binaries and matched units from the old checkout, verify the untouched old configuration against the backup, and reinstall through the old helper in monitoring mode. Re-enable the old desktop unit only for its intended user. Repeat reboot and confirmation checks. Never restore a saved service guard.
