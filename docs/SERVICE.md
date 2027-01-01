# Persistent monitoring and guarded lockdown

**Try this on a disposable systemd VM with console access first.** Lockdown can prevent login, package upgrades and even the commands you would use to turn it off. Take a snapshot and rehearse recovery before confirming. Never enable persistent blocking just because a reboot succeeded.

## Install and observe

Use a trusted checkout and build the current binary. The helper requires Python 3.8 or newer at /usr/bin/python3. Review the [unit](../packaging/sinterd.service) and [helper](../packaging/sinterd-service) before running either as root.

```sh
cargo build --release --locked
sudo install -Dm755 target/release/sinterd /usr/local/bin/sinterd
sudo ./packaging/sinterd-service install
systemctl status sinterd.service
sudo journalctl -u sinterd.service -b
```

Installation enables and starts the unit in monitor mode. It observes the root mount only, so check for separate /usr and /home mounts. It cannot observe launches before it starts. The journal can contain sensitive paths. A queue overflow means you missed events.

Reboot normally. Complete a graphical login, open a terminal and exercise your usual applications and administrative tools. Inspect the current boot's journal again. Rebooting alone leaves monitoring enabled indefinitely.

## Confirm only after reviewing coverage

Review /etc/sinter/policy. Include the hashes of your boot and login helpers, display manager, desktop components, shells, sudo, package manager, systemctl, Python and rescue tools. Account for updates that replace these files. Test the reviewed policy in a VM before applying it to a subsequent boot. The helper checks for a baseline entry but cannot prove that your policy covers a complete login.

```sh
sudo ./packaging/sinterd-service confirm
```

The helper requires an active unit, a different boot from installation and the exact phrase `ENABLE LOCKDOWN` at a terminal. Confirmation takes effect on the **next service start**, including automatic restarts. To start immediately after confirmation, use `sudo systemctl restart sinterd.service` and verify the mode in the journal. Treat a successful start as insufficient evidence of enforcement.

The daemon checks the root-only records in /var/lib/sinter/service-guard at startup. Each installation has a new nonce and records the [kernel boot ID](https://docs.kernel.org/admin-guide/sysctl/kernel.html#random). The confirmation must match this installation and a later boot. Missing, unsafe or malformed state keeps the service in monitor mode. Reinstalling through the helper resets consent. Replacing the binary alone does not. These checks apply to the packaged service command. Never substitute an unconditional blocking command in the unit.

## Return to monitoring or recover offline

```sh
sudo ./packaging/sinterd-service monitor
```

This removes confirmation and restarts the unit. If you cannot run the helper, append `systemd.mask=sinterd.service` to the kernel command line for one boot using the bootloader. This [temporary systemd mask](https://www.freedesktop.org/software/systemd/man/latest/systemd-debug-generator.html) skips the service. Remove only the confirmation record before rebooting normally.

```sh
sudo rm -f -- /var/lib/sinter/service-guard/confirmed
```

If necessary, use rescue media and remove the same file under the mounted system root, including its /var filesystem. Check the next normal boot's journal before considering another confirmation.

## Uninstall

```sh
sudo ./packaging/sinterd-service uninstall
sudo rm -- /usr/local/bin/sinterd
```

The helper disables and stops the matching unit, removes it and clears the two service records. The binary removal is optional. Policy, approvals and journal entries remain.

## Developer checks

Run `python3 -B packaging/test_service.py` and `cargo test --locked -p sinterd boot::`. The installer tests simulate a reboot and mock systemd. Exercise a real boot, failed login recovery and an update in a disposable VM before deployment.
