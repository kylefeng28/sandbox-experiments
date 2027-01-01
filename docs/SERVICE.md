# Persistent monitoring and standalone approvals

**Try this on a disposable systemd VM with console access first.** Standalone can still prevent login, package upgrades and even the commands you would use to turn it off. Take a snapshot and rehearse recovery before confirming. Never enable persistent blocking just because a reboot succeeded.

## Install and observe

For upgrades from the old names, follow the [migration guide](MIGRATION.md) first. Use a trusted checkout and build both executables. The helper requires Python 3.8 or newer at /usr/bin/python3. Review the [unit](../packaging/sinterd.service) and [helper](../packaging/sinterd-service) before running either as root.

```sh
cargo build --release --locked
sudo install -Dm755 target/release/sinterd /usr/local/bin/sinterd
sudo install -Dm755 target/release/sinterctl /usr/local/bin/sinterctl
sudo ./packaging/sinterd-service install
systemctl status sinterd.service
sudo journalctl -u sinterd.service -b
```

Installation enables and starts the unit in monitor mode. It observes the root mount only, so check for separate /usr and /home mounts. It cannot observe launches before it starts. The journal can contain sensitive paths. A queue overflow means you missed events.

Reboot normally. Complete a graphical login, open a terminal and exercise your usual applications and administrative tools. Inspect the current boot's journal again. Rebooting alone leaves monitoring enabled indefinitely.

## Desktop agent

Run these commands as the intended desktop user on a systemd desktop with Python 3, PyGObject and GTK 4. Use a session that activates graphical-session.target and supplies the display environment to the user manager. The agent runs without root privileges.

```sh
install -Dm644 tools/sinter-dialog.py ~/.local/lib/sinter/sinter-dialog.py
install -Dm644 packaging/sinter-dialog.service ~/.config/systemd/user/sinter-dialog.service
systemctl --user daemon-reload
systemctl --user enable --now sinter-dialog.service
systemctl --user status sinter-dialog.service
```

For a manual test, run `python3 -I tools/sinter-dialog.py` in the desktop session instead. Only one agent should run per account.

## Confirm only after reviewing coverage

Review /etc/sinter/policy. Include the hashes of your boot and login helpers, display manager, desktop components, shells, sudo, package manager, systemctl, Python and rescue tools. Account for updates that replace these files. Test the reviewed policy in a VM before applying it to a subsequent boot. The helper runs the installed sinterctl check-policy to check for a baseline entry but cannot prove that your policy covers a complete login.

```sh
sudo ./packaging/sinterd-service confirm --uid "$(id -u)"
```

The helper requires an active unit, a different boot from installation, a policy with a system-wide approval, and the exact phrase `ENABLE STANDALONE` at a terminal. The UID defaults to the invoking sudo user. Root cannot be selected. Earlier lockdown confirmations are ignored. Confirm again after upgrading the binary and agent.

Confirmation takes effect on the **next service start**, including automatic restarts. Use `sudo systemctl restart sinterd.service` to apply it now. Inspect `sudo journalctl -u sinterd.service -b` to check the actual mode.

On every start the service monitors until the selected agent answers a readiness probe with matching Unix credentials. This lets the greeter and desktop start. **All launches during this interval are allowed**, including explicit blocks. If the user never logs in or disables the agent before login, monitoring continues indefinitely. This is a desktop availability tradeoff.

The optional [client settings](ENFORCEMENT.md#client-settings) default to standalone. Selecting `monitor` or `lockdown` keeps the service monitoring, as does invalid configuration. Only standalone can activate after all checks pass. Restart after changes. Before enabling `policy.require_trusted_publisher`, review login dependencies again because saved unsigned account grants will be ignored.

After activation the service enforces standalone mode on the selected mount. Unknown ordinary launches for the selected UID can prompt, including unsigned files by default. Unknown privileged launches, other accounts and unavailable prompts are denied. Losing the agent after activation does not disable enforcement. Preapprove login and agent dependencies for logout, re-login and recovery. See [approval scope](ENFORCEMENT.md#interactive-approvals). Strict lockdown is available separately via the foreground CLI.

The daemon checks the root-only records in /var/lib/sinter/service-guard at startup. Each installation has a new nonce and records the [kernel boot ID](https://docs.kernel.org/admin-guide/sysctl/kernel.html#random). The sinter-v1 confirmation binds standalone mode and a non-root UID to this installation and a later boot. Missing, unsafe or malformed state keeps the service in monitor mode. Reinstalling through the helper resets consent. Replacing the binaries alone does not. These checks apply to the packaged service command. Never substitute an unconditional blocking command in the unit.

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
systemctl --user disable --now sinter-dialog.service
rm -- ~/.config/systemd/user/sinter-dialog.service ~/.local/lib/sinter/sinter-dialog.py
systemctl --user daemon-reload
sudo rm -- /usr/local/bin/sinterd /usr/local/bin/sinterctl
```

Skip the user commands if the agent was never installed. The helper disables and stops the matching unit, removes it and clears the two service records. Removing both executables is optional. Policy, approvals and journal entries remain.

## Developer checks

Run `python3 -B packaging/test_service.py` and `cargo test --locked -p sinterd boot::`. The installer tests simulate a reboot and mock systemd. Exercise a real boot, failed login recovery and an update in a disposable VM before deployment.
