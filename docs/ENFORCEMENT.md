# Testing execution policy

**Use a disposable VM with a separate test mount and an open recovery console.** Foreground enforcement starts immediately. The reboot guard applies only to the [packaged systemd service](SERVICE.md). A directory on the root filesystem will select the whole root mount, even when the directory is empty.

## First deny and allow

Standalone and lockdown emit [`open_exec` records](LOG_SCHEMA.md) with `decision` set to `allow` or `deny`. Check `reason` for the explanation. The path comes from the open descriptor and is only a display hint. If lookup fails, the path is null. If measurement fails, the digest is null and `measurement_error` explains the denial.

Start with a fresh test VM, a trusted checkout, no existing policy and no other enforcer. Build the release binary as described in the [README](../README.md). Use a dedicated tmpfs for the test. Stop on any command failure, especially a failed mount. Verify that findmnt shows /mnt/sinter-test as its own mount.

```sh
sudo mkdir /mnt/sinter-test
sudo mount -t tmpfs -o size=32M,nosuid,nodev tmpfs /mnt/sinter-test
findmnt --mountpoint /mnt/sinter-test
sudo cp /usr/bin/true /usr/bin/false /mnt/sinter-test/
sudo python3 -I tools/enroll.py --package coreutils --local --apply
sudo ./target/release/sinterctl check-policy
```

Approve the core group in this example. This deliberately creates a local exception for the installed coreutils files. Both test files should now run. To test a changed executable, append a harmless byte to the **copy** and verify its new digest.

```sh
printf x | sudo tee -a /mnt/sinter-test/false >/dev/null
sha256sum /mnt/sinter-test/false /usr/bin/false
mountpoint -q /mnt/sinter-test && sudo ./target/release/sinterd lockdown /mnt/sinter-test
```

In another terminal, run /mnt/sinter-test/true followed by /mnt/sinter-test/false. The first should succeed. Expect a permission error and an explicit denial in the daemon's JSON for the second. A normal exit code of 1 from false is insufficient evidence of blocking. Stop sinterd with Ctrl+C before unmounting. Discard the VM after testing.

## Rule format and lifetime

The daemon reads /etc/sinter/policy at startup. Files and parent directories must be root-owned and protected from group and other writes. Use one whitespace-separated rule per line. A # introduces a comment. Digest and publisher fields are 64 hexadecimal characters. See [enrollment](ENROLLMENT.md) for publisher identifiers. Generate verified records through the helper. The daemon trusts the administrator's records and does not verify detached signatures on every launch.

| Record | Meaning |
| --- | --- |
| `deny DIGEST` | Block this digest even if otherwise approved |
| `allow DIGEST` | Explicit local exception for all accounts, bypassing publisher checks |
| `publisher KEY` | Enable a verified signing identity |
| `verified KEY DIGEST` | Bind measured bytes to the identity established during enrollment |
| `approve KEY DIGEST` | Approve a verified digest system-wide while its publisher remains trusted |
| `compiler UID DIGEST GENERATION` | Delegate output trust to an approved writer for one non-root account with `--developer` |

Rules are independent of path. Remove obsolete approvals on upgrades. To revoke an identity, remove its publisher line and review independent local exceptions. To block specific bytes through every route, add a deny. Restart the daemon after edits. Existing processes continue running.

## Client settings

`sinterd run MOUNT_PATH [UID]` reads the optional [configuration](../packaging/config.toml.example) at `/etc/sinter/config.toml`. Use a root-owned regular file with mode `0600`. Check it alongside the baseline with `sudo sinterctl check-policy` and restart after editing.

- `monitor` observes the mount. Omit the UID.
- `standalone` is the default for `run`. Supply the non-root desktop UID.
- `lockdown` blocks unknown launches immediately. Omit the UID.

Named foreground commands select their own mode. Foreground enforcement skips the service readiness checks. Test only on a disposable VM mount.

To migrate from `interactive`, set `require_trusted_publisher = true` under `[policy]` before launching `standalone`. This denies unknown publishers without prompting and ignores saved `user-hash` approvals. Setting it back to `false` (the default) restores those approvals. Explicit administrator exceptions and delegated compiler grants remain independent.

## Interactive approvals

Standalone prompts for unknown hashes. Start the agent below, then run `mountpoint -q /mnt/sinter-test && sudo ./target/release/sinterd standalone /mnt/sinter-test "$(id -u)"` to try the modified test copy as your desktop user. The foreground command starts immediately. The [systemd service](SERVICE.md) adds reboot, confirmation and agent readiness checks.

Always allow for an unknown publisher saves a `user-hash UID DIGEST` entry. It is valid only in standalone for that account. A known but disabled publisher and explicit digest blocks cannot be overridden. A prompt authenticates the account socket. It does not verify human presence with a password or security key.

Use an ordinary graphical account with Python 3, PyGObject and GTK 4. Start the desktop agent **without sudo** before enabling enforcement. The agent must be able to bind /run/user/UID/sinterd.sock. If a previous agent was killed, check for a stale socket before starting another.

```sh
python3 -I tools/sinter-dialog.py
```

In another terminal, select a package using a [verified enrollment source](ENROLLMENT.md) with `--apply --verify-only`. Choose a digest without an existing local or system approval. Copy that executable unchanged onto the test mount. Start with the UID of your graphical user.

```sh
mountpoint -q /mnt/sinter-test && sudo ./target/release/sinterd standalone /mnt/sinter-test "$(id -u)"
```

Launch the copy as that user. **No** rejects this launch. **Run once** answers a single kernel event. **Always allow** appends a publisher, digest and UID approval to /etc/sinter/approvals. Remove the corresponding user line while the daemon is stopped to revoke it. The file is separate from package enrollment. Publisher-bound account approvals apply in subsequent enforcement modes while the signer remains trusted.

The daemon accepts one outstanding dialog. Additional prompt requests, missing agents, disconnects and timeouts deny the attempt. The response window is 30 seconds. Both endpoints check Unix peer credentials. This is account-level trust. Any process controlling that account could impersonate the agent, and background jobs under the same UID can trigger prompts. There is no desktop session isolation or Polkit challenge yet. Root, mismatched UID credentials, permitted capabilities, set-ID files and detected file capabilities are excluded from account grants.

## Developer builds

Enable only for a trusted developer who may already run arbitrary code. The goal is to reduce repeated prompts. Neither the compiler nor its inputs are sandboxed. Do not use this as a security boundary against that account.

1. Identify the final writer, which may be ld, ld.lld, rust-lld or Go's link tool. Approve its exact digest system-wide through verified enrollment or a reviewed local exception. Approve any other executables needed on the selected mount separately.
2. Add a compiler line to the policy with the numeric developer UID, final writer SHA-256 and an integer generation. Increase the generation when replacing a rule. The compiler and output must both be on the selected mount. Do not delegate to a shell, editor or copier.
3. Run `sudo ./target/release/sinterd lockdown MOUNT_PATH --developer "$(id -u)"` with the actual test mount. Build and run as that account. Look for the decision reason `developer_build`. Other unknown executables remain blocked without prompts. The old `developer MOUNT_PATH UID` invocation remains an alias.

The tracker matches an approved launch to a process start time, account and executable inode. It looks for a modification or an initially zeroed header followed by a writable close by the same live writer. The resulting ELF must match the device, inode, owner and remeasured digest. An atomic rename on the same filesystem can preserve the grant. A copy to another inode cannot. Grants are memory-only. Restarting clears them. Lost event ordering, fast writer exit, queue pressure, unobserved memory-mapped changes and cross-mount installs can prevent attribution. Other processes may also modify a file, so this heuristic cannot establish exclusive authorship. Only explicit compiler rules can delegate trust.

## Operational limits

Four workers handle events with a bounded queue. Excess requests are denied. Blocking filesystem reads and stalled logging can still delay execution. Test only on local filesystems. A fanotify crash or shutdown can release pending launches and leave the mount unprotected. Mounts, interpreted code, dynamic libraries and JIT code have separate coverage limits described in the [architecture](ARCHITECTURE.md).
