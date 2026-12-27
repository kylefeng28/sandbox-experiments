# Manage Santa locally

1. Edit `file_access_rules.yaml`. Run `./santa.py` as your own user. The executable uses uv to load PyYAML.
2. Review `git diff -- file_access_rules.xml`. Generation replaces this file only after validation and `plutil -lint`.
3. Run `./santa.py --install` to regenerate, verify the managed preference and install with sudo as `root:wheel`, mode `0644`. The destination directory `/etc/santa` must exist.
4. Check `santactl status` after Santa refreshes. Check that Santa has Full Disk Access if the daemon is unreachable.

Device Management handles `santa.mobileconfig` separately. Its Santa payload must point
`FileAccessPolicyPlist` at `/etc/santa/file_access_rules.xml`. The tool leaves the profile intact.
Use `--config other.yaml` to stage a different complete policy at the same local path.

## File rules

- Each rule requires `mode`, `paths` and `allow`. Start with `mode: audit` to log violations. Use `enforce` to block them. By default other processes lose both read and write access. Set `allow_read_access: true` to allow everyone to read.
- A plain path matches the specified file or glob. Use `- prefix: /absolute/path/` for a directory tree. Use `~/` for your own home or `/Users/*/` for all users. Santa periodically expands globs, so newly created files can take time to match.
- Each allow entry is an executable path or a mapping like `{signing_id: "platform:com.apple.ssh"}`. Run `santactl fileinfo --key 'Signing ID' /path/to/App.app` to find a signed app's identity. Reinstall after Homebrew upgrades because the generator resolves symlinks such as nvim to versioned paths.
- The supplied policy excludes Spotlight from Chrome cookies. SSH protection includes public keys matching `id_*` and can block tools like ssh-add, ssh-keygen and Git's SSH implementations. Allowed editors and their plugins can access keys. Parent directory enforcement can also block moves of containing folders.

See [Santa file access behavior](https://northpole.dev/features/faa/) and [policy examples](https://northpole.dev/cookbook/faa/).

## Execution rules

```sh
./santa.py --dry-run --approve "/Applications/Google Chrome.app" /usr/bin/ssh
./santa.py --approve "/Applications/Google Chrome.app" /usr/bin/ssh
./santa.py --dry-run --compiler "$(xcrun --find ld)"
```

These commands operate separately from file access. Preview prints proposed additions before checking existing rules.
Approval skips existing matches and uses a team-scoped signing ID for signed third-party apps.
Other targets use Santa's path-based hash lookup. Compiler mode explicitly sets a compiler rule,
which can trust generated binaries when transitive rules are enabled. Remove `--dry-run` only for trusted tools.

Run tests with `uv run --with pyyaml python -B -m unittest`. Privileged operations are mocked.

## Original notes and XML fragments

https://northpole.dev/cookbook/faa/


defaults read "/Library/Managed Preferences/com.northpolesec.santa.plist" FileAccessPolicyPlist
/etc/santa/file_access_rules.xml

/etc/santa/file_access_rules.xml
plutil -lint /etc/santa/file_access_rules.xml
# sudo chown root:wheel /path/to/your/file_access_policy.plist
# sudo chmod 644 /path/to/your/file_access_policy.plist

sudo install -m 644 -o root -g wheel file_access_rules.xml /etc/santa/file_access_rules.xml

---

<key>ChromeExtensions</key>
<dict>
	<key>Paths</key>
	<array>
		<dict>
			<key>Path</key>
			<string>/Users/*/Library/Application Support/Google/Chrome/*/Extensions/</string>
			<key>IsPrefix</key>
			<true/>
		</dict>
	</array>
	<key>Options</key>
	<dict>
		<key>AuditOnly</key>
		<false/>
    <!-- Set to false if you don't want users to read extension content -->
		<key>AllowReadAccess</key>
		<true/>
		<key>RuleType</key>
		<string>PathsWithAllowedProcesses</string>
	</dict>
	<key>Processes</key>
	<array>
		<dict>
			<key>SigningID</key>
			<string>com.google.Chrome*</string>
			<key>TeamID</key>
			<string>EQHXZ8M8AV</string>
		</dict>
		<dict>
			<key>SigningID</key>
			<string>com.apple.mdworker_shared</string>
			<key>PlatformBinary</key>
			<true/>
		</dict>
		<dict>
			<key>SigningID</key>
			<string>com.apple.mds</string>
			<key>PlatformBinary</key>
			<true/>
		</dict>
		<dict>
			<key>SigningID</key>
			<string>com.apple.mdsync</string>
			<key>PlatformBinary</key>
			<true/>
		</dict>
		<dict>
			<key>SigningID</key>
			<string>com.apple.XProtectFramework.plugins.*</string>
			<key>PlatformBinary</key>
			<true/>
		</dict>
	</array>
</dict>


			<key>StaticRules</key>
			<array>
				<dict>
					<!-- Always allow files signed by North Pole Security Inc -->
					<key>identifier</key>
					<string>ZMCG7MLDV9</string>
					<key>policy</key>
					<string>ALLOWLIST</string>
					<key>rule_type</key>
					<string>TEAMID</string>
				</dict>
				<dict>
					<!-- Always BLOCK the BundleExample.app binary in Santa's testdata files, for testing -->
					<key>identifier</key>
					<string>b7c1e3fd640c5f211c89b02c2c6122f78ce322aa5c56eb0bb54bc422a8f8b670</string>
					<key>policy</key>
					<string>BLOCKLIST</string>
					<key>rule_type</key>
					<string>BINARY</string>
				</dict>
			</array>
