# Manage Santa locally

1. Edit `file_access_rules.yaml`. Run `./santa.py` as your own user. The executable uses uv to load PyYAML.
2. Review `git diff -- file_access_rules.xml`. Generation replaces this file only after validation and `plutil -lint`.
3. Run `./santa.py --install` to regenerate, verify the managed preference and install with sudo as `root:wheel`, mode `0644`. The destination directory `/etc/santa` must exist.
4. Check `santactl status` after Santa refreshes. Check that Santa has Full Disk Access if the daemon is unreachable.

## Santa configuration

Edit `santa.yaml` to choose both rule files and configure the Santa device profile.

```yaml
file_access_policy:
  source: file_access_rules.yaml
  deployed_path: /etc/santa/file_access_rules.xml
  update_interval_sec: 15

execution_rules:
  source: execution_rules.yaml
```

Both sources can be absolute or relative to the selected Santa configuration file. The generated profile uses
`deployed_path` for `FileAccessPolicyPlist` and `update_interval_sec` for
`FileAccessPolicyUpdateIntervalSec`. Use an absolute destination and an integer
interval of at least 15 seconds.

Run `./santa.py --generate-profile` to stage both files. Deploy `generated.mobileconfig`
through Device Management when the path or interval changes. The original
`santa.mobileconfig` remains the template. Run `./santa.py --install` to install only
the FAA plist after the managed path matches the configured destination.

Use `--santa-config other.yaml` for a different Santa configuration or
`--config rules.yaml` to override just the FAA source for one run.

## Doctor and startup safeguards

```sh
./santa.py doctor
./santa.py doctor --from-export santa-export.json
./santa.py --generate-profile
```

Doctor reads the managed preferences and follows the configured FAA path.
An embedded `FileAccessPolicy` takes priority. The command checks the installed file and
directory permissions, static rules, platform exceptions and core macOS executables.
It looks for both a platform signing ID and a live Santa platform rule with an allow decision.
It checks Metal's compiler service because framework libraries may live in the dyld shared cache.

Doctor uses noninteractive sudo for a temporary execution rule export. Use `sudo -v`
first if credentials are needed. A snapshot replaces only that export. It cannot certify
current local rules. Exit codes are 0 for passed checks, 1 for incomplete verification,
and 2 for critical findings. No check guarantees that macOS will boot.

`--generate-profile` stages a checked copy of `santa.mobileconfig` as `generated.mobileconfig`
alongside the separate FAA plist. It keeps the last repeated metadata fields from the
source, including its Santa payload identifier. Review before installing through Device Management.
`--install` only installs the FAA file. It can replace an unsafe external policy.

Generation checks the profile and proposed FAA rules. Execution imports check these,
the staged plist and the execution export. Real imports also check managed settings
and the installed FAA policy. Fix critical findings before importing. The tool rejects
platform and Apple signing ID blocks. It conservatively rejects certificate, team,
binary and CDHash blocks, CEL policies and blocked path regexes when it cannot
establish that they spare core services. This may also flag legitimate third-party blocks.

See [Santa configuration precedence](https://northpole.dev/configuration/keys/) and
[FAA rule types](https://northpole.dev/configuration/faa/).

## File rules

Each rule in `file_access_rules.yaml` needs `paths` and exactly one process list.
Use a nonempty `allow` to restrict access to approved processes. Use `deny: []`
for an unrestricted exception. Nonempty deny lists are supported only in audit
mode and still pass through the platform safety checks. Only `allow` rules accept
`platform_binary`.

```yaml
version: v0.5
rules:
  ProtectSSH:
    platform_binary: false
    audit_only: false
    parent_directory_protection: audit
    paths:
      - prefix: /Users/*/.ssh/
    allow:
      - signing_id: platform:com.apple.ssh
      - signing_id: platform:com.apple.ssh-agent
      - signing_id: 59GAB85EFG:com.apple.git

  AllowSSHPubKeys:
    audit_only: false
    allow_read_access: true
    paths:
      - /Users/*/.ssh/*.pub
      - /Users/*/.ssh/config
    deny: []  # All processes may read and write these files.
```

Santa applies the [longest matching path](https://northpole.dev/features/faa/).
The directory prefix covers nested files. Only direct `*.pub` files and the exact
`config` file get the exception. Newly created files may wait for a glob refresh.

**The exception permits writes too.** Any process with filesystem permission can
modify SSH config, including commands SSH runs. For public reads with restricted
writes, replace `deny: []` with the same `platform_binary: false` and `allow` list
as ProtectSSH, keeping `allow_read_access: true`.

The sample uses Apple Command Line Tools Git. Other Git builds, editors,
`ssh-add` and `ssh-keygen` have no general access to this directory. Add their
verified identities to ProtectSSH if needed. The Chrome rule permits Chrome
and Spotlight's mds and mdworker_shared.

- Omit `audit_only` or set it to `true` to log violations. Only opt into enforcement with `audit_only: false` after reviewing events. Legacy `mode: audit` and `mode: enforce` are supported separately.
- By default, `platform_binary: true` exempts all Apple platform processes. Set `platform_binary: false` only when **every** path is inside a user home under `/Users/`. This omits the `PlatformBinary` key entirely. List individual Apple tools with `signing_id: platform:com.apple.ssh`. Doctor accepts a nonempty selective allowlist in those scopes.
- Enforcement is refused for system roots, broad home scopes and top-level globs. For permitted scopes, enforcement restricts both reads and writes by default. Set `allow_read_access: true` to limit only writes.
- A plain path matches the specified file or glob. Use `- prefix: /absolute/path/` for a directory tree. Use `~/` for your own home or `/Users/*/` for all users. Santa periodically expands globs, so newly created files can take time to match.
- Each process entry is an executable path or a mapping like `{signing_id: "platform:com.apple.ssh"}`. Run `santactl fileinfo --key 'Signing ID' /path/to/App.app` to find a signed app's identity. Reinstall after Homebrew upgrades because the generator resolves symlinks such as nvim to versioned paths.
See [Santa file access behavior](https://northpole.dev/features/faa/) and [policy examples](https://northpole.dev/cookbook/faa/).

## Import execution rules

```sh
# Offline comparison against your existing export. No sudo required.
./santa.py --import --dry-run --from-export santa-export.json

# Inspect one command or app with codesign, spctl and Santa.
./santa.py --info uv /Applications/iTerm.app

# Review against a fresh export from Santa.
./santa.py --import
```

Run as your own user so paths and toolchains resolve correctly. Live comparison uses
`sudo santactl rule --export` even for a live dry run. At the prompt, press Enter
to cancel, `d` to print commands, or `y` to apply. Explicit `--dry-run` prints commands
without a prompt. A saved export can only be used for preview.

Only `--import` reads the execution rules. Generation and FAA installation leave
execution rules alone. Use `./santa.py --import other.yaml` to override
`execution_rules.source` for one run. This also works with older configurations
that omit the execution section.

For a smaller custom file, use the same format as `execution_rules.yaml`.

```yaml
rules:
  - type: signingid
    path: /Applications/iTerm.app
    identifier: H7V7XYVQ7D:com.googlecode.iterm2
  - type: binary
    glob: ~/.local/bin/*
    regex: '^(mise|my-tool-[0-9]+)$'
  - type: binary
    xcrun: ld
    compiler: true
```

- `signingid` requires an exact `TEAMID:SigningID`. For publisher-wide approval, use `type: teamid` and a ten-character team identifier. The path verifies the identity. Santa applies the resulting rule wherever that identity runs.
- `binary` calculates SHA-256 at import. Add `identifier` with a quoted SHA-256 to pin a build. Rerun after updates. Old hashes remain until separately removed.
- Choose one selector per entry. `path` names one executable or app. `glob` supports `**` and an optional Python `regex` matched against the entire filename before symlink resolution. `xcrun: ld` resolves the selected developer tools linker. `rustup: cargo` resolves the current toolchain.
- Only reviewed identities are applied. Pinned entries take precedence over ordinary binary globs on the same resolved path. Missing targets and conflicts are reported and skipped. Review glob matches carefully, especially user-writable directories. Anyone able to add programs there can affect the next proposal.
- The comparison covers exported local rules by type and identifier. It can also detect publisher changes from signing IDs or exported path comments. It does not evaluate every higher-priority rule, static profile rule or Gatekeeper decision. Use `--info` for Santa's reported rule. Existing compiler permissions are preserved. Confirming a compiler promotion can grant transitive trust to build outputs.

The importer rechecks the live export and proposed identities before applying commands individually. If a command fails, earlier changes remain. Run another preview to see what remains. No rules are removed.

The starter file combines `approve-app.sh` with exported app, helper and tool rules.
It omits transient project build outputs and excludes unsigned Homebrew uv/uvx from the blanket glob.
Steam's launcher uses a pinned hash and the installed Steam executable uses Valve's signing ID.
Keep exports private because their comments can contain local paths.

## One-off execution rules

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
