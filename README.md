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
