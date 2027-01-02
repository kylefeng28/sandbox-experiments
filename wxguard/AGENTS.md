# Working on wxguard

wxguard is an experiment to catch accidental execution of downloaded or newly
written code. It assumes a cooperative user and trusted tools and environment.
PATH wrappers and Bash/Zsh source hooks can be bypassed. Optional OS policy
covers a dedicated inbox. Keep these boundaries clear in user-facing changes.

## Start here

Read README.md and guard.py. install.sh captures the real tools and copies
guard.py, its sibling modules and hooks.sh into a fresh prefix. Test the installed launchers as
well as the Python helpers. install_rules.py previews optional OS rules by
default. Use a disposable VM for enforcement tests.

- Check the exact bytes that will run. Preserve path plus SHA-256 for files,
  exact byte hashes for inline input and streams, and separate release-only
  origin policy. Never extend one-time consent to a process group or time window.
- Keep code and download data on stdin/stdout separate from prompts. Escape
  previews, omit URL queries and fragments, and deny on prompt failure.
  Preserve root and WXGUARD_DENY restrictions, including for wxguard off.
- Keep named downloads streaming to private files. Publish only after transfer
  and tagging succeed, without overwriting. Keep the 16 MiB bound on code and
  stdout downloads.

wxcontext.py owns parent identity and short-lived approval state. Keep
one-time decisions limited to identical pending requests. Session grants
also bind to process start identity and a parsed Git operation. wxgit.py
defines the literal Git grammar and validates rules.json. Only execute a
rule or session match as validated argv. Never run its original shell text.
Use `wxguard explain` and opt-in `WXGUARD_AUDIT=1` to diagnose actual editor
commands. Keep sample rules opt-in and avoid logging secrets in tests.

## Linux and macOS (Darwin) are first-class targets

Check both platforms for every change. Keep the README support table current.
Use the Python 3.9+ standard library under /usr/bin/python3 -IS. Isolate platform
APIs so imports and unrelated operations still work when an API is unavailable.

| Area | Linux | macOS / Darwin |
| --- | --- | --- |
| GUI | Zenity | osascript critical alert |
| SSH / terminal | Foreground /dev/tty with canonical input and echo | Same |
| Metadata | user.quarantine and user.xdg.origin.url | com.apple.quarantine and binary plist WhereFroms via libc |
| Parent identity | procfs exe, stat and boot ID | libproc proc_pidpath and proc_pidinfo |
| Direct pipe identity | /proc/self/fd pipe inode | libproc proc_pidfdinfo with both endpoint handles |
| Coordination | Abstract AF_UNIX listener first, shared filesystem fallback | Filesystem AF_UNIX socket in a private TMPDIR subdirectory |
| Unix peer UID | SO_PEERCRED | getpeereid via libc |
| Optional inbox enforcement | fapolicyd | Santa File Access Policy |

Keep filesystem socket creation, discovery and cleanup shared between Darwin
and the Linux fallback. Use separate release and execution checks if
coordination is unavailable.
Check Darwin ABI layouts against Apple headers, including return sizes.
Account for short Unix socket path limits and long macOS TMPDIR paths.

Run `/usr/bin/python3 -B test.py -v` as a regular user. Tests use a temporary
installation, loopback HTTP, local sockets and pseudo-terminals. Exercise real
pipes on both systems when available. Include tests for failure paths and
mock unavailable APIs on the other host. Report which platforms were exercised
natively and which were simulated. Commit coherent changes with their tests
and docs. Leave unrelated user files alone.
