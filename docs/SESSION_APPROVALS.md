# Session-aware execution approvals

**Design proposal.** The current [service](SERVICE.md) checks one desktop agent at /run/user/UID/sinterd.sock. It authenticates the account but cannot tell two logins apart. An SSH launch can therefore prompt on the same user's desktop. On a headless machine the service can remain in monitor mode indefinitely. Terminal prompts and the commands proposed below are future work.

## Decision

Route a pending launch back to the session that initiated it. Start with a foreground command runner for interactive SSH and local terminals. Add transparent shell and application integrations only where the host can safely yield control of its UI. Keep the existing desktop experience for graphical launches.

Consider Kyle logged into KDE and connected twice by SSH. A launch from pts/3 should appear only on pts/3. If that connection drops, deny the pending request. Never forward it to pts/4 or KDE, even if those agents have the same UID. A new connection reusing pts/3 cannot answer the old request.

## Approval flow

```text
fanotify execution permission event
               |
        sinterd policy engine ---- known decision ----> kernel
               |
        eligible unknown
               |
        approval broker
        |      |       |
       GTK   TTY    application adapter
        |      |       |
        +------+-------+
               |
    revalidate and answer once ----------------------> kernel
```

1. **Register a route.** A desktop agent, terminal runner or application adapter opens an authenticated connection to a daemon-owned Unix socket. Check kernel peer credentials and independently resolve the agent's account and session. Give each registration a fresh lifetime tied to that connection. A user service can span logins, so its UID alone cannot establish a route.
2. **Identify the request.** Keep the original event descriptor in sinterd. Measure the file and evaluate policy before contacting an agent. Pin the requesting process lifetime where supported and reject ambiguous PID reuse. Combine the login session, UID, process session ID, process group and controlling terminal device. A login session and a POSIX process session are different identifiers.
3. **Select one agent.** Prefer a verified foreground runner bound to the requesting child. Otherwise require a matching session and an adapter able to present the request safely. Treat SSH_TTY, DISPLAY, TMUX, command names and parent PIDs as hints. Never select the last active agent for a UID. If evidence conflicts or no safe route exists, deny an unknown launch under enforcement.
4. **Hold and display.** Give the agent an opaque, single-use request ID, a 30-second deadline and escaped display fields. Permit one visible prompt per terminal or UI. Bound pending events globally and per session. Reject excess requests promptly. Keep other sessions and known launches moving while a user decides.
5. **Resolve exactly once.** Check the responding connection, request ID, deadline, process lifetime, current route, credentials, digest and latest policy. An administrator block always wins. Persist an approved durable grant before allowing. On cancellation, timeout, disconnect, failed validation or write failure, deny. Discard late or duplicate replies and close the event descriptor after the kernel response.

Use [logind process lookups](https://man7.org/linux/man-pages/man3/sd_pid_get_session.3.html) and [session properties](https://man7.org/linux/man-pages/man3/sd_session_is_active.3.html) to establish login context. Some processes, including user-manager services, have no logind session. Support those only through a separately validated explicit route. Kernel peer credentials establish process identity. They cannot prove a human pressed a key.

## Terminal experience

For the first version, the proposed invocation is `sinterctl run -- ./myapp`. The runner must already be approved and running before the child attempts execution. Give the user the decision in the same terminal without consuming program input or writing to a pipeline.

```text
Sinter — Execution Approval

Executable   /home/kylef/build/myapp
Publisher    Unknown
SHA-256      7f83b1657ff1fc53…  [v] View full digest
Session      SSH (pts/3)
User         kylef
Scope        This account on this machine

[1] Run once
[2] Always allow this version
[3] Deny

Decision [3]                                  28 seconds left
```

- **Run once** answers only this kernel event. Other launches of the same digest need their own decision.
- **Always allow** records an account-scoped grant for the exact version. Explain that it applies across this account's eligible sessions. Preserve publisher binding when available. Unsigned grants remain standalone-only. A session-specific prompt does not imply a session-only grant.
- **Deny** is the default on Enter. Escape, Ctrl-C, EOF and timeout also deny. Require a fresh deliberate answer. Never accept piped input, queued keystrokes or an environment variable as consent.
- Escape control characters, newlines and bidirectional text in paths. Show the full hash on demand, preserve distinguishing path components on narrow terminals and avoid color-only warnings. Never log keystrokes, passwords or command arguments.

Use Polkit for additional authentication when policy requires it, especially for durable or machine-wide changes. [pkttyagent](https://polkit.pages.freedesktop.org/polkit/pkttyagent.1.html) supports terminal authentication for a subject, and [pkexec](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html) can start a textual agent. Sinter still owns the three choices and the file-specific decision. Never run the target through pkexec simply to display a prompt.

## Terminal ownership and job control

A terminal has one foreground process group. A process can hold an open descriptor to the terminal while belonging to a background group. A background read normally triggers SIGTTIN, and writes with TOSTOP enabled can trigger SIGTTOU. Some terminal-control operations also trigger SIGTTOU. Ignoring these signals does not make concurrent input safe. See [terminal job control](https://man7.org/linux/man-pages/man7/credentials.7.html) and [tcgetpgrp and tcsetpgrp](https://man7.org/linux/man-pages/man3/tcsetpgrp.3.html).

- Use the runner's controlling terminal through /dev/tty. Keep stdin, stdout and stderr available to the target. Verify the terminal device and compare tcgetpgrp with the runner's process group before drawing, before reading and before accepting a decision.
- For a simple foreground launch, keep the runner in the shell-assigned foreground group. Register the child before releasing it to exec. The child waits in the kernel while the runner prompts. Coordinate the handoff so the runner stops reading and restores terminal state **before** the daemon lets the child run. Preserve the child's exit status and signal behavior.
- Foreground membership alone is insufficient. Other pipeline members may share the group and read the same terminal. Exclude pipelines, background jobs and already-running full-screen programs from the initial automatic terminal path. Never seize the terminal with tcsetpgrp from sinterd or a background agent.
- Prefer line input. If a UI changes termios, save and restore it on success, errors, timeout and before suspension. Handle SIGINT, SIGTSTP, SIGCONT, SIGHUP and resize. On foreground loss, cancel the pending decision. Recheck ownership after resume. Avoid flushing the application's input queue. If fresh input cannot be distinguished safely, require a separate authenticated confirmation.
- The shell or editor may be blocked waiting for its child. A shell hook that runs only after the command returns cannot resolve that child's pending exec. Prestart the broker and required helpers, preapprove their dependencies and test for recursive prompts.

## Routing by environment

| Origin | Proposed behavior | Caveat |
| --- | --- | --- |
| Graphical desktop | Use the agent registered for the originating graphical login | A second login by the same account is a separate route |
| Interactive SSH or Linux console | Use the foreground runner on the originating terminal | A PTY alone does not prove a person is present |
| SSH without a PTY, SCP or SFTP | Deny unknown launches without prompting | Never inject text into a protocol stream or read its payload |
| SSH with forced PTY allocation | Require the same foreground and registration checks | Automation can request a PTY too |
| tmux pane | Bind to the pane's PTY and a verified attached client context | Refuse ambiguous shared panes, detached sessions and client changes during approval |
| Neovim terminal buffer | Allow an explicit runner inside the nested PTY when it owns input | Never write to the outer editor terminal |
| Neovim plugin, language server or build job | Use an independently responsive editor adapter or preapproved build policy | A synchronous plugin call can block the editor event loop |
| Cron, system services, CI and background shell jobs | Require prior approval under enforcement | Never borrow a nearby desktop or terminal |
| sudo, set-ID or capability-bearing launch | Apply privileged policy | An ordinary user's agent cannot approve elevation |

[OpenSSH](https://man.openbsd.org/ssh.1) can allocate or suppress a PTY. Resolve the terminal on the host where execution occurs. A local client cannot approve a remote host's event through its own local Sinter instance.

Each [tmux pane](https://man.openbsd.org/tmux.1) has its own PTY. A persistent server can outlive the original SSH login, and several clients can view one pane. Pane identity alone cannot establish which person is answering. Require a dedicated integration for reliable client attribution and invalidate outstanding requests on detach or reattach. Never inject answers with send-keys.

[Neovim's terminal emulator](https://neovim.io/doc/user/terminal/) forwards input to a nested program. An external prompt on the editor's raw-mode terminal can corrupt the screen or turn an approval key into an editing command. A future adapter should display a native asynchronous modal, capture only explicit choices and restore focus. For frequently rebuilt helpers, consider [compiler output trust](ENFORCEMENT.md#developer-builds) instead.

## Mechanism options

| Mechanism | Advantages | Costs and limits |
| --- | --- | --- |
| Explicit foreground runner | Predictable ownership, no login changes, straightforward SSH testing | Requires an explicit invocation and initially covers simple launches only |
| Bash, Zsh and Fish integration | Familiar workflow and shell job context | Shell-specific hooks, quoting, pipelines, nested shells and synchronous waits complicate handoff |
| PAM session hook | Can register SSH and console logins early | Login-critical dependency, no guarantee of foreground ownership. Registration failure must never prevent login |
| systemd user service | Supervision and restart for a desktop agent or broker | Usually shared across the UID, lacks a specific foreground TTY |
| Polkit textual agent | Existing authentication mechanisms and administrator policy | Requires a valid subject and safe terminal access. Cannot present all Sinter decisions by itself |
| Editor or multiplexer adapter | Can cooperate with focus, raw mode and pane lifecycle | Additional trusted code and application-specific testing. Some contexts remain ambiguous |

## Startup and security tradeoffs

Keep the existing reboot and explicit confirmation guard. The current service waits for the selected desktop agent at each start. A future administrator could choose desktop readiness, terminal readiness, either interactive route, or manual activation. Readiness controls when enforcement starts. It never authorizes another session's requests.

A headless server waiting for the first interactive login can remain completely unprotected. An agent launched after SSH login also cannot approve sshd, PAM or the initial shell needed to reach it. Before offering unattended enforcement, validate a reviewed bootstrap policy for login, recovery, networking and agent dependencies. Never learn approvals automatically from observations. Document and test offline recovery. Do not silently downgrade an enforcing host when a session ends.

## Acceptance tests

1. Open two SSH sessions and a desktop with one UID. Trigger simultaneous unknown launches. Only the correct route may answer each. Replay a reply after disconnect and PTY reuse.
2. Verify Run once, durable account scope, denial by default, a policy change during a prompt and an executable changed before approval. Check that allowed launches resume exactly once.
3. Exercise Ctrl-C, suspend and resume, terminal resize, background jobs, pipelines, redirected streams and stale input. Compare termios and foreground process group before and after each test.
4. Test SSH with and without a PTY, file transfer, tmux detach and shared clients, Neovim terminal buffers and synchronous plugin launches. Verify no input leaks, screen corruption or protocol output.
5. Reboot a headless VM, test registration failure and recovery, terminate an agent during an active prompt and verify that unrelated approved launches continue.
