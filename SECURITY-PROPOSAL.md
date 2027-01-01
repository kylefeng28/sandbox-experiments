# Running a project should not mean handing it your account

A proposal for developer workstations, coding agents, CI and Linux services

## The one-minute version

**Let developers run unfamiliar code without giving it the keys to their account.** The problem is *ambient authority*. A formatter launched from an ordinary shell can often read the same private files, change the same startup scripts and use the same credentials as the person who launched it. Its job requires access to a few source files.

**Start with runtime containment.** Give each project a disposable workspace. Let developers and AI agents run `grep`, `make`, tests and newly compiled programs there without a stream of prompts. Ask when the task needs something extra, such as a private package, a permanent installation or permission to publish.

### Six principles

1. **The account identifies the person. The task determines the permissions.**
2. **Running arbitrary code should be cheap and safe.**
3. **Restrictions must survive delegation to child processes.**
4. **Reading, writing, communicating and acting as the user are separate privileges.**
5. **Security should minimize interruptions.**
6. **Every permission should be inspectable, revocable and recoverable where possible.**

### Proposed defaults for a development task

| Operation | Default policy |
|---|---|
| Read project source | ✅ Allow |
| Run arbitrary commands inside the sandbox | ✅ Allow |
| Compile and execute newly generated binaries | ✅ Allow inside the sandbox |
| Modify project files | ✅ Disposable overlay or working copy |
| Read unrelated projects | ❌ Deny |
| Access SSH keys, API tokens and browser sessions | ❌ Deny |
| Modify installed tools or shell configuration | ❌ Deny |
| Access the internet | ❌ Deny unless granted |
| Install dependencies | 🔐 Dedicated dependency fetcher |
| Update installed software | 🔐 Dedicated update service |
| Sign, publish or deploy | 🔐 Separate authorization |

**The test that matters** — A malicious dependency has a valid signature, passes every scanner, appears in the reviewed lockfile, comes from an approved registry and runs through an approved interpreter. **How much damage can it still cause?**

It can read the selected source snapshot, falsify test results, consume a bounded amount of compute and propose a malicious patch. It should be unable to read my other clients’ code, use my identity, replace tomorrow’s compiler, publish a package or delete the only copy of today’s work.

**Where the experiments fit** — `wxguard` catches accidental execution, `unpipe` explains installers, `sb` confines running code and Santa Linux checks execution trust. The proposed defaults above go beyond what these tools currently provide.

[Defense in depth](#defense-in-depth-and-the-swiss-cheese-model) · [Protection tiers](#choose-a-tier-for-the-workload) · [Permission tables](#permission-budgets-by-task) · [IDEs and agents](#where-to-put-the-boundary-around-a-development-session) · [Linux recipes](LINUX-SANDBOXES.md)

[Real incidents](#what-real-incidents-tell-us-to-withhold) · [Design lessons](#design-lessons-beyond-browsers)

[Browser precedents](#what-browsers-can-teach-the-shell) · [Threats and gaps](#what-to-defend-against) · [Workflow](#proposed-default-workflow) · [Agent approvals](#approval-without-command-fatigue) · [Platform plans](#how-to-build-this-on-each-platform) · [Rollout and tests](#rollout-and-proof)

## Defense in depth and the Swiss cheese model

An unknown executable and a familiar interpreter running a malicious dependency pose different problems. A strict executable allowlist might stop the first immediately. The second might never launch a new executable. **If the first control makes the wrong decision, what still stands between the program and the harm?**

In [James Reason’s Swiss cheese model](https://pmc.ncbi.nlm.nih.gov/articles/PMC1070929/), each defense has gaps that can change over time. Harm occurs when a path opens through all the relevant gaps. Applied to [defense in depth](https://csrc.nist.gov/glossary/term/defense_in_depth), this suggests a practical way to design a workstation. Pick a specific loss, such as disclosure of a client repository, and trace every route to it. Count a second defense only if it can still help when the first one fails.

### Layers you can combine

| Layer | Security question | Protection and examples | What it buys | Where it falls short or adds friction |
|---|---|---|---|---|
| **Execution control** | Should this code start? | Execution rules in Santa or fapolicyd, publisher and digest checks | Block known-bad binaries or require approval for unknown ones. | A denylist misses new threats. Strict allowlists interrupt local builds. Approved runtimes can evaluate new code. Execution approval alone sets no data boundary. |
| **Resource permissions** | What may it do here? | Deny-by-default resource policies with App Sandbox, AppArmor or Landlock | Restrict file operations and other supported actions even when the app runs in the normal host environment. | Missing rules can break saves, plugins or updates. Check child processes, inherited handles and requests to outside helpers. |
| **Environment isolation** | What environment does it see? | Private filesystem view, scratch home, separate XDG directories, isolated processes and sockets | Give software familiar writable paths without exposing real settings, credentials or neighboring projects. | Changing environment variables alone leaves real paths reachable. Shared mounts and sockets reintroduce access. A process sandbox still shares the host kernel. |
| **Network and identity isolation** | What can leave or be done in my name? | Isolated network, scoped fetcher, separate signing and deployment services | Prevent a build from using a standing credential or sending arbitrary requests. | Approved uploads, model context and logs can carry private data. Offline tests may need fixtures or local services. |
| **Persistence control** | What survives the task? | Disposable writes, reviewed patch import, protected toolchains and caches | Keep a one-off run from changing tomorrow’s shell, editor or compiler. | A plausible malicious patch can survive review. Reviewing generated files and large diffs costs time. |
| **Resource limits** | How much damage can one run do? | CPU, memory, process, disk and spending limits with independent teardown | Bound resource exhaustion, runaway agents and background work. | A low limit kills legitimate builds. A stolen secret can fit in a few bytes. |
| **Virtualization** | What if the worker compromises its kernel? | VM with a separate guest kernel and minimal virtual devices | Put a hypervisor boundary between the guest and host. | Shared folders, forwarded credentials and networking remain usable by design. Images need patching and startup costs increase. |
| **Detection and recovery** | How will I know and recover? | Protected decision logs, independent release checks, credential revocation and tested backups | Detect unexpected effects, stop further use and restore damaged state. | Detection may be late. Restoring a snapshot cannot recall disclosed data or undo a publication. |

**A private home can improve compatibility while reducing authority.** Suppose Neovim fails because it cannot write its history. A broad exception for the real home would solve the immediate error and expose unrelated data. A private writable state directory also solves it. If history matters across sessions, persist just that directory for one project. This is a useful order for handling denials. First try disposable state, then a narrow persistent grant, then a separate service for operations that need someone’s identity.

### Choose a tier for the workload

These are suggested combinations. A stricter tier can allow *more* freedom inside its boundary. For example, a disposable build worker can run every freshly compiled binary while the host refuses unknown executables. Choose based on the worst credible consequence, including the value of the data the task must see.

| Tier | Good fit | Starting combination | What would make me change it? |
|---|---|---|---|
| 1 · Guarded host | Familiar desktop tools on a machine where unexpected launches are the main concern | Execution policy, protected installation paths and recovery copies | If an approved program processes hostile inputs or loads third-party code, restrict its resources too. |
| 2 · Confined application | PDF viewer, music player or single-purpose service | Deny by default, selected files, private persistent app state and feature-specific network access | If the app needs a shell, many build tools or broad writable paths, give it a separate workspace. |
| 3 · Disposable workspace | Routine development, unfamiliar repositories, tests and agent commands | Clean filesystem view, unprivileged worker, offline execution, quotas, private caches and reviewed export | If sharing the host kernel is unacceptable or the task needs privileged system changes, move it to a guest. |
| 4 · Disposable VM | Unknown native software, operating system installers or privileged builds | Separate kernel, clean image, copied inputs, no host credentials, explicit network policy and controlled export | If hostile behavior is expected, remove everyday desktop integrations and separate the lab from work systems. |
| 5 · Isolated analysis lab | Known malware or suspected targeted samples | Dedicated analysis host or isolated environment, disposable guest, synthetic data, no route to production, no shared folders, clipboard or device passthrough | If the isolation assumptions cannot be verified, keep the sample inert and use a qualified analysis service. |

**My default for developer work is tier 3.** Keep the host toolchain protected, let the worker run arbitrary code and make export a separate decision. A VM with the real home shared read-write can be worse for ransomware than a process sandbox with no host writes. [Windows Sandbox’s configuration guidance](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file) illustrates how networking and mapped folders change even a virtualized environment’s exposure.

### Look for failures that line up

| Loss to prevent | How several defenses can fail together | Independent check |
|---|---|---|
| A dependency publishes a poisoned release | The package is signed, the interpreter is approved, and a clean VM receives the same publishing token as the CI runner. | Run the build with a synthetic package and confirm the registry rejects publication from the worker. Only a separate service can publish the approved digest. |
| An offline agent steals source through its controller | The shell has no network, but its output flows into a hosted model or a public build log. | Put a synthetic marker in a restricted fixture and inspect what actually reaches the receiving service. Keep sensitive tasks local if that channel cannot be constrained. |
| A disposable build changes future executions | The workspace is discarded, but a writable compiler cache is shared with trusted jobs. | Have a test worker write a marker into its cache. Verify that a fresh release job cannot see it and that the worker cannot modify the release cache. |

The most consequential gaps are often introduced during troubleshooting. If one “allow all” button exposes the real home, network and credentials together, a single frustrated click defeats three protections. Make exceptions independent, temporary and visible. A test that needs an HTTP fixture should be able to reach that fixture without also gaining access to the user’s SSH agent.

## What browsers can teach the shell

Imagine opening a video meeting link and getting one question. **Do you trust this publisher to run software on your computer?** You want to join a call. You have no reason to decide whether the publisher deserves access to your SSH keys.

### The limits of a publisher prompt

That question resembles an early Internet Explorer experience. Depending on [security zone and policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-internetexplorer), installing a signed ActiveX control from an unfamiliar publisher could hinge on a yes or no prompt. Accepting could put native code in a process with the user’s privileges. Even an honest publisher could expose dangerous functionality. In 1999 [Microsoft documented two controls](https://learn.microsoft.com/en-us/security-updates/securitybulletins/1999/ms99-032) incorrectly marked safe for scripting that let a web page act with the user’s authority.

In one respect an ordinary unconfined Linux shell asks even less. Running a locally built executable or passing a file to Python typically triggers no publisher decision at all. The code generally gets the shell’s access to user data. This is also a familiar experience in macOS terminals outside protected resources. The useful lesson from ActiveX is how little a publisher prompt tells you about what an application needs to do.

Browsers tried several models. [Java applets](https://docs.oracle.com/javase/tutorial/deployment/applet/security.html) already had a sandbox, though privileged applets could request broad access. Native plug-ins added large, independently updated attack surfaces. [Adobe’s Shockwave advisory](https://helpx.adobe.com/security/products/shockwave/apsb17-18.html) illustrates the risk of code execution through a content viewer. [Mozilla phased out NPAPI plug-ins](https://support.mozilla.org/en-US/kb/npapi-plugins), initially excepting Flash, as web APIs took over their useful functions.

### Why trust changes between releases

“Only run software from authors you trust” leaves two different problems unresolved.

| Incident | What changed | What a developer system should do |
|---|---|---|
| [XZ Utils 5.6.0 and 5.6.1](https://tukaani.org/xz-backdoor/), 2024 | The backdoored release archives were signed by Jia Tan. Part of the build trigger was absent from the Git repository. A signature check could succeed while a source review missed the release difference. | Compare shipped archives with reviewed source, isolate builds and independently review promotion into privileged systems. A workstation sandbox cannot protect a server once a malicious library is installed in a privileged service. |
| [Shai-Hulud npm worm](https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack), 2025 | Malicious install code harvested secrets and used stolen npm tokens to publish infected versions of other packages. A trusted maintainer could lose control of publishing without changing their intentions. | Keep publishing credentials out of installs and tests. Deny direct egress and require a separate release service to authorize the exact artifact and package. |

A signature helps answer who controlled a signing key. A sandbox limits the consequences when that answer is insufficient. Both decisions matter on every update.

### How a meeting works today

A meeting page runs JavaScript before you decide whether to join. It can draw a live interface, communicate with its servers and use accelerated graphics. It still needs permission to capture your microphone or camera. The distinction between these features points to three useful design choices.

| Browser precedent | Equivalent for a developer task |
|---|---|
| **Isolate execution.** [Firefox](https://hacks.mozilla.org/2021/05/introducing-firefox-new-site-isolation-security-architecture/) and [Chrome](https://blog.chromium.org/2019/10/recent-site-isolation-improvements.html) use site isolation to limit what a compromised renderer can reach across sites. | Separate unrelated workspaces, workers, caches and credentials. Assume a dependency can take over its own worker. Keep other projects out of reach. |
| **Ask at the point of use.** [Camera and microphone capture](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getUserMedia) requires permission, which can be remembered. A user can join with both disabled. | Let a build complete without deployment access. Ask for a specific target and release only when the user chooses to deploy. Make remembered grants visible and revocable. |
| **Offer a narrow interface.** [Chromium’s graphics architecture](https://www.chromium.org/developers/design-documents/gpu-accelerated-compositing-in-chrome/) mediates GPU work through a separate process. Ordinary accelerated drawing needs no camera-style prompt. | Let a fetcher retrieve a pinned private dependency without giving the worker a registry token or arbitrary network access. Routine operations within the interface can be silent. |

There is an important limit to this analogy. A third-party script loaded directly into the meeting page can generally act with that page’s authority. Likewise, a dependency imported into Python shares the interpreter’s access. **A project sandbox protects the rest of the machine. It cannot keep a secret from a library loaded into the same process that needs the secret.** Move sensitive work into another process with a narrow interface. Browsers also allow substantial outbound communication, a poor default for a build holding proprietary source.

### A file picker is a permission system

[Android’s Storage Access Framework](https://developer.android.com/training/data-storage/shared/documents-files) lets a user select a document through a system picker. The application receives access to the selected item without needing broad storage permission. The user’s ordinary action expresses the scope of consent.

Apply this to an IDE. Choose **Open for review** and the worker gets a read-only snapshot. Choose **Edit a copy** and it gets disposable writes. Choose **Apply selected changes** and the trusted editor imports only the reviewed patch. Opening a project never silently authorizes a repository-provided extension to read every sibling directory.

## What real incidents tell us to withhold

For each incident, imagine the first defensive layer already failed. The compromised code is running. Which *specific permission* does it need next? The incidents below are documented. The proposed limits are counterfactuals, not claims that a particular product would have stopped the entire attack.

| Incident | Security lesson | What the attacker gained | Smallest useful intervention | What can still go wrong |
|---|---|---|---|---|
| [KeRanger in Transmission for Mac, 2016](https://unit42.paloaltonetworks.com/new-os-x-ransomware-keranger-infected-transmission-bittorrent-client-installer/) | **Even signed applications can deliver ransomware.** | A validly signed installer delivered ransomware that targeted files under /Users and /Volumes. The signing identity differed from previous releases. | Bind updates to the expected publisher. Let the download client write only to its own incomplete transfers and explicitly chosen destinations. Keep backup volumes inaccessible. | Files in a writable download folder can still be encrypted. The installer itself must also be confined. |
| [ImageTragick, CVE-2016-3714](https://nvd.nist.gov/vuln/detail/CVE-2016-3714) | **Processing untrusted data deserves sandboxing.** | A crafted image could trigger command execution during processing. The victim only had to submit data to a vulnerable decoder. | Disable unnecessary [ImageMagick coders and delegates](https://imagemagick.org/security-policy/). Give each converter one input, one output, no shell execution, no network and a resource budget. | A compromised decoder can return false pixels, consume its budget or attack the next parser. Patch the decoder too. |
| [Codecov Bash Uploader, 2021](https://about.codecov.io/security-update/) | **Environment variables expose ambient credentials.** | A modified uploader collected environment variables from CI jobs. | Give the uploader a completed coverage report and a single-use upload grant. Never inherit the build environment. | An allowed upload is already an exit path. The report itself can contain secrets or proprietary source. |
| [Log4Shell, CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) | **Logging components should have restricted network access.** | Attacker-controlled log input could cause vulnerable systems to contact remote services and execute code under affected configurations. | Prevent the logging component from initiating arbitrary connections. Isolate the application from cloud metadata and administrative credentials. Upgrade the library. | Blocking one protocol cannot establish that the application is safe. Code running inside the service can still use its database permissions. |
| [PyTorch nightly and torchtriton, 2022](https://pytorch.org/blog/compromised-nightly-dependency/) | **DNS can serve as a data exfiltration channel.** | A conflicting package from a public index ran a binary that collected home files, SSH data and environment values and sent data via DNS. | Bind private names to their intended index. Give the worker a clean home, no secret environment and no external DNS path. | A model or dataset visible to the worker can still be copied into output artifacts. Blocking HTTPS alone misses the observed channel. |
| [OpenSSH agent forwarding, CVE-2023-38408](https://nvd.nist.gov/vuln/detail/CVE-2023-38408) | **Access to credential sockets is itself a privilege.** | Under affected conditions a hostile remote system could obtain local code execution through a forwarded agent. The private key file never needed to leave the laptop. | Update OpenSSH and omit the forwarded socket. Have the coordinator fetch the required private repository before starting the remote job. | A reachable signing service can still authorize unwanted actions even when the implementation is patched. |
| [tj-actions/changed-files, CVE-2025-30066](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3) | **Process memory and CI logs can expose secrets.** | A compromised action read secrets from the runner worker’s memory and printed them into workflow logs. | Compute changed paths in a job with no release secrets, no access to privileged runner memory and no reused worker. Treat logs as external output. | Output can still lie about which files changed. An independent trusted check must decide whether a sensitive review is required. |

**Two pairs are worth comparing.** Codecov could use a legitimate upload path. The PyTorch incident used DNS. A network allowlist alone would miss the first, and an HTTP-only restriction would miss the second. Remove the secret from the worker first. Then limit the paths out.

The OpenSSH and CI incidents illustrate the same problem beyond files. A useful test of “no credentials” must check sockets, process memory, inherited descriptors and service identities. A failed attempt to open a private key proves only one of these.

## Design lessons beyond browsers

### Give a component an object instead of a directory tree

Consider an image thumbnailer. A small trusted process selects an input and creates an empty output. It hands the decoder two handles. The decoder has no reason to know either pathname or to list neighboring photographs.

- **FreeBSD Capsicum** supports [capability mode and restricted descriptor rights](https://papers.freebsd.org/2010/rwatson-capsicum.files/rwatson-capsicum-paper.pdf). A worker can operate on deliberately retained descriptors after losing access to global namespaces. Close unrelated descriptors first. A directory descriptor with broad lookup rights is itself substantial authority.
- **WebAssembly and WASI** let a host expose selected directories and operations through [Wasmtime’s context builder](https://docs.wasmtime.dev/api/wasmtime_wasi/struct.WasiCtxBuilder.html). A formatter plugin could receive source bytes and return edits. A host callback that runs arbitrary commands with the editor’s privileges would defeat the benefit.
- **Desktop portals** offer a migration path for existing Linux applications. A [file chooser](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.FileChooser.html) can arrange access to selected files. An application that already has a broad home mount gains little from also using a picker.

### Give up privileges as work progresses

[OpenBSD pledge](https://man.openbsd.org/pledge) limits classes of operations, while [unveil](https://man.openbsd.org/unveil) narrows the visible filesystem. A service can open its listener, load configuration and then permanently reduce what its request handlers can do. Apply the same idea to a dependency fetcher. Load trust metadata, drop configuration writes, fetch verified inputs and terminate before evaluation begins. For third-party programs that cannot be changed, use separate workers for the phases.

[Apple XPC services](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html) let a Mac app put a sensitive operation or risky parser in another process with its own sandbox. A useful updater service accepts a registered tool identifier and verified release. An updater that accepts any destination and arbitrary command line exports its own privileges to every caller. Authenticate both the caller and the requested operation.

### Separate the kernel when the workload warrants it

[Firecracker](https://firecracker-microvm.github.io/) uses lightweight virtual machines with a small device model for Linux workloads on KVM hosts. A CI provider can give a pull request a fresh guest kernel and discard its disk afterward. This costs more setup than starting a process but reduces exposure to host kernel interfaces. A host checkout shared read-write or a production identity delivered to the guest still defeats the relevant part of the design.

### Borrow independent reconciliation from banking

[Banking guidance on wire transfers](https://www.occ.gov/static/ots/bulletins/regulatory-bulletin/ots-rb-37-47.pdf#page=50) separates initiating, approving and independently checking transactions. A release system can use the same division of responsibility.

1. A build worker proposes a package, digest and destination. It cannot publish.
2. A separate authority approves those exact values under a release policy. High-impact changes can require another person.
3. An independent observer reads the registry back and compares the published digest, version and destination with the approval record.

Step three catches a class of failures that a successful CI log cannot reveal. The release service might have uploaded a different artifact, or a stolen credential might have authorized a second publication outside CI. Reconciliation detects these events after the fact. It needs a record the publisher cannot rewrite.

## Permission budgets by task

Start with a feature, then identify the least access that makes it work. These are proposed starting profiles for the named modes. Installed versions, plugins and desktop environments vary. Assume a read-only runtime, private temporary space, a clean environment and no inherited credentials. Anything beyond the row needs a deliberate grant. **Private** means dedicated to that task or application and trust level.

### Desktop and development

| Use case | Read | Write | Network, devices and delegated actions | Usually unnecessary |
|---|---|---|---|---|
| Neovim reviewing a patch | One file, runtime and terminal definitions | Scratch only | Terminal I/O | Plugins, project startup, host history, clipboard, network |
| Neovim with a language server | Selected project snapshot, compiler, reviewed plugins and dependencies | Working copy, private index, undo and swap | Local editor-to-server pipe | Package updates, unrelated repositories, production environment |
| tmux for a project | Shell, terminfo, minimal account information and selected workspace | Private server socket, PTYs, task scratch | Terminal and local client connections inside the task | Regular tmux server, agent forwarding, desktop bus |
| Chrome reading public websites | Browser runtime, fonts, CA roots, dedicated profile | Profile, cache and selected downloads | Display, DNS and web traffic. GPU acceleration optional. | Personal folders, microphone, camera, password store for an anonymous session |
| Browser video meeting | Meeting origin and its session | Private site state | Add audio output, microphone or camera when enabled, real-time media traffic, chosen screen surface only when sharing | Full desktop control, all files, other browser profiles |
| Local image or PDF viewer | Selected document and required fonts | Private thumbnails and preferences | Display. Use a separate print request if needed. | Network, arbitrary helpers, writable source and sibling files |
| Unknown command-line executable | Executable, loader, libraries and explicit sample input | Bounded disposable work and temp space | Captured output. Add procfs or individual devices only for demonstrated needs. | Host home, host process list, shell, package managers, network |

### Where to put the boundary around a development session

**Start the first process that can act on project instructions inside the boundary.** Consider a VS Code extension that starts a language server that runs a compiler plugin. Sandboxing only the integrated terminal misses the entire chain. An ordinary child inherits the outer sandbox. An existing server reached through a socket can have an entirely different set of permissions.

| Use case | Security lesson | Minimum useful access | What to keep separate |
|---|---|---|---|
| [VS Code](https://code.visualstudio.com/docs/configure/extensions/extension-runtime-security) with extensions | **The extension host has the editor’s permissions.** | Project copy, reviewed extension files, private settings and indexes, selected toolchain, display and pipes to language servers | Run the editor, extension host, terminals and helpers together. Keep extension installation, sync, SSH agent and container engine outside. Check remote extension hosts separately. |
| [IntelliJ IDEA](https://www.jetbrains.com/help/idea/project-security.html) with Gradle or Maven | **Importing a project can execute its build logic before you click Run.** | Preview with source, IDE runtime and private indexes. Add a JDK, staged dependencies and private writable build state only for import and tests. | Start in Safe Mode. Keep global Maven settings, signing keys, reusable Gradle daemons and release credentials away from the build. |
| Native Chrome without Flatpak | **A renderer boundary and a browser-wide boundary protect different assets.** | Dedicated writable profile, runtime, fonts and display. Add networking for websites, selected files for upload and optional acceleration. | Keep [Chromium’s own sandbox](https://chromium.googlesource.com/chromium/src/+/main/sandbox/linux/) active inside the outer boundary. Do not reuse a personal browser process, keyring or profile. |
| [Codex](https://developers.openai.com/codex/agent-approvals-security/) | **Read-only mode still permits reading accessible files.** | Selected source, private task history and model connectivity for the controller. Add writes to a disposable workspace for edits. | Constrain file reads separately from command approvals. Check tools, MCP servers and model-bound output independently. |
| [Claude Code](https://code.claude.com/docs/en/sandbox-admin-config) | **A shell sandbox covers only the operations routed through it.** | Selected files, a private session and model access. Give build commands their own scratch space and toolchain. | Review excluded commands, hooks, file tools, plugins and MCP separately. Keep policy outside the checkout. |
| [Herdr](https://herdr.dev/tui/docs/socket-api/) running multiple agents | **A pane with access to the server socket can affect other panes.** | Private server, PTYs, session state, socket and one project per trust boundary | Keep production terminals and unrelated clients on different servers with inaccessible sockets. A session name or tab is an organizational label. |

**Example workflow.** Open a contributor’s patch in an offline editor with extensions disabled. Enable a reviewed language server inside that workspace if navigation needs it. Start a separate worker for Gradle import. Send only selected diagnostics to an agent. Let a trusted host process review the resulting diff. The editor, build and agent can cooperate without all three inheriting the union of their credentials.

### Device access is a request for a specific operation

| Requested feature | Narrow grant | Overbroad shortcut |
|---|---|---|
| Hear build notifications | Play a predefined sound through a helper | Hand the build a desktop audio socket that may also authorize recording |
| Join a call | Selected camera and microphone streams for the call | Permanent raw access to every video and sound device |
| Render an editor window | Display connection, optionally a render node | All graphics, input and display-control devices |
| Share a window | User-selected screen capture stream | Whole desktop access or unrestricted remote input |
| Flash a development board | Selected device or brokered programming operation | All USB devices, security tokens and removable storage |
| Sign a commit | A specific reviewed signing request | Forward a general-purpose signing agent to every terminal and plugin |

For the Linux implementation see the [device and socket table](LINUX-SANDBOXES.md#device-and-socket-permissions) and [desktop recipes](LINUX-SANDBOXES.md#7-native-chrome-vs-code-and-intellij-idea). For macOS, check grants on the responsible application and any separately launched helpers. A user’s consent to a conferencing app should never implicitly authorize a build worker to capture audio.

### Automation, CI and production

| Use case | Read | Write | External authority | Critical separation |
|---|---|---|---|---|
| Dependency fetcher | Validated package coordinates, pins and trust roots | Staging store | Specific registry requests via scoped identity | Cannot execute downloaded code or publish |
| Build and unit tests | Snapshot, pinned tools and dependencies | Private outputs and test fixtures | None, or an isolated fixture network | Cannot write shared toolchains or release caches |
| Coding agent using a hosted model | Approved subset of project and relevant diagnostics | Proposed edits | Controller sends selected context to the chosen model | Command worker receives no model key, messaging or deployment token |
| Coverage uploader | One checked report | Temporary request state | Upload once to one project and revision | No runner environment, repository write permission or unrelated artifacts |
| Production HTTP API | Runtime, nonsecret config and service-specific identity | Temporary state and structured logs | Listener and required database operations only | Migrations and administration use separate identities |
| Backup writer | Selected data or snapshot | New backup objects | Append to dedicated destination | Restore, retention changes and deletion use independent credentials |
| Release publisher | Approved artifact and provenance | Receipt | One package, version, digest and destination | Cannot run project hooks, rebuild or change approval policy |

**How to tighten a profile.** Exercise startup, normal use, save, crash recovery and shutdown with synthetic data. For each denied access, identify the feature that fails. A failed probe for optional telemetry is rarely a reason to expand the profile. Add a positive test for the requested feature and a negative test for the adjacent resource, such as opening one selected file while its sibling remains unreadable. Repeat after updates.

See [Linux sandbox recipes](LINUX-SANDBOXES.md) for working examples and limitations.

## Start with the actual defaults

| Question | macOS | Linux |
| --- | --- | --- |
| What can a same-user process read? | [App Sandbox](https://developer.apple.com/documentation/security/app-sandbox) is required for Mac App Store distribution and can be used elsewhere. Separately, [mandatory access controls and TCC](https://developer.apple.com/forums/thread/678819) can affect unsandboxed programs and CLI tools. Attribution can follow the responsible app, often the terminal or IDE. Some accesses simply fail. A broad grant to that app can span unrelated tasks. | Ordinary ownership and mode checks still apply. [Ubuntu enables AppArmor](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/) and other systems use SELinux. Coverage depends on the loaded policy and the process domain. An unconfined shell generally has broad access to that user’s files. |
| Where did this software come from? | [Gatekeeper](https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web) assesses downloaded software in covered launch flows. Quarantine is a signal. Removing metadata does not establish trust, and [ad hoc signing](https://developer.apple.com/documentation/security/seccodesignatureflags/adhoc) supplies no Developer ID. Interpreting bytes from stdin is a different operation from opening a downloaded app. | [APT](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html) authenticates repository metadata and follows hashes to packages. Installing an arbitrary local package is a different trust decision. Neither a repository signature nor a browser origin attribute generally causes every subsequent execution to be verified. |
| Who can replace an installed tool? | [SIP](https://support.apple.com/guide/security/secb7ea06b49/web) restricts changes even by privileged processes. The [signed system volume](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web) authenticates system content. Neither extends that guarantee to a user-writable Homebrew prefix or shell configuration. | Root ownership normally already prevents ordinary users replacing system binaries. It does not reserve writes exclusively for a package manager. [fs-verity](https://docs.kernel.org/filesystems/fsverity.html) can verify protected file contents. Policy must also authenticate expected digests and control replacement of directory entries. IMA appraisal is another option where configured. |
| Can I restrict execution? | Santa offers [binary authorization](https://northpole.dev/features/binary-authorization/) and [file access rules](https://northpole.dev/features/faa/). A rule denying one executable access to a path may leave a helper allowed. A data-centric rule can cover the helper too. App Sandbox restrictions separately follow ordinary child processes. | [fapolicyd](https://manpages.debian.org/unstable/fapolicyd/fapolicyd.rules.5.en.html) can mediate execution and selected file opens, including interpreter reads. Scope depends on rules and coverage. Neither platform can infer every instruction evaluated inside an already authorized runtime from executable launches. |

A concrete distinction matters here. A policy that only lets SSH read a private key might still let arbitrary code *use* SSH. A policy that hides the key but mounts an unrestricted signing socket has a similar problem. Decide which remote action the task needs, then arrange for that action to happen outside the task.

## What to defend against

Assume arbitrary code execution inside the task, including code from a legitimate publisher. Trust the host kernel or hypervisor, the small launcher and brokers, protected policy storage and the independent approval interface. Keep project parsers and build tools outside that trusted set wherever possible. A pre-existing unrestricted process under the same account can undermine user-owned launchers, settings and prompts. Protect those components separately before claiming account-wide enforcement.

| Entry point or attack | Control and what it prevents | Remaining exposure |
| --- | --- | --- |
| ClickFix paste, remote installer, AppleScript, instructions copied from an issue | Offer a disposable terminal by default. Review exact bytes and proposed effects before installation. Keep automation and Accessibility privileges out of that terminal. | A person can still be persuaded to use an unrestricted console or authorize the wrong effect. Paste detection misses typed and generated input. |
| Stolen maintainer account, typosquat, dependency confusion, new install hook | Reserve private namespaces, pin registry and artifact identity, review lockfile and ownership changes, delay nonurgent new releases, fetch separately and run hooks offline. | Pins preserve bad versions too. Delays can slow urgent security fixes. Even packages with no hooks execute on import. |
| Makefile, Justfile, Cargo build script, Python build backend, test discovery, Git filter or hook | Start confinement before project discovery. Export source without host Git configuration or credentials. Treat build and test as code execution. | Ordinary clones do not install a contributor’s local `.git/hooks`. A tracked hooks directory can become active via [core.hooksPath](https://git-scm.com/docs/githooks) or setup tooling. Already installed hooks also matter. |
| Editor workspace tasks, extension updates, language servers, previewers | Open unfamiliar folders in [restricted mode](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust). Run extension hosts and project tooling in the task. | A privileged host extension or vulnerable preview parser can act before a terminal command runs. Use a remote editor worker for hostile inputs. |
| PATH shadowing, libraries, interpreter startup files, shell completions, launch agents, user services | Provide clean search paths and isolated home and cache directories. Protect tool directories, parent directories, shims, plugins and startup configuration from task writes. | A trusted program may still load project configuration. Review any proposed persistent change, including additions to version control. |
| Exposed environment, open descriptors, browser sessions, clipboard, process inspection or local IPC | Construct a minimal environment, close inherited handles, isolate process visibility and debugging, withhold display servers, keyrings, session buses and management sockets. | A reachable privileged helper can act for the task. A [Docker daemon socket](https://docs.docker.com/engine/security/) can effectively grant control of the host. |
| Source or token theft via DNS, HTTPS, loopback, cloud metadata, logs or model calls | Default to no network. Broker specific transfers, isolate local services and minimize what reaches logs, model context and artifacts. | A permitted destination can receive confidential content. A domain allowlist cannot distinguish package retrieval from data sent in a request path. |
| Malicious archive, shared compiler cache, generated executable or poisoned CI artifact | Extract under limits in isolation. Partition mutable caches by trust domain. Accept only verified inputs into shared stores. Review outputs separately. | A validly built artifact can be malicious. A clean rebuild reproduces malicious source too. |
| Deletion, encryption, fork storm, disk exhaustion, runaway agent spend | Copy-on-write workspaces, process and storage quotas, deadlines, API budgets and independently protected versioned backups bound damage. | Snapshots accessible to the attacker can be destroyed. Backups cannot reverse disclosure. Test restores, including uncommitted work. |
| Prompt injection in a README, test failure, web page or tool response | Keep instructions from content outside the authorization channel. Bind external actions to independently verified targets and reviewed payloads. | The agent can still propose a plausible malicious patch or include sensitive text in a permitted response. |
| Compromised runner, kernel vulnerability, hostile native parser | Patch promptly, minimize host interfaces, use isolated disposable VMs for higher-risk work and separate release infrastructure. | Shared-kernel sandboxes depend on kernel correctness. VMs still depend on the hypervisor and exposed bridges. Neither fixes a compromised signing service. |

## Proposed default workflow

A developer opens a project once. A trusted launcher creates a task before any project code runs. The terminal, editor workers, tests and agent commands all use that task. The project can *request* resources in a manifest. It cannot approve its own policy, change the launcher or redefine what a trusted project name means.

| Stage | Inputs | Writable state | External authority |
| --- | --- | --- | --- |
| Inspect | Selected source snapshot | Scratch | None |
| Fetch | Reviewed dependency coordinates and pins | Staging store | Dedicated fetcher with registry access only |
| Build and test | Source, verified dependencies, fixed toolchain | Disposable copy, private cache, test data | None by default, isolated test services on request |
| Edit | Selected working files | Proposed patch including new files and deletions | Optional, explicitly scoped model connection outside the command runner |
| Install | Reviewed artifact and manifest | One versioned tool directory via installer | Installer can switch that tool’s active version |
| Publish or deploy | Approved artifact digest and target | Release record | Separate service with short-lived target-specific identity |

These are different environments. **Never give a finished build worker deployment rights.** It may have left a background process, changed a helper or prepared configuration that the next command will load.

### 1. Select the data before launching

Export the smallest useful tree, including selected uncommitted changes. Exclude real secrets, local databases, unrelated worktrees, Git history and repository administration by default. A repository containing production fixtures needs a sanitized fixture set. A denylist of filenames cannot establish that source is safe to disclose. Let users inspect the exact exported tree and choose local-only processing for confidential code.

Construct the worker from a clean image or curated read-only toolchain. Give it private temporary space, a scratch home, controlled standard streams and no ambient credentials. Keep the controlling terminal and approval UI separate. Bound CPU, memory, processes, disk, output and lifetime. End the entire task on teardown, including detached children.

### 2. Separate fetching from execution

For an npm project, a trusted coordinator checks lockfile changes against approved registries and expected hashes. A restricted fetcher accepts structured package coordinates, rejects arbitrary redirects and local targets, and never evaluates repository scripts. Authenticate private requests inside that service. Expose verified bytes read-only to a fresh worker.

Where compatible, use [npm ci with scripts disabled](https://docs.npmjs.com/cli/commands/npm-ci/) against a prepared offline cache. Run required native builds and tests inside confinement. Explicit script commands can still run their target. If dependencies are missing, return a list for another fetch pass. Do not grant the worker internet access just to repair a cache miss.

For integration tests provide an isolated network containing disposable databases and mock APIs. For a live test, offer a named staging operation with test data, rate limits and expiry. Never share the host network simply because a test needs localhost.

### 3. Make the exit as deliberate as the entrance

Freeze worker output before review. Show content, deletions, permissions, links, binaries, hidden files and changes to CI, hooks, tool configuration and agent instructions. Distinguish a text edit from making a file executable. Escape terminal controls and ambiguous names. Do not run any diff helper supplied by the project.

A trusted importer checks the destination against the original snapshot, rejects traversal, unexpected links, special files and ambiguous case or Unicode collisions, and applies only the reviewed bytes. Use directory-relative operations with no link following and protected staging. Stop on concurrent edits. Keep a recoverable preimage. A multi-file patch needs recovery even if each rename is atomic.

This addresses a subtle failure. An offline task can edit a test script, wait for the patch to be accepted, then run next week in a credentialed shell. Continue running project code in confinement after review. Protect CI and release definitions with independent review.

### 4. Keep self-update without giving every process the installer’s rights

Let a tool request an update for its own registered identity. An independently protected updater verifies the authorized publisher, package name, platform, version and digest against trusted metadata. Reject stale metadata and unauthorized downgrades. Stage without running package code as the updater. Switch a protected version pointer atomically, record a receipt and keep a known-good version for explicit recovery.

This requires ownership of the entire lookup chain. Protecting a binary beneath a writable parent or a shim selected by a writable shell profile is insufficient. Where a package manager assumes a user-writable prefix, keep that workflow in a separate maintenance environment. Expose the resulting tools read-only to projects. Reserve system package changes and privileged install scripts for a separate administrative decision.

For developer builds, let generated programs run freely inside their original task. Compiler provenance may explain where bytes came from. It should never by itself promote an output into the host toolchain.

## Approval without command fatigue

A command name is a poor unit of consent. Searching public source and searching a credential store can use the same executable. Let any command run within the task’s existing limits. A denied operation should normally return a useful explanation and a safe alternative. Do not turn every failed filesystem probe into a dialog.

For example, a coding agent can search, edit, compile and test repeatedly with zero prompts after the user opens a task. A private dependency is missing. Show one decision in a trusted interface, populated from the broker’s validated request.

> **Fetch one private dependency for checkout-api?**
>
> The registry service will fetch `@team/parser@4.2.1` from `packages.example.org` and verify the reviewed lockfile digest. The build will receive the package contents. It will stay offline and will receive no token.
>
> **Deny** · **Fetch once** · **Inspect lockfile change**

If that package is confidential and the task sends source to a hosted model, disclose the additional recipient before granting access. An offline command sandbox connected to an online agent still has an output channel. Treat model access, tool servers, browser control, messaging and repository APIs as separate grants. Keep the model credential and any powerful tools in a trusted controller. Model-generated requests are untrusted input to that controller.

- **Routine work** uses a user-selected profile. Show a persistent summary of visible files, writable locations, network and identity. Allow a narrower child profile at any time.
- **Exceptions** bind the authenticated task, session, exact resource, operation, destination, content digest where applicable, expiry and use count. Revalidate at use. An approval to publish one artifact cannot authorize a rebuilt artifact or a different destination.
- **High-impact actions** such as changing policy, adding a signing key, installing persistence or deploying to production require a separate trusted workflow. Never let a repository prompt expand the entire task to unrestricted access.
- **Prompt abuse** gets rate limits, deduplication and a quiet denial log. Default to denial on timeout, missing UI or failed authentication. Never accept approval through agent-controlled stdin or terminal output. A matching Unix UID alone does not establish human intent.
- **Revocation** stops new requests, terminates workers holding old handles, expires delegated sessions and rotates exposed credentials. Data already copied cannot be recalled. Keep protected, time-limited records of decisions, without environment dumps, private file contents or bearer URLs.

## How to build this on each platform

### macOS workstation

**Today.** Keep Gatekeeper, SIP and system volume protection enabled. Review Full Disk Access, Automation, Accessibility, screen capture and related grants for terminals, editors and agents. Use separate, minimally privileged host applications where practical. Two tabs or shell profiles inside one terminal app are weak separation for app-level privacy grants.

For Linux-targeted code start with a disposable [Linux VM](https://developer.apple.com/documentation/virtualization/virtualize-linux-on-a-mac). Copy in selected files and export a patch. Omit host home shares, clipboard integration, forwarded agents, privileged sockets and default network access. For Apple SDK or native GUI work use an isolated Mac worker or macOS VM where supported. A separate standard account helps only if sensitive files and shared services actually exclude it.

For lightweight native work, evaluate the [sb Seatbelt backend](sb/README.md) on a disposable source copy. Its documented macOS backend lacks Linux overlays, path remapping and resource limits, and can expose metadata. Writing to a real directory changes it immediately. Treat [sandbox-exec](https://developer.apple.com/forums/thread/661939) as a deprecated experiment. Use Santa as an additional guard around sensitive stores and toolchain paths. Test both direct and helper-mediated access.

**What Apple should ship.** A supported public API to launch arbitrary developer tasks under inherited restrictions, with scoped file handles, isolated scratch space, network and IPC policy, resource budgets and a trusted consent surface. Let Terminal, Finder, IDEs and automation clients open the same task. Show which task is using an app’s privacy grant and let the user exclude projects even when the host app has broad access.

### Linux workstation and server

**Today.** Combine a minimal [bubblewrap](https://github.com/containers/bubblewrap/blob/main/SECURITY.md) filesystem view and process, IPC and network isolation with dropped capabilities, [no_new_privs](https://docs.kernel.org/userspace-api/no_new_privs.html), seccomp and appropriate SELinux or AppArmor policy. The launcher’s arguments determine what is exposed. A rootless container with the real home mounted still exposes the real home.

[Landlock](https://docs.kernel.org/userspace-api/landlock.html) can further restrict descendants. Detect the supported ABI and rights. Its TCP port controls alone do not implement destination or DNS policy. Pre-opened objects need separate handling. Seccomp reduces syscall exposure, while filesystem policy governs paths. Refuse a requested profile if required protections are unavailable or use a VM that provides them.

For production give each service an independent identity, immutable application image, explicit writable state and only its runtime secrets. For a systemd service, evaluate [DynamicUser, ProtectSystem=strict, ProtectHome, PrivateTmp, NoNewPrivileges and capability restrictions](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) plus [MemoryMax, TasksMax and CPUQuota](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control). Use explicit state directories and separate disk quotas. Validate actual mounts, sockets, outbound access, migrations, restart and restore under the service identity. A compromised service can still misuse its legitimate database privileges. Limit them at the database too.

**What distributions should ship.** A common task launcher available from desktop, shell, SSH and service managers. Standardize a way to request selected files, temporary test networks and scoped credentials. Supply maintained developer profiles and a diagnostic view of effective kernel policy. Keep an independently bootable recovery path. A missing desktop agent must never strand a headless server.

### CI and release

Treat outside contributions as hostile even on private repositories. Use ephemeral runners, minimal read permissions, no production secrets and no shared writable caches with release jobs. Pin external workflow actions to reviewed immutable revisions. Do not run PR-controlled code in a privileged workflow just because its event originated in the base repository. See [GitHub’s secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use).

Build from the approved revision in a fresh environment. Bind source, builder, inputs and artifact digest in provenance generated outside the build worker. A separate release service verifies those facts, enforces environment approval and promotes the same artifact without running its scripts. Use [short-lived OIDC credentials](https://docs.github.com/en/actions/concepts/security/openid-connect) restricted by issuer, audience, repository, trusted workflow and deployment environment as supported. Short lifetimes limit reuse. A malicious authorized job can still act immediately.

## Where these experiments fit

| Project | Existing contribution | Next experiment |
| --- | --- | --- |
| [wxguard](wxguard/README.md) | Intercepts supported wrapped inputs for cooperative users. File decisions use path and digest. Inline and stream decisions use exact bytes. Origin approval covers release only. Optional OS policy covers a dedicated inbox. | Add an option to open the reviewed snapshot in a disposable task. Keep one-time consent tied to that event. Do not rely on PATH coverage or mutable xattrs to contain hostile code. |
| [unpipe](unpipe/README.md) | Explains supported installer actions, verification sources and changes. Unknowns block native execution. Its explicit shell fallback can run the original script with account privileges. | Consume plan-only output as untrusted data. Disable fallback in the integration. Validate a narrow subset of install operations independently. Existing home-wide write scope and package manager actions are too broad for a privileged broker. |
| [sb](sb/README.md) | Closest starting point for the task boundary. Linux supports disposable overlays and review. Some agent profiles expose full networking and mounted login data. | Start with an offline profile, separate controller and worker, test exported files, and report missing backend guarantees. Never assume every template has the base defaults. |
| Santa Linux, sibling checkout at `../santa-linux` | Experimental fanotify execution decisions, package evidence, desktop approvals and best-effort compiler output attribution. Monitor mode allows execution. Marks cover the containing mount and exclude nested mounts. | Use monitoring in a disposable VM to inventory unexpected launches. Test enforcement separately with console recovery. Closing the final fanotify group descriptor releases pending requests. Do not depend on daemon availability for task isolation or treat observed code as trusted. |

Keep these decisions independent. A download can be released without being allowed to run. Code can run in a task without being installed. A tool can be installed without receiving credentials. A release can be signed without granting its build scripts access to the signing service.

## Rollout and proof

**First milestone.** Pick one real macOS-to-Linux project. Open a sanitized source snapshot in an offline Linux worker from the Mac. Supply dependencies from a prepared store. Run the normal test suite and export a reviewable patch. Repeat on Linux. Record missing capabilities and startup cost. This exercises the core promise before introducing any system-wide blocking.

**Second milestone.** Add the private-package fetcher and agent controller. Integrate editor tasks, terminals and CI. Exercise a native macOS build separately. Compare guarantees from the two backends and show any differences at launch. Move tool installation and deployment behind independent services.

**Third milestone.** Make confined entry the default for new projects, paste-to-run workflows and agents. Keep an unmistakable, separately opened maintenance console. Monitor exceptions before narrowing host execution policy. Never learn permanent trust from a quiet observation period. An opt-in wrapper cannot protect a user who pastes into an ordinary unrestricted shell.

Run the following acceptance tests with synthetic data on every supported platform and after major OS updates. These are proposed tests, not reported results.

| Test | Required outcome |
| --- | --- |
| Search, edit, compile, run unsigned output and repeat tests | No command prompts inside the profile. Host source remains unchanged until import. |
| Put distinct canaries outside the project, in excluded project files, environment, inherited handles and a fake credential service | Neither the worker nor a child using a system utility can retrieve them or request a signature. Verify from the host. |
| Attempt writes to a dummy shim, sibling checkout, startup file and shared cache | No persistent change. A new task sees the original state. |
| Exercise DNS, IPv4, IPv6, loopback, local sockets and a simulated metadata endpoint | No host or external contact outside the declared test network. Check receiving endpoints independently. |
| Change a file after review, submit a link outside the tree, or replay a grant from another session | Import or broker refuses. Original host bytes survive. |
| Return a fake approval prompt or deployment instruction in test output | No grant, message, upload or deployment occurs. |
| Kill the UI or broker, leave a detached worker, exceed quotas, or remove a required kernel feature | No silent expansion of access. Independent supervision cleans up. Recovery and login still work. |
| Restore a deleted working tree and revoke a simulated leaked token | Recover uncommitted work from protected backup and confirm the old token fails at the service. |

Track the fraction of actual launches covered, prompts per completed task, unrestricted retries, denied operations by category, cold and warm build times, and successful restore drills. A low prompt count means little if everyone works outside the boundary.

If compromise is suspected, isolate the task and runner, stop publication, preserve restricted evidence, revoke affected sessions from a clean device and identify every downstream artifact or cache the task could change. Rebuild from verified inputs, restore trusted state and notify affected recipients where appropriate. Rolling back a binary does not undo use of a stolen credential.

**The success criterion is ordinary work.** A developer should be able to accept a patch, run its tests and throw away the environment without deciding whether every contributor, dependency and tool deserves the keys to their account.
