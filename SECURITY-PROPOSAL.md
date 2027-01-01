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

[Browser precedents](#what-browsers-can-teach-the-shell) · [Threats and gaps](#what-to-defend-against) · [Workflow](#proposed-default-workflow) · [Agent approvals](#approval-without-command-fatigue) · [Platform plans](#how-to-build-this-on-each-platform) · [Rollout and tests](#rollout-and-proof)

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
