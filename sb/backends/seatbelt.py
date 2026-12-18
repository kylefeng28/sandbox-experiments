"""Native macOS seatbelt backend: Policy IR -> SBPL profile for ``sandbox-exec``.

``/usr/bin/sandbox-exec -f PROFILE.sb env -i K=V... cmd...`` (DESIGN §2).
sandbox-exec is formally deprecated by Apple but still ships and is what
every macOS sandbox wrapper (including srt) uses underneath.

Profile layout (SBPL is *last matching rule wins*, which lines up with sb's
"deepest rule wins"):

1. ``(deny default)`` plus the fixed process/IPC/sysctl/mach allowances
   every dynamically linked macOS binary needs, and read-only access to the
   system paths needed to exec binaries (``/usr/lib``, ``/System``, ``/bin``,
   dyld cache, ``/dev`` nodes, a small ``/etc`` subset).
2. ``root = "permissive"`` additionally allows ``file-read*`` everywhere;
   ``root = "allowlist"`` allows only ``file-read-metadata`` (path
   traversal / ``stat``; file *contents* stay unreadable) plus what the rules
   list.
3. Path rules in shallow -> deep order (``effective_rules``): ``ro`` allows
   read and denies write (so ``ro`` beneath ``rw`` stays read-only), ``rw``
   allows both, ``deny`` denies read+write.  Directories use ``subpath``,
   existing non-directories ``literal``, globs (deny only) ``regex``.
   Both the rule path and its ``realpath`` are emitted: seatbelt matches the
   resolved path (``/tmp`` -> ``/private/tmp``).
4. Glob denies go last so they always win (like bwrap's glob masking).

Base profile (M7.4, :meth:`SeatbeltBackend._base_lines`), ported from the
agent-safehouse defaults; every grant carries a ``; why`` comment in the profile:

* fixed process/ipc/sysctl/mach allowances and read-only system paths
  (``_SYS_RO``: only the *subset* of ``/System`` and ``/Library`` that exec
  needs, not the whole trees; user-visible toolchain dirs such as
  ``/opt/homebrew`` come from templates, see ``base-macos``);
* **directory-listing literals**: ``(allow file-read* (literal DIR))`` for ``/``,
  ``/private{,/var,/etc}``, ``/etc``, ``/var``, ``/dev``, every ancestor of
  ``$HOME``, ``$HOME`` itself, ``~/.config``, ``~/.cache`` and every ancestor
  of the workspace.  ``literal`` lets ``readdir()`` list the directory entry
  itself but grants NO recursive read of its children, so tools (Claude Code
  readdirs every ancestor of its cwd at startup and blanks ``PATH`` when it
  cannot) can probe the directories while ``cat ~/anything`` still fails
  unless a rule names it.  ``~/.local`` and ``~/.local/share`` need no grant:
  ``stat`` (``file-read-metadata``) is global and is all that probing needs.
  Nothing here walks or hides ``$HOME`` (the reverted M7.3 approach).
* SBPL gotcha: for a given path, a rule naming a SPECIFIC operation
  (``file-read-metadata``, ``file-read-data``) beats a rule naming its wildcard
  parent (``file-read*``) regardless of order; only same-specificity rules fall
  back to "last match wins".  The listing grants and the global
  ``file-read-metadata`` allow therefore never collide with the ``file-read*``
  ro/rw/deny path rules.

App support (M7.5), all opt-in per policy: ``mach_register`` (Mach names the app
may register + look up; ``"p."`` is a prefix, anything else an exact name),
``unix_socket_bind`` (directories where unix sockets may be bound/connected,
Chromium's SingletonSocket) and ``seatbelt_features`` (``gpu``, ``macos-gui``,
``clipboard``, ``launch-services``, ``chromium``, ``keychain``: the Mach / IOKit /
preference grants a GUI app needs, ported from agent-safehouse, see ``_FEATURES``).

Every profile is persisted for debugging (:func:`profiles_dir`,
:func:`save_profile`): ``$XDG_DATA_HOME/sb/profiles/<label>-<time>-<hash>.sb``,
a ``latest.sb`` symlink, the newest ``KEEP_PROFILES`` kept.  ``sandbox-exec``
runs from that file.  Previews (``persist=False``) write nothing and only
report where the profile would be saved.

Fail closed: seatbelt has no mount namespace, so it can neither overlay nor
bind-mount.  A rule with ``src != path`` (bind remap) or any overlay mode
(``overlay`` / ``file-overlay`` / ``tmp-overlay`` / ``tmp-file-overlay``,
workspace included) cannot be expressed and raises :class:`BackendError`
(:func:`sb.explain.check_backend` reports the same error up front).  Use
``ro``/``rw`` rules, or a ``platform = "linux"`` rule plus a darwin fallback.

Temp handling: bwrap gives each run a private tmpfs ``/tmp``.  Seatbelt cannot
mount, so each run gets a private, rw temp directory exposed via ``$TMPDIR``
(and denied-by-default ``/tmp``); it is removed by :meth:`cleanup`.

Lifetime: :meth:`build_command` saves the profile (private 0600 file, kept after
the run on purpose) and creates the temp dir; the caller must call
:meth:`cleanup` (or use the backend as a context manager) after the command
finished: that removes the temp dirs, not the saved profile.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Mapping, Optional, Sequence

from sb import envscrub, resolve
from sb.backends.base import Backend, BackendError, LaunchContext
from sb.explain import _seatbelt_overlay_msg, check_backend
from sb.policy import OVERLAY_MODES, Policy, effective_rules

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_GLOB = set("*?[")

# Read-only system paths needed to exec/link ordinary binaries (always
# granted, like bwrap's /usr,/bin,... for an allowlist root).
# (path, why) pairs: the why is copied into the profile as a comment (M7.4).
# Only the subset of /System and /Library that exec needs, not whole trees:
# toolchain dirs (/opt/homebrew, /usr/local, CommandLineTools) are template
# business (``base-macos``).
_SYS_RO = (
    ("/usr/lib", "dyld, libSystem and every dylib a dynamically linked binary maps"),
    ("/usr/bin", "system tools and the xcode-select shims (git, clang, python3...)"),
    ("/usr/sbin", "system admin tools some scripts call (ifconfig, sysctl...)"),
    ("/usr/libexec", "helper executables (path_helper, git's xcrun shims)"),
    ("/usr/share", "terminfo, locale, zoneinfo, magic: read by libc and curses programs"),
    ("/bin", "POSIX userland (sh, ls, cat...)"),
    ("/sbin", "system utilities"),
    ("/System/Library", "frameworks and resources every macOS process loads"),
    ("/System/Volumes/Preboot", "dyld shared cache / OS cryptex resolve through Preboot symlinks"),
    ("/System/Cryptexes", "cryptex-backed OS parts (dyld cache, Safari/WebKit frameworks)"),
    ("/Library/Apple", "Apple private frameworks touched by Node/JVM/native toolchains"),
    ("/Library/Frameworks", "global framework lookup path for language runtimes"),
    ("/Library/Preferences/Logging", "the logging stack reads prefs during process init"),
    ("/Library/Preferences/.GlobalPreferences.plist", "locale / defaults queried by runtimes"),
    ("/Library/Preferences/com.apple.networkd.plist", "DNS/network bootstrap reads networkd config"),
    ("/private/var/db/dyld", "dyld shared cache metadata"),
    ("/private/var/db/timezone", "timezone database (date/time formatting)"),
    ("/private/var/db/icu", "ICU data used by CoreFoundation"),
    ("/private/var/select/sh", "/bin/sh selector read by the shell launcher"),
    ("/private/var/select/developer_dir", "xcode-select developer dir pointer read by /usr/bin shims"),
    ("/private/var/db/xcode_select_link", "xcode-select link lookup used by toolchain discovery"),
    ("/private/etc/ssl", "TLS CA bundles used by HTTP clients"),
    ("/private/etc/ca-certificates", "TLS CA bundles (alternate location)"),
    ("/private/etc/localtime", "local timezone symlink"),
    ("/private/etc/passwd", "user lookup"),
    ("/private/etc/group", "group lookup"),
    ("/private/etc/nsswitch.conf", "name service switch config"),
    ("/private/etc/hosts", "host overrides consulted by the resolver"),
    ("/private/etc/protocols", "protocol metadata used by libc"),
    ("/private/etc/services", "service name to port mappings used by libc"),
    ("/private/etc/shells", "valid shell list read by shells / auth tools"),
    ("/private/etc/terminfo", "terminal database"),
    ("/private/etc/zshenv", "system zsh startup files (read by every zsh)"),
    ("/private/etc/profile", "system sh/bash startup file"),
    ("/private/etc/bashrc", "system bash startup file"),
    ("/private/etc/paths", "path_helper input for PATH"),
    ("/private/etc/paths.d", "path_helper input for PATH"),
    ("/private/etc/zprofile", "system zsh startup file"),
    ("/private/etc/zshrc", "system zsh startup file"),
)
_NET_RO = ("/private/etc/resolv.conf",)
# Directories whose entries may be LISTED (``literal``: readdir of the dir
# itself, no recursive read of what is in it).  (path, why).  Ancestors of
# $HOME and of the workspace are added at profile time.
_LIST_DIRS = (
    ("/", "dyld and every path walk read the root directory itself"),
    ("/private", "symlink traversal through the /private namespace"),
    ("/private/var", "symlink traversal to /var-backed paths"),
    ("/private/etc", "directory traversal for /etc path resolution"),
    ("/etc", "tools hard-coding /etc (symlink into /private/etc)"),
    ("/var", "tools hard-coding /var (symlink into /private/var)"),
    ("/dev", "shells enumerate /dev during initialization"),
)
# Directories under $HOME that tools probe for XDG discovery (listing only).
_HOME_LIST = (
    (".config", "XDG config root: tools (git, gh, mise...) list it for discovery"),
    (".cache", "XDG cache root: tools probe it for their cache dirs"),
)
# Device nodes (read+write); everything else under /dev stays denied.
_DEV_RW = ("/dev/null", "/dev/zero", "/dev/dtracehelper", "/dev/tty", "/dev/ptmx")
_DEV_RO = (("/dev/random", "blocking entropy source used by security-sensitive tools"),
           ("/dev/urandom", "entropy for crypto / token generation"),
           ("/dev/fd", "process substitution and /dev/fd/N access"),
           ("/dev/autofs_nowait", "automount readiness probe done by most CLI processes at startup"))
_DEV_RW_RE = (r"^/dev/tty[a-z0-9]*$", r"^/dev/pty[a-z0-9]*$", r"^/dev/fd/[0-9]+$")
# Mach services dynamically linked binaries talk to (logging, user/group
# lookup, prefs, notifications, trust evaluation).
_MACH = ("com.apple.system.opendirectoryd.libinfo", "com.apple.logd",
         "com.apple.system.notification_center", "com.apple.cfprefsd.daemon",
         "com.apple.cfprefsd.agent", "com.apple.system.logger",
         "com.apple.diagnosticd", "com.apple.coreservices.launchservicesd",
         "com.apple.trustd", "com.apple.trustd.agent", "com.apple.SecurityServer",
         "com.apple.FSEvents", "com.apple.lsd.mapdb", "com.apple.analyticsd",
         "com.apple.bsd.dirhelper", "com.apple.CoreServices.coreservicesd",
         "com.apple.analyticsd.messagetracer", "com.apple.DiskArbitration.diskarbitrationd")
_MACH_NET = ("com.apple.dnssd.service", "com.apple.SystemConfiguration.configd",
             "com.apple.SystemConfiguration.DNSConfiguration",
             "com.apple.networkd", "com.apple.nsurlsessiond",
             "com.apple.symptomsd", "com.apple.nehelper", "com.apple.mDNSResponder")

# Keychain support (granted only when a rule opens ~/Library/Keychains, e.g. the
# ``keychain`` template; see keychain-access.md).  Mach services the Security
# framework talks to, the MDS database, and the change-notification shm segment.
_KEYCHAIN_MACH = ("com.apple.SecurityServer", "com.apple.security.agent",
                  "com.apple.securityd.xpc", "com.apple.securityd",
                  "com.apple.security.authhost", "com.apple.secd",
                  "com.apple.system.opendirectoryd.membership",   # group membership for ACL checks
                  "com.apple.trustd", "com.apple.ocspd", "com.apple.xpcd")
_KEYCHAIN_RO = ("/private/var/db/mds", "/private/var/protected/trustd")

# ``seatbelt_features`` (M7.5): opt-in grants a GUI app needs, ported from
# agent-safehouse's profiles (gpu / macos-gui / clipboard / launch-services /
# chromium-*).  Each feature is a tuple of (kind, value, why); the why is
# copied into the profile as a comment.  Kinds:
#   mach          exact Mach service the app may look up
#   mach-prefix   Mach name prefix the app may look up
#   mach-reg      exact Mach name the app may register AND look up
#   mach-reg-prefix  Mach name prefix the app may register AND look up
#   mach-local    per-process (local) Mach port the app may register
#   iokit         IOKit user-client class the app may open
#   home-read     $HOME-relative file readable (literal)
#   home-read-sub $HOME-relative tree readable (subpath)
#   home-rw-sub   $HOME-relative tree readable + writable (subpath)
#   home-meta     $HOME-relative path whose metadata (stat) is readable
#   read          absolute path readable (literal)
#   meta          absolute path whose metadata is readable (literal)
#   pref          preference domain readable (user-preference-read)
#   fsctl         HFS fsctl command (_IO "h" N) the app may issue
#   extension     sandbox extension class the app may issue (file-issue-extension)
_FEATURE_REQUIRES = {"macos-gui": ("clipboard",), "chromium": ("gpu", "macos-gui")}
_FEATURES = {
    "gpu": (
        ("mach", "com.apple.MTLCompilerService", "Metal shader compilation service (GPU process)"),
        ("mach", "com.apple.SafariPlatformSupport.Helper", "WebKit/Chromium platform support helper"),
        ("iokit", "IOSurfaceRootUserClient", "IOSurface: shared GPU surface buffers"),
        ("iokit", "AGXDeviceUserClient", "Apple GPU (AGX) device client: GPU process startup, Metal"),
        ("iokit", "AppleParavirtDeviceUserClient", "paravirtualized GPU inside a macOS VM (CI runners)"),
        ("meta", "/private/var/db/.AppleSetupDone", "GPU helpers probe whether setup finished"),
    ),
    "clipboard": (
        ("mach", "com.apple.pasteboard.1", "pasteboard service: copy / paste"),
        ("mach", "com.apple.lsd.mapdb", "Launch Services type lookups used by the pasteboard"),
        ("mach", "com.apple.lsd.modifydb", "Launch Services writeable db (needed even for read-only use)"),
    ),
    "macos-gui": (
        # fonts / rendering / window management
        ("mach", "com.apple.fonts", "font service"),
        ("mach", "com.apple.FontObjectsServer", "font object server"),
        ("mach", "com.apple.CARenderServer", "Core Animation render server: every window draws through it"),
        ("mach", "com.apple.windowserver.active", "WindowServer: create windows, receive events"),
        ("mach", "com.apple.windowmanager.server", "window manager (Stage Manager, tiling)"),
        ("mach", "com.apple.window_proxies", "window proxy icons"),
        ("mach", "com.apple.dock.server", "Dock: bouncing icon, minimize, app switching"),
        ("mach", "com.apple.dock.fullscreen", "full-screen transitions"),
        # TCC / security
        ("mach", "com.apple.tccd", "TCC: permission checks (camera/mic/files prompts)"),
        ("mach", "com.apple.tccd.system", "system-wide TCC daemon"),
        ("mach", "com.apple.universalaccessAuthWarn", "accessibility authorization warning"),
        # Launch Services / Core Services / icons
        ("mach", "com.apple.lsd.mapdb", "Launch Services type to app database"),
        ("mach", "com.apple.lsd.modifydb", "Launch Services writeable database"),
        ("mach", "com.apple.lsd.advertisingidentifiers", "Launch Services probe at AppKit startup"),
        ("mach", "com.apple.iconservices", "icon resolution"),
        ("mach", "com.apple.coreservices.appleevents", "Apple Events IPC (AppKit registers for it)"),
        ("mach", "com.apple.coreservices.sharedfilelistd.xpc", "recent items / sidebar file lists"),
        ("mach", "com.apple.coreservices.quarantine-resolver", "Gatekeeper quarantine checks on downloaded files"),
        # HI services / input / accessibility
        ("mach", "com.apple.hiservices-xpcservice", "HIServices (accessibility, cursor)"),
        ("mach", "com.apple.iohideventsystem", "HID event system: keyboard and mouse input"),
        ("mach", "com.apple.tsm.uiserver", "text services manager UI (input methods)"),
        ("mach", "com.apple.touchbarserver.mig", "Touch Bar server probe"),
        ("mach", "com.apple.accessibility.voices", "accessibility voices"),
        ("mach", "com.apple.backboard.hid-services.xpc", "HID services (BackBoard)"),
        ("mach", "com.apple.backboard.BKSEndpointProviderService", "BackBoard endpoint provider"),
        ("mach", "com.apple.TextInputUI.xpc.CursorUIViewService", "text cursor UI service"),
        ("mach", "com.apple.inputmethodkit.launchagent", "input method kit agent"),
        ("mach", "com.apple.inputmethodkit.launcher", "input method kit launcher"),
        ("mach", "com.apple.inputmethodkit.getxpcendpoint", "input method kit endpoint lookup"),
        # AppKit / UI framework services
        ("mach", "com.apple.ViewBridgeAuxiliary", "ViewBridge: out-of-process remote views (panels, pickers)"),
        ("mach", "com.apple.appkit.restoration_storage", "AppKit window state restoration"),
        ("mach", "com.apple.appkit.xpc.openAndSavePanelService", "Open/Save panels (file chooser, downloads)"),
        ("mach", "com.apple.backgroundtaskmanagementagent", "background task management probe"),
        ("mach", "com.apple.pbs.fetch_services", "Services menu (pbs)"),
        ("mach", "com.apple.powerlog.plxpclogger.xpc", "power logging client"),
        ("mach", "com.apple.FileCoordination", "NSFileCoordinator (document access)"),
        ("mach", "com.apple.security.syspolicy", "Gatekeeper / syspolicy queries"),
        ("mach", "com.apple.security.syspolicy.exec", "syspolicy exec assessment"),
        ("mach", "com.apple.uiintelligencesupport.agent", "UI intelligence support probe"),
        ("mach", "com.apple.controlcenter.statusitems", "menu bar status items"),
        ("mach", "com.apple.sidecar-relay", "Sidecar / AirPlay display menu probing in AppKit"),
        ("mach", "com.apple.storekitagent", "StoreKit agent probe"),
        ("mach", "com.apple.scopedbookmarksagent.xpc", "security-scoped bookmarks"),
        # XPC / directory / system services
        ("mach", "com.apple.xpc.smd", "XPC service management"),
        ("mach", "com.apple.bsd.dirhelper", "per-user temp / cache dir helper"),
        ("mach", "com.apple.system.opendirectoryd.membership", "group membership checks"),
        ("mach", "com.apple.logd.events", "unified logging event stream"),
        ("mach", "com.apple.usymptomsd", "network symptoms (Wi-Fi quality) reporting"),
        ("mach", "com.apple.spotlight.IndexAgent", "Spotlight index agent probe"),
        ("mach", "com.apple.CoreLocation.agent", "location services agent (CoreLocation init)"),
        ("mach", "com.apple.locationd.desktop.registration", "locationd client registration"),
        ("mach", "com.apple.usernotifications.listener", "user notifications (web notifications)"),
        ("mach", "com.apple.audio.SystemSoundServer-OSX", "system sounds"),
        ("mach", "com.apple.audio.audiohald", "CoreAudio HAL: audio playback"),
        ("mach", "com.apple.PowerManagement.control", "power assertions (keep the display awake during video)"),
        ("mach", "com.apple.cmio.registerassistantservice.system-extensions", "CoreMediaIO device registration probe"),
        ("mach", "mul-xpc (Apple)_OpenStep", "spell checking"),
        ("mach", "com.apple.naturallanguaged", "natural language / spelling services"),
        ("mach", "com.apple.inputanalyticsd", "input analytics client"),
        ("mach", "com.apple.backupd.sandbox.xpc", "backupd sandbox helper probe"),
        ("mach", "com.apple.AppSSO.service-xpc", "Apple SSO extension probe"),
        ("mach", "com.apple.siri.VoiceShortcuts.xpc", "Siri shortcuts probe"),
        ("mach", "com.apple.proactive.app-client.donation", "Siri suggestions donation probe"),
        ("mach-prefix", "com.apple.distributed_notifications@", "distributed notifications (per-user suffix varies)"),
        ("mach-local", "com.apple.axserver", "accessibility server port (per process)"),
        ("mach-local", "com.apple.tsm.portname", "text services manager port (per process)"),
        ("mach-local", "com.apple.coredrag", "drag and drop port (per process)"),
        ("iokit", "RootDomainUserClient", "power management (sleep assertions while playing video)"),
        ("iokit", "IOHIDParamUserClient", "HID parameters (keyboard repeat, pointer speed)"),
        ("iokit", "AppleNVMeEANUC", "storage probe made by AppKit file panels"),
        ("fsctl", "47", "HFSIOC_SET_HOTFILE_STATE is probed during desktop file flows"),
        ("pref", "com.apple.hitoolbox", "HIToolbox preferences"),
        ("read", "/private/etc", "AppKit lists /etc during startup"),
        ("read", "/private/var/db/eligibilityd/eligibility.plist", "feature eligibility flags"),
        ("read", "/private/var/db/nsurlstoraged/dafsaData.bin", "public-suffix data used by URL loading"),
        ("read", "/Library/Preferences/com.apple.HIToolbox.plist", "system HIToolbox preferences"),
        ("meta", "/private/var/db", "directory probe during AppKit startup"),
        ("meta", "/Volumes", "mounted volumes listing for file panels"),
        ("home-read", "Library/Preferences/com.apple.universalaccess.plist", "accessibility prefs"),
        ("home-read", "Library/Preferences/com.apple.Accessibility.plist", "accessibility prefs"),
        ("home-read", "Library/Preferences/com.apple.CoreGraphics.plist", "CoreGraphics prefs"),
        ("home-read", "Library/Preferences/com.apple.symbolichotkeys.plist", "system keyboard shortcuts"),
        ("home-read", "Library/Preferences/com.apple.ServicesMenu.Services.plist", "Services menu prefs"),
        ("home-read", "Library/Preferences/com.apple.speech.recognition.AppleSpeechRecognition.prefs.plist", "speech prefs"),
        ("home-read", "Library/Preferences/com.apple.SpeakSelection.plist", "speak-selection prefs"),
        ("home-read", "Library/Preferences/com.apple.assistant.support.plist", "Siri prefs"),
        ("home-read", "Library/Preferences/com.apple.assistant.backedup.plist", "Siri prefs"),
        ("home-read", "Library/Preferences/pbs.plist", "pasteboard server (Services) prefs"),
        ("home-read", "Library/Preferences/com.apple.HIToolbox.plist", "keyboard layout / input source prefs"),
        ("home-read-sub", "Library/Preferences/com.apple.LaunchServices", "default-app overrides"),
        ("home-read-sub", "Library/Application Support/CrashReporter", "crash reporter state probed at startup"),
        ("home-read-sub", "Library/Spelling", "user spelling dictionaries"),
        ("home-read", "Library/Keyboard Layouts", "custom keyboard layouts"),
        ("home-read", "Library/Input Methods", "installed input methods"),
        ("home-rw-sub", "Library/Accessibility", "accessibility state the toolkit writes"),
        ("home-meta", "Desktop", "file panels stat the standard folders"),
        ("home-meta", "Documents", "file panels stat the standard folders"),
        ("home-meta", "Downloads", "file panels stat the standard folders"),
        ("home-meta", "Library", "AppKit probes ~/Library"),
        ("home-meta", "Library/Application Support", "AppKit probes ~/Library/Application Support"),
        ("home-meta", "Library/Caches", "AppKit probes ~/Library/Caches"),
        ("home-meta", "Library/Logs", "AppKit probes ~/Library/Logs"),
        ("home-meta", "Library/Containers", "AppKit probes sandbox containers"),
        ("home-meta", "Library/CloudStorage", "file panels probe cloud storage roots"),
        ("home-meta", "Library/Spelling", "spell checker probe"),
        ("home-meta", ".Trash", "file panels probe the Trash"),
    ),
    "chromium": (
        ("mach-reg-prefix", "org.chromium.crashpad.child_port_handshake.", "Crashpad: child process handshake with the crash handler"),
        ("mach-reg-prefix", "org.chromium.Chromium.MachPortRendezvousServer.", "Chromium child processes get their Mach ports from the browser"),
        ("mach", "com.apple.system.opendirectoryd.api", "user/group lookups (Chromium)"),
        ("mach", "com.apple.ctkd.token-client", "CryptoTokenKit: smart card / token probe"),
        ("read", "/Applications", "full browser launches resolve their bundle via /Applications"),
        ("read", "/System", "bundle/framework resolution aliases"),
        ("read", "/System/Volumes", "bundle/framework resolution aliases (firmlinks)"),
        ("read", "/System/Volumes/Data", "bundle/framework resolution aliases (firmlinks)"),
        ("read", "/Library", "headed Chromium probes the Library root during desktop bootstrap"),
    ),
    "launch-services": (
        # WARNING: apps started through Launch Services run OUTSIDE this sandbox
        ("mach", "com.apple.lsd.mapdb", "type to app mapping database (`open`, link handlers)"),
        ("mach", "com.apple.lsd.modifydb", "writeable mapping db (needed even by read-only `open`)"),
        ("mach", "com.apple.coreservices.quarantine-resolver", "Gatekeeper quarantine check before launching an app"),
        ("extension", "com.apple.app-sandbox.read", "hand read access for a path to the app that `open` starts"),
        ("extension", "com.apple.app-sandbox.read-write", "hand read-write access for a path to the app that `open` starts"),
        ("lsopen", "", "the Launch Services open action itself (ESCAPES the sandbox: opened apps run unsandboxed)"),
    ),
}

# Persisted profiles (M7.4): the newest KEEP_PROFILES files are kept.
KEEP_PROFILES = 20


def profiles_dir() -> Path:
    """Where generated profiles are saved: ``$XDG_DATA_HOME/sb/profiles``
    (default ``~/.local/share/sb/profiles``)."""
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(base) / "sb" / "profiles"


def _label(s: str) -> str:
    """Filename-safe, readable form of a template/instance name."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", s or "").strip("-.")
    return s[:48] or "profile"


def profile_path(label: str, text: str, directory: Optional[Path] = None,
                 now: Optional[float] = None) -> Path:
    """The path :func:`save_profile` would use (nothing is created):
    ``<label>-<YYYYmmdd-HHMMSS>-<sha256[:8] of the text>.sb``."""
    d = Path(directory) if directory else profiles_dir()
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    return d / f"{_label(label)}-{stamp}-{hashlib.sha256(text.encode()).hexdigest()[:8]}.sb"


def save_profile(label: str, text: str, directory: Optional[Path] = None,
                 keep: int = KEEP_PROFILES) -> Path:
    """Write ``text`` as a private (0600) file in the profiles dir (0700),
    repoint ``latest.sb`` at it and prune all but the newest ``keep`` profiles."""
    d = Path(directory) if directory else profiles_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = profile_path(label, text, d)
    n = 0
    while True:   # same second + same text (two quick runs): add a counter
        cand = path if n == 0 else path.with_name(f"{path.stem}-{n}.sb")
        try:
            fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            n += 1
    with os.fdopen(fd, "w") as f:
        f.write(text)
    latest = d / "latest.sb"
    tmp = d / f".latest.{os.getpid()}.tmp"
    try:
        if tmp.is_symlink() or tmp.exists():
            tmp.unlink()
        tmp.symlink_to(cand.name)
        os.replace(tmp, latest)   # atomic: latest.sb never dangles
    except OSError:
        pass
    prune_profiles(d, keep)
    return cand


def prune_profiles(directory: Path, keep: int = KEEP_PROFILES) -> list:
    """Delete all but the ``keep`` newest ``*.sb`` regular files (``latest.sb``
    is a symlink and never counts); returns the removed paths."""
    files = []
    for e in Path(directory).glob("*.sb"):
        try:
            if e.is_symlink() or not e.is_file():
                continue
            files.append((e.stat().st_mtime_ns, e.name, e))
        except OSError:
            continue
    files.sort(reverse=True)
    gone = []
    for _m, _n, e in files[max(keep, 1):]:
        try:
            e.unlink()
            gone.append(e)
        except OSError:
            pass
    return gone


def _is_glob(p: str) -> bool:
    return any(c in p for c in _GLOB)


def _q(s: str) -> str:
    """SBPL string literal."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def glob_to_regex(pat: str) -> str:
    """fnmatch-style glob -> anchored regex (``*`` stays inside one path
    component, ``**`` crosses ``/``)."""
    out, i = ["^"], 0
    while i < len(pat):
        c = pat[i]
        if c == "*":
            if pat[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pat.find("]", i + 2)
            if j == -1:
                out.append(r"\[")
            else:
                body = pat[i + 1:j]
                if body[:1] == "!":
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    # a match also covers everything beneath it
    out.append("(/.*)?$")
    return "".join(out)


class SeatbeltBackend(Backend):
    name = "seatbelt"

    def __init__(self, sandbox_exec: str = SANDBOX_EXEC, *, create_tmp: bool = True,
                 warn=None, persist: bool = True, profile_dir=None,
                 profile_label: str = ""):
        self.sandbox_exec = sandbox_exec
        # create_tmp=False (previews): use a placeholder temp dir, create nothing
        self.create_tmp = create_tmp
        # persist=False (previews): the profile text is built but never written;
        # last_profile_path then only says where it WOULD be saved (M7.4)
        self.persist = persist
        self.profile_dir = Path(profile_dir) if profile_dir else None
        self.profile_label = profile_label   # file name stem; default: the policy name
        self.last_profile_text: Optional[str] = None
        self.last_profile_saved = False
        self._warn = warn or (lambda m: print(f"sb: warning: {m}", file=sys.stderr))
        self.profile_files: list = []
        self.tmp_dirs: list = []
        self.last_profile_path: Optional[str] = None

    # ------------------------------------------------------------ lifetime
    def cleanup(self) -> None:
        """Remove every private temp dir created by :meth:`build_command`.  The
        saved profile (``last_profile_path``) is kept on purpose, for debugging."""
        while self.tmp_dirs:
            d = self.tmp_dirs.pop()
            shutil.rmtree(d, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cleanup()

    # ------------------------------------------------------------ checks
    def _preflight(self, policy: Policy, ctx: LaunchContext, seccomp_fd) -> None:
        errors: list = []
        for i in check_backend(policy, "seatbelt"):
            if i.severity == "error":
                errors.append(i.message)
            elif i.code != "seccomp":   # seccomp is bwrap-only; a warning here is just noise
                self._warn(i.message)
        if seccomp_fd is not None:
            errors.append("seatbelt cannot load sb's seccomp filter (seccomp_fd was given)")
        if errors:
            raise BackendError("seatbelt backend cannot honor this policy:\n  - "
                               + "\n  - ".join(errors))

    # ------------------------------------------------------------ mapping
    @staticmethod
    def _filters(path: str, glob: bool = False) -> list:
        """SBPL path filters matching ``path`` and its resolved real path."""
        if glob:
            return [f"(regex #{_q(glob_to_regex(path))})"]
        cands = [path]
        real = os.path.realpath(path)
        if real != path:
            cands.append(real)
        out = []
        for p in cands:
            if os.path.lexists(p) and not os.path.isdir(p):
                out.append(f"(literal {_q(p)})")
            else:   # directory, or absent now (may appear later): cover the subtree
                out.append(f"(subpath {_q(p)})")
        return out

    @staticmethod
    def _ancestors(path: str, include_self: bool = False) -> list:
        """``/a/b/c`` -> ``["/", "/a", "/a/b"]`` (+ ``"/a/b/c"``), for the path as
        written and for its realpath (seatbelt matches the resolved path)."""
        out = []
        for p in dict.fromkeys([path.rstrip("/") or "/", os.path.realpath(path)]):
            parts = [c for c in p.split("/") if c]
            n = len(parts) + (1 if include_self else 0)
            out += ["/" + "/".join(parts[:i]) for i in range(n)]
        return list(dict.fromkeys(out))

    def _listing_lines(self, home: str, extra: Sequence[str]) -> list:
        """Directory-listing grants (see the module docstring): ``literal``
        file-read* on the directory entries only, never on their children."""
        L = ["; directory listings (readdir) on the entries themselves: `literal` grants",
             "; NO recursive read, so children stay unreadable unless a rule names them",
             "(allow file-read*"]
        seen: set = set()

        def add(path, why):
            if path not in seen:
                seen.add(path)
                L.append(f"    (literal {_q(path)})   ; {why}")
        for d, why in _LIST_DIRS:
            add(d, why)
        for a in self._ancestors(home, include_self=True):
            add(a, "ancestor of $HOME" if a != home else "$HOME itself: `ls ~` lists names (not contents)")
        for sub, why in _HOME_LIST:
            for h in dict.fromkeys([home, os.path.realpath(home)]):
                add(os.path.join(h, sub), why)
        for e in extra:
            for a in self._ancestors(e):
                add(a, f"ancestor of {e} (tools readdir every ancestor of their cwd at startup)")
        L.append(")")
        L.append("")
        return L

    @staticmethod
    def _wants_keychain(policy: Policy, home: str) -> bool:
        """Does a non-deny rule open ``~/Library/Keychains`` (or the file inside)?"""
        kc = [h.rstrip("/") + "/Library/Keychains" for h in dict.fromkeys([home, os.path.realpath(home)])]
        for r in effective_rules(policy):
            if r.mode == "deny" or _is_glob(r.path) or r.path.startswith("@"):
                continue
            if any(r.path == k or r.path.startswith(k + "/") for k in kc):
                return True
        return False

    @staticmethod
    def _keychain_lines() -> list:
        L = ["; keychain: a rule opens ~/Library/Keychains, so the Security framework's IPC is allowed",
             "(allow mach-lookup"]
        L += [f"    (global-name {_q(n)})" for n in _KEYCHAIN_MACH]
        L += ['    (global-name-prefix "com.apple.lsd.")', ")",
              "(allow file-read*"]
        L += [f"    (subpath {_q(p)})   ; MDS / trust databases the Security framework reads"
              for p in _KEYCHAIN_RO if os.path.lexists(p)]
        L += [")"]
        try:   # per-user cache dir (/private/var/folders/xx/yyy/C): mds keeps its lock + cache there
            # 65538 = _CS_DARWIN_USER_CACHE_DIR
            mds = os.path.realpath(os.path.join(os.confstr(65538), "mds"))
        except (AttributeError, ValueError, OSError):
            mds = None
        if mds:
            L += ["(allow file-read* file-write*",
                  f"    (subpath {_q(mds)}))   ; mds.lock / mds cache of the Security framework"]
        L += ["(allow user-preference-read   ; the Security framework reads its own prefs",
              '    (preference-domain "com.apple.security") (preference-domain "kCFPreferencesAnyApplication"))',
              "(allow ipc-posix-shm-read-data ipc-posix-shm-write-create ipc-posix-shm-write-data",
              '    (ipc-posix-name "com.apple.AppleDatabaseChanged"))   ; keychain change notifications', ""]
        return L

    @staticmethod
    def _feature_closure(names: Sequence[str]) -> list:
        """``names`` plus the features they require (e.g. macos-gui -> clipboard), in order."""
        out: list = []

        def add(n):
            for dep in _FEATURE_REQUIRES.get(n, ()):
                add(dep)
            if n not in out:
                out.append(n)
        for n in names:
            add(n)
        return out

    def _feature_lines(self, name: str, home: str) -> list:
        """SBPL for one ``seatbelt_features`` entry (see ``_FEATURES``); every
        grant keeps its ``; why``.  ``keychain`` reuses :meth:`_keychain_lines`."""
        if name == "keychain":
            return ["; seatbelt_features: keychain"] + self._keychain_lines()
        homes = list(dict.fromkeys([home, os.path.realpath(home)]))
        by_kind: dict = {}
        for kind, val, why in _FEATURES[name]:
            by_kind.setdefault(kind, []).append((val, why))
        L = [f"; seatbelt_features: {name}"]

        def block(op: str, kind: str, fmt):
            """one ``(allow OP ...)`` form with a filter line per grant"""
            items = by_kind.get(kind, [])
            if items:
                L.append(f"(allow {op}")
                for val, why in items:
                    L.extend(f"    {f}   ; {why}" for f in fmt(val))
                L.append(")")
        block("mach-lookup", "mach", lambda v: [f"(global-name {_q(v)})"])
        block("mach-lookup", "mach-prefix", lambda v: [f"(global-name-prefix {_q(v)})"])
        block("mach-register mach-lookup", "mach-reg", lambda v: [f"(global-name {_q(v)})"])
        block("mach-register mach-lookup", "mach-reg-prefix", lambda v: [f"(global-name-prefix {_q(v)})"])
        block("mach-register", "mach-local", lambda v: [f"(local-name {_q(v)})"])
        block("iokit-open", "iokit", lambda v: [f"(iokit-user-client-class {_q(v)})"])
        block("user-preference-read", "pref", lambda v: [f"(preference-domain {_q(v)})"])
        block("system-fsctl", "fsctl", lambda v: [f'(fsctl-command (_IO "h" {v}))'])
        block("file-issue-extension", "extension", lambda v: [f"(extension-class {_q(v)})"])
        if by_kind.get("lsopen"):
            L += [f"(allow lsopen)   ; {by_kind['lsopen'][0][1]}"]
        block("file-read*", "read", lambda v: [f"(literal {_q(v)})"])
        block("file-read-metadata", "meta", lambda v: [f"(literal {_q(v)})"])
        block("file-read*", "home-read", lambda v: [f"(literal {_q(h + '/' + v)})" for h in homes])
        block("file-read*", "home-read-sub", lambda v: [f"(subpath {_q(h + '/' + v)})" for h in homes])
        block("file-read* file-write*", "home-rw-sub", lambda v: [f"(subpath {_q(h + '/' + v)})" for h in homes])
        block("file-read-metadata", "home-meta", lambda v: [f"(literal {_q(h + '/' + v)})" for h in homes])
        L.append("")
        return L

    @staticmethod
    def _mach_register_lines(names: Sequence[str]) -> list:
        """``mach_register``: a name ending in ``.`` is a bundle-id style PREFIX
        (``(global-name-prefix ...)``), anything else an exact ``(global-name ...)``.
        Registering is allowed together with looking the name up (Chromium's
        rendezvous server, Gecko's ``org.mozilla.machname.<id>`` check-in)."""
        L = ["; mach_register: Mach names the app may register and look up (prefix when it ends in '.')",
             "(allow mach-register mach-lookup"]
        for n in names:
            if n.endswith("."):
                L.append(f"    (global-name-prefix {_q(n)})   ; every name starting with {n}")
            else:
                L.append(f"    (global-name {_q(n)})   ; exactly {n}")
        return L + [")", ""]

    def _unix_socket_lines(self, dirs: Sequence[str]) -> list:
        """``unix_socket_bind``: unix sockets inside these directories may be
        bound / listened on / connected to (Chromium's ProcessSingleton keeps a
        ``SingletonSocket`` in the per-user temp dir).  Path rules are not
        enough: socket creation is a ``network-bind`` operation."""
        L = ["; unix_socket_bind: unix domain sockets below these directories may be bound and connected"]
        for d in dirs:
            for p in dict.fromkeys([d, os.path.realpath(d)]):
                L += [f"(allow network-bind network-inbound (local unix-socket (subpath {_q(p)})))   ; create + listen",
                      f"(allow network-outbound (remote unix-socket (subpath {_q(p)})))   ; connect to an existing socket"]
        return L + [""]

    def _base_lines(self, policy: Policy, env: Mapping[str, str], home: str,
                    ctx: LaunchContext) -> list:
        """Everything before the path rules: process/ipc/mach basics, read-only
        system paths, device nodes, root style and net (each with its reason)."""
        L: list = []
        L += ["; process / ipc / sysctl basics every macOS binary needs",
              "(allow process-fork)", "(allow process-exec)",
              "(allow signal (target same-sandbox))   ; children (job control, timeouts) may be signalled",
              "(allow process-info* (target same-sandbox))   ; ps/pgrep style introspection of our own tree",
              "(allow mach-priv-task-port (target same-sandbox))   ; some runtimes need it for own children",
              "; foreign argv/env stay unreadable: kern.procargs works if pidinfo is allowed, so deny it first",
              '(deny sysctl-read (sysctl-name-regex #"procargs"))',
              "(deny process-info-pidinfo)",
              "(allow process-info-pidinfo (target same-sandbox))",
              "(allow sysctl-read)", "(allow pseudo-tty)",
              "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata)",
              "(allow file-ioctl (literal \"/dev/dtracehelper\"))",
              "(allow mach-lookup"]
        L += [f"    (global-name {_q(n)})" for n in _MACH]
        if policy.net.mode == "full":
            L += [f"    (global-name {_q(n)})" for n in _MACH_NET]
        L += [")", ""]

        L.append("; system paths needed to exec binaries (read-only); each path says why")
        L.append("(allow file-read*")
        # dyld / path walks read the root dir itself (granted with the other listings, see _listing_lines)
        for p, why in list(_SYS_RO) + ([(q, "DNS resolver config (net = full)") for q in _NET_RO]
                                       if policy.net.mode == "full" else []) \
                + list(_DEV_RO):
            if os.path.lexists(p):   # absent system paths are simply not granted
                fl = self._filters(p)
                L += ["    " + f + f"   ; {why}" for f in fl]
        L.append(")")
        L.append("; device nodes: terminals, null, zero (read+write)")
        L.append("(allow file-read* file-write* file-ioctl")
        L += [f"    (literal {_q(p)})" for p in _DEV_RW]
        L += [f"    (regex #{_q(r)})" for r in _DEV_RW_RE]
        L += [")", ""]
        L += ["; stat / path traversal (contents stay protected)",
              "(allow file-read-metadata)", ""]
        if policy.root == "permissive":
            L += ["; permissive root: everything readable unless a rule denies it",
                  "(allow file-read*)", ""]
        if policy.net.mode == "full":
            L += ["; net = full", "(allow network*)", "(allow system-socket)", ""]
        else:
            L += ["; net = none: no network rule (deny default)", ""]
        return L

    def profile(self, policy: Policy, env: Mapping[str, str], tmp_dir: str,
                ctx: Optional[LaunchContext] = None, home: Optional[str] = None) -> str:
        """Pure IR -> SBPL text. Raises BackendError for unmappable rules."""
        ctx = ctx or LaunchContext()
        host_path = env.get("PATH", "")
        home = home or env.get("HOME") or os.path.expanduser("~")
        L: list = ["(version 1)", "(deny default)", ""]
        L += self._base_lines(policy, env, home, ctx)
        feats = self._feature_closure(policy.seatbelt_features)
        if "keychain" in feats or self._wants_keychain(policy, home):
            L += self._keychain_lines()
        for f in feats:
            if f != "keychain":   # keychain was emitted just above (also when a rule opens ~/Library/Keychains)
                L += self._feature_lines(f, home)
        if policy.mach_register:
            L += self._mach_register_lines(policy.mach_register)
        if policy.unix_socket_bind:
            L += self._unix_socket_lines(policy.unix_socket_bind)
        listing_at = len(L)   # the listing grants go here once all extra dirs are known
        L += ["; private per-run temp dir ($TMPDIR); /tmp itself is not granted",
              "(allow file-read* file-write*"]
        L += ["    " + f for f in self._filters(tmp_dir)]
        L += [")", ""]
        if ctx.scratch_home:
            L += ["; scratch $HOME", "(allow file-read* file-write*"]
            L += ["    " + f for f in self._filters(ctx.scratch_home)]
            L += [")", ""]

        L.append("; path rules, shallow -> deep (last match wins)")
        globs: list = []
        rules = effective_rules(policy)
        for r in rules:
            # fail closed (same wording as check_backend): seatbelt can neither
            # overlay nor bind-mount a source elsewhere
            if r.mode in OVERLAY_MODES:
                raise BackendError(_seatbelt_overlay_msg(r.mode, r.path))
            if r.remapped:
                raise BackendError(
                    "seatbelt (macOS) cannot bind-mount, so it cannot remap paths: "
                    f"{r.mode} {r.src}:{r.path}")
        rw_paths: list = []
        for r in rules:
            if r.path == "@PATH":
                if r.mode != "ro":
                    raise BackendError(f"@PATH can only be 'ro', not {r.mode!r}")
                paths = []
                for d in resolve.path_entries(host_path):
                    paths.append(d)
                    # symlinked executables (homebrew): also their real targets
                    for real, _ in resolve.resolve_path_dir(d):
                        paths.append(real)
                paths = list(dict.fromkeys(paths))
                for p in paths:
                    L += self._rule_lines(p, "ro")
                continue
            if r.path.startswith("@"):
                raise BackendError(f"unexpanded token {r.path!r} in policy")
            if _is_glob(r.path):
                if r.mode != "deny":
                    raise BackendError(f"glob {r.path!r} is only supported for mode 'deny'")
                globs.append(r.path)
                continue
            L += self._rule_lines(r.path, r.mode)
            if r.mode == "rw":
                rw_paths.append(r.path)
        # listing grants sit BEFORE the path rules so a deny rule over a directory wins
        extra = [policy.workspace.path] if policy.workspace else []
        L[listing_at:listing_at] = self._listing_lines(home, extra)
        if globs:
            L += ["", "; glob denies always win"]
            for g in globs:
                L += self._rule_lines(g, "deny", glob=True)
        return "\n".join(L) + "\n"

    def _rule_lines(self, path: str, mode: str, glob: bool = False) -> list:
        fl = self._filters(path, glob)
        body = "\n".join("    " + f for f in fl)
        if mode == "ro":
            return [f"; ro {path}", f"(allow file-read*\n{body})",
                    f"(deny file-write*\n{body})"]
        if mode == "rw":
            return [f"; rw {path}", f"(allow file-read* file-write*\n{body})"]
        if mode == "deny":
            return [f"; deny {path}", f"(deny file-read* file-write*\n{body})"]
        raise BackendError(f"seatbelt cannot honor mode {mode!r} for {path}")

    def _cwd(self, ws: Optional[str], tmp: str) -> str:
        """Start dir: the workspace, else ``tmp``."""
        return ws if ws and os.path.isdir(ws) else tmp

    # ------------------------------------------------------------ command
    def build_command(self, policy: Policy, cmd: Sequence[str], *,
                      env: Mapping[str, str],
                      instance_dirs: Optional[LaunchContext] = None,
                      seccomp_fd: Optional[int] = None) -> list:
        ctx = instance_dirs or LaunchContext()
        if not cmd:
            raise BackendError("no command given")
        self._preflight(policy, ctx, seccomp_fd)

        # private temp dir, resolved (seatbelt matches real paths)
        if self.create_tmp:
            tmp = os.path.realpath(tempfile.mkdtemp(prefix="sb-seatbelt-tmp-"))
            self.tmp_dirs.append(tmp)
        else:
            tmp = os.path.join(os.path.realpath(tempfile.gettempdir()), "sb-seatbelt-tmp-XXXXXX")
        try:
            home = ctx.scratch_home or env.get("HOME") or os.path.expanduser("~")
            text = self.profile(policy, env, tmp, ctx, home)   # may raise BackendError

            out_env: dict = envscrub.build_env(env, policy.env.allow, policy.env.allow_secrets)
            out_env.setdefault("PATH", env.get("PATH") if "PATH" in policy.env.allow and env.get("PATH")
                               else _DEFAULT_PATH)
            out_env["HOME"] = home
            out_env["TMPDIR"] = tmp
            out_env.update(ctx.env)
            out_env.update(policy.env.set)

            # M7.4: sandbox-exec runs from a PERSISTED file (kept after the run for
            # debugging, pruned to the newest KEEP_PROFILES).  Previews only compute
            # the path it would get; nothing is written.
            label = self.profile_label or policy.name or "profile"
            if self.persist:
                path = str(save_profile(label, text, self.profile_dir))
            else:
                path = str(profile_path(label, text, self.profile_dir))
        except BaseException:
            self.cleanup()
            raise
        self.last_profile_text = text
        self.last_profile_path = path
        self.last_profile_saved = self.persist
        if os.environ.get("SB_VERBOSE"):
            print(f"sb: seatbelt profile: {path}", file=sys.stderr)

        ws = policy.workspace.path if policy.workspace else None
        inner: list = ["env", "-i"] + [f"{k}={out_env[k]}" for k in sorted(out_env)]
        inner += list(cmd)
        # sandbox-exec keeps the caller's cwd, which the profile usually cannot
        # read (shells then fail getcwd), so cd to the workspace BEFORE entering
        # the sandbox (same shim text as srt, so launch._set_srt_cwd works
        # unchanged). No workspace: the private temp dir.
        cwd = self._cwd(ws, tmp)
        return ["sh", "-c", 'cd -- "$0" && exec "$@"', cwd,
                self.sandbox_exec, "-f", path] + inner
