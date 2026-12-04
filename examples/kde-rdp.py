#!/usr/bin/env python3
# Compile: python kde-rdp.py -o kde-rdp.sh
# Or via runner: python ../shellgen.py kde-rdp.py -o kde-rdp.sh
import sys, os; sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from shellgen import *

script(
    description     = "Set up KDE's built-in RDP server (krdpserver)",
    idempotent_note = "Safe to re-run: existing keys and unchanged settings are left alone",
)

var("KRDP_UNIT",     "app-org.kde.krdpserver.service")
var("KEY_DIR",       "${XDG_DATA_HOME:-$HOME/.local/share}/krdpserver")
var("KEY_FILE",      "$KEY_DIR/krdp.key")
var("CERT_FILE",     "$KEY_DIR/krdp.crt")
var("OVERRIDE_DIR",  "${XDG_CONFIG_DIR:-$HOME/.config}/systemd/user/${KRDP_UNIT}.d")
var("OVERRIDE_FILE", "$OVERRIDE_DIR/override.conf")

# --- Preflight ----------------------------------------------------------------

section("Preflight checks")
require_commands("systemctl", "openssl", "kwriteconfig6", "busctl")
require_systemd_unit(
    "$KRDP_UNIT",
    message="$KRDP_UNIT not found (is the krdp package installed and a systemd user session running?)",
)

# --- TLS certificate ----------------------------------------------------------
# Complex conditional logic stays as raw bash.

section("TLS certificate")
raw("""
NEED_KEY=false
if [[ ! -s "$KEY_FILE" || ! -s "$CERT_FILE" ]]; then
  if [[ -e "$KEY_FILE" || -e "$CERT_FILE" ]]; then
    echo "  incomplete key pair found; regenerating"
  fi
  NEED_KEY=true
elif ! openssl x509 -checkend $((60 * 60 * 24 * 31)) -noout -in "$CERT_FILE" >/dev/null 2>&1; then
  echo "  certificate is missing, invalid or expires within 31 days; regenerating"
  NEED_KEY=true
fi

if $NEED_KEY; then
  CN="${HOSTNAME:-$(uname -n)}"
  [[ -n "$CN" ]] || die "could not determine hostname"

  mkdir -p "$KEY_DIR"
  chmod 700 "$KEY_DIR"
  rm -f "$KEY_FILE" "$CERT_FILE"

  (
    umask 077
    openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \\
      -keyout "$KEY_FILE" \\
      -out    "$CERT_FILE" \\
      -subj   "/CN=$CN"
  ) || die "failed to generate certificate in $KEY_DIR"

  [[ -s "$KEY_FILE" && -s "$CERT_FILE" ]] || die "openssl did not create the expected files"
  echo "  generated $CERT_FILE"
  CHANGED=true
else
  echo "  using existing certificate in $KEY_DIR (delete it to regenerate)"
fi

chmod 600 "$KEY_FILE"
chmod 644 "$CERT_FILE"
""")

# --- krdpserver config --------------------------------------------------------

section("krdpserver config")
kde_config("krdpserverrc", "General", "Certificate",    "$CERT_FILE")
kde_config("krdpserverrc", "General", "CertificateKey", "$KEY_FILE")

# --- systemd override ---------------------------------------------------------

section("systemd service override")
write_file("$OVERRIDE_FILE", "[Service]\nNoNewPrivileges=false",
           content_var="_override")
run_if_changed("systemctl --user daemon-reload",
               die_message="systemctl --user daemon-reload failed")

# --- Enable service -----------------------------------------------------------

section("Enable service")
run('systemctl --user enable "$KRDP_UNIT"',
    die_message="could not enable $KRDP_UNIT (is a systemd user session running?)")

raw("""
if $CHANGED && [[ "$(systemctl --user is-active "$KRDP_UNIT" 2>/dev/null || true)" == "active" ]]; then
  echo "Stopping $KRDP_UNIT so it picks up the new configuration..."
  systemctl --user stop "$KRDP_UNIT" || die "could not stop $KRDP_UNIT"
fi
""")

# --- Portal permission --------------------------------------------------------

section("Portal permission")
run(
    'busctl --user call \\\n'
    '  org.freedesktop.impl.portal.PermissionStore \\\n'
    '  /org/freedesktop/impl/portal/PermissionStore \\\n'
    '  org.freedesktop.impl.portal.PermissionStore \\\n'
    '  SetPermission sbssas \\\n'
    '  "kde-authorized" true "remote-desktop" "org.kde.krdpserver" 1 "yes"',
    die_message='could not write to the permission store (is a Plasma session running?)',
)
raw("""
perms="$(busctl --user call \\
  org.freedesktop.impl.portal.PermissionStore \\
  /org/freedesktop/impl/portal/PermissionStore \\
  org.freedesktop.impl.portal.PermissionStore \\
  Lookup ss "kde-authorized" "remote-desktop" 2>/dev/null || true)"
if [[ "$perms" == *'"yes"'* ]]; then
  echo "  permission granted"
else
  echo "  warning: unexpected permission store response: ${perms:-<empty>}" >&2
fi
""")

# --- Instructions -------------------------------------------------------------

raw("""
echo
echo "Run in the foreground with:"
echo "  WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-0} krdpserver --monitor 0"
echo
echo "Or with systemd:"
echo "  systemctl --user start $KRDP_UNIT"
echo "Done."
""")
