"""Read-only helpers to learn a PGP key's fingerprint(s). Uses a throwaway homedir, never the user's keyring."""

from __future__ import annotations

import shutil
import subprocess
import tempfile


def fingerprints(key_text: str) -> list:
    """Fingerprints of the (armored or binary-as-text) key block, or [] if gpg is unavailable / the text isn't a key."""
    exe = shutil.which("gpg") or shutil.which("gpg2")
    if not exe or "BEGIN PGP" not in key_text:
        return []
    with tempfile.TemporaryDirectory(prefix="unpipe-gpg-") as home:
        try:
            r = subprocess.run([exe, "--batch", "--no-tty", "--homedir", home, "--show-keys", "--with-colons", "--with-fingerprint"],
                               input=key_text, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return []
    return _fprs(r.stdout)


def fingerprints_of_file(path: str, exe: str | None = None) -> list:
    exe = exe or shutil.which("gpg") or shutil.which("gpg2")
    if not exe:
        return []
    with tempfile.TemporaryDirectory(prefix="unpipe-gpg-") as home:
        try:
            r = subprocess.run([exe, "--batch", "--no-tty", "--homedir", home, "--show-keys", "--with-colons", path],
                               capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return []
    return _fprs(r.stdout)


def _fprs(colon_output: str) -> list:
    return [line.split(":")[9] for line in colon_output.splitlines() if line.startswith("fpr:") and len(line.split(":")) > 9]
