"""shellgen.text ini module: edit INI-like files (systemd, .desktop, pacman.conf).

Usage::

    from shellgen.text import ini

    opts = ini("/etc/pacman.conf", root=True).section("options")
    opts.key("Color").uncomment()
    jobs = opts.key("ParallelDownloads").set("10")
"""

import shlex

from shellgen._core import _bash_dollar_quote, _state, register
from shellgen.text.pipeline import Sed, ere, non_empty, tail

# ── Bash helpers ──────────────────────────────────────────────────────────────

_HELPER_SAVE = """\
# _save <path> <content> <root:true|false>
# Writes only if content differs; keeps the mode and owner of an existing file.
_save() {
  local path="$1" content="$2" sudo_cmd=""
  if [[ "$3" == true ]]; then sudo_cmd=sudo; fi
  if [[ -f "$path" && "$(cat "$path")" == "$content" ]]; then
    echo "  $path: already up to date"
    return 0
  fi
  if $DRY_RUN; then
    echo "[dry-run] edit $path"
    mark_changed
    return 0
  fi
  $sudo_cmd mkdir -p "$(dirname "$path")"
  printf '%s\\n' "$content" | $sudo_cmd tee "$path" >/dev/null || die "could not write $path"
  echo "  edited $path"
  mark_changed
}"""


_HELPER_SED_ESCAPE = """\
# _sed_re <text>: escape text for use inside a sed -E or grep -E regex
_sed_re() { printf '%s' "$1" | sed 's#[][\\.*^$+?(){}|/]#\\\\&#g'; }

# _sed_repl <text>: escape text for use as a sed s/// replacement
_sed_repl() { printf '%s' "$1" | sed 's#[\\\\&/]#\\\\&#g'; }"""


_HELPER_INI_SET = """\
# ini_set <file> <section> <key> <line> <root>
# Replaces the key's line in the section, adding the key or section if missing.
# Only the first of two same-named sections is edited.
ini_set() {
  local file="$1" src="$1" line="$4" new="" start next end pat first p
  [[ -f "$src" ]] || src=/dev/null
  start="$(grep -n -E -m1 -- "^$(_sed_re "[$2]")[[:space:]]*\\$" "$src" | cut -d: -f1 || true)"
  if [[ -z "$start" ]]; then
    # no such section: add it at the end
    new="$(cat "$src")"
    if [[ -n "$new" ]]; then new+=$'\\n\\n'; fi
    new+="[$2]"$'\\n'"$line"
  else
    # the section ends before the next header, or at end of file
    next="$(sed "1,${start}d" "$src" | grep -n -m1 '^[[:space:]]*\\[' | cut -d: -f1 || true)"
    if [[ -n "$next" ]]; then end=$((start + next - 1)); else end="$(sed -n '$=' "$src")"; fi
    pat="^[[:space:]]*$(_sed_re "$3")[[:space:]]*(=|\\$)"
    first=""
    # guard: sed treats a backwards range as one line
    if ((end > start)); then
      first="$(sed -n -E "$((start + 1)),${end}{/$pat/=;}" "$src" | sed -n '1p')"
    fi
    if [[ -n "$first" ]]; then
      # replace the first match, delete later ones
      new="$(sed -E -e "${first}s/.*/$(_sed_repl "$line")/" -e "$((first + 1)),${end}{/$pat/d;}" "$src")" \\
        || die "could not edit $file"
    else
      # insert after the last non-blank line of the section
      p=$end
      while ((p > start)) && [[ -z "$(sed -n "${p}s/[[:space:]]//g;${p}p" "$src")" ]]; do p=$((p - 1)); done
      new="$(sed "$((p + 1)),\\$d" "$src"; printf '%s\\n' "$line"; sed "1,${p}d" "$src")"
    fi
  fi
  _save "$file" "$new" "$5"
}"""


_HELPER_SED_EDIT = """\
# sed_edit <file> <script> <root>
# Never writes when sed fails: the result is checked before _save sees it.
sed_edit() {
  local new
  [[ -f "$1" ]] || die "$1 not found"
  new="$(sed -E "$2" "$1")" || die "could not edit $1"
  _save "$1" "$new" "$3"
}"""


_HELPER_UNCOMMENT_KEY = """\
# uncomment_key <file> <active> <commented> <edit> <root> <label>
# No-op if the key is already active; dies unless exactly one commented line matches.
uncomment_key() {
  local active count
  [[ -f "$1" ]] || die "$1 not found"
  active="$(sed -n -E "$2" "$1")" || die "could not read $1"
  if [[ -n "$active" ]]; then
    echo "  $1: $6 already set"
    return 0
  fi
  count="$(sed -n -E "$3" "$1" | grep -c '' || true)"
  [[ "$count" -eq 1 ]] || die "$1: expected one commented $6, found $count"
  sed_edit "$1" "$4" "$5"
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    t = s["type"]
    if t not in ("ini_set", "sed_edit", "uncomment_key"):
        return None
    root = "true" if s["root"] else "false"
    call = f'{compiler.flag(s)}{t} "{s["file"]}"'
    if t == "ini_set":
        line = s["key"] if s["value"] is None else f'{s["key"]}={s["value"]}'
        return [f'{call} "{s["section"]}" "{s["key"]}" {_bash_dollar_quote(line)} {root}']
    if t == "sed_edit":
        return [f'{call} {shlex.quote(s["script"])} {root}']
    scripts = " ".join(shlex.quote(s[k]) for k in ("active", "commented", "edit"))
    return [f'{call} {scripts} {root} {shlex.quote(s["label"])}']


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={
        "_save":         _HELPER_SAVE,
        "_sed_escape":   _HELPER_SED_ESCAPE,
        "ini_set":       _HELPER_INI_SET,
        "sed_edit":      _HELPER_SED_EDIT,
        "uncomment_key": _HELPER_UNCOMMENT_KEY,
    },
    helper_deps={
        "_save":         ["die", "mark_changed"],
        "ini_set":       ["_save", "_sed_escape"],
        "sed_edit":      ["_save"],
        "uncomment_key": ["sed_edit"],
    },
    step_helper_needs={
        "ini_set":       ["ini_set"],
        "sed_edit":      ["sed_edit"],
        "uncomment_key": ["uncomment_key"],
    },
    step_compiler=_compile,
    changed_setters={"ini_set", "sed_edit", "uncomment_key"},
)


# ── DSL objects ───────────────────────────────────────────────────────────────

class _Key:
    def __init__(self, file: str, section: str, name: str, root: bool) -> None:
        self.file, self.section, self.name, self.root = file, section, name, root
        # a section runs from its header to the next one
        self._range = (rf"^{ere(f'[{section}]')}[[:space:]]*$", r"^[[:space:]]*\[")
        self._active = rf"^[[:space:]]*{ere(name)}[[:space:]]*(=|$)"
        self._commented = rf"^[[:space:]]*#[[:space:]]*({ere(name)}[[:space:]]*(=.*)?)$"

    def _sed(self) -> Sed:
        return Sed().between(*self._range)

    def get(self, *, into: str) -> None:
        """Read the last value into a bash variable; the script dies if absent."""
        value = rf"^[[:space:]]*{ere(self.name)}[[:space:]]*=[[:space:]]*"
        (self._sed().quiet().sub(value, "", "p").on(self.file) | tail(1) | non_empty()).into(into)

    def set(self, value: str | None = None):
        """Set the key, adding it or its section if missing. None writes a bare key."""
        if value is not None and "\n" in value:
            raise ValueError("an ini value takes a single line")
        return _state.add({"type": "ini_set", "file": self.file, "section": self.section,
                           "key": self.name, "value": value, "root": self.root})

    def _edit(self, sed: Sed):
        return _state.add({"type": "sed_edit", "file": self.file,
                           "script": sed.script(), "root": self.root})

    def delete(self):
        """Remove the key's active lines. An absent key is not an error."""
        return self._edit(self._sed().delete(self._active))

    def comment(self):
        """Comment out the key's active lines. An absent key is not an error."""
        whole = rf"^[[:space:]]*{ere(self.name)}[[:space:]]*(=.*)?$"
        return self._edit(self._sed().sub(whole, "#&"))

    def uncomment(self):
        """Activate the key's one commented line, in place."""
        return _state.add({
            "type": "uncomment_key", "file": self.file, "root": self.root,
            "active": self._sed().quiet().sub(self._active, "&", "p").script(),
            "commented": self._sed().quiet().sub(self._commented, "&", "p").script(),
            "edit": self._sed().sub(self._commented, r"\1").script(),
            "label": f"[{self.section}] {self.name}",
        })


class _Section:
    def __init__(self, file: str, name: str, root: bool) -> None:
        self.file, self.name, self.root = file, name, root

    def key(self, name: str) -> _Key:
        if not name or "\n" in name or "=" in name:
            raise ValueError(f"invalid key name: {name!r}")
        return _Key(self.file, self.name, name, self.root)


class _Ini:
    def __init__(self, file: str, root: bool) -> None:
        self.file, self.root = file, root

    def section(self, name: str) -> _Section:
        if not name or "\n" in name:
            raise ValueError(f"invalid section name: {name!r}")
        return _Section(self.file, name, self.root)


def ini(file: str, *, root: bool = False) -> _Ini:
    """Address keys in an INI-like file. root=True writes with sudo.

    The file must be readable without sudo. set, delete, comment and uncomment
    return handles usable with if_changed().
    """
    return _Ini(file, root)
