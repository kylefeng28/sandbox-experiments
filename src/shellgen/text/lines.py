"""shellgen.text lines module: edit lines picked by a regex, for files without sections."""

import re
import shlex

from shellgen._core import _bash_dollar_quote, _state, register
from shellgen.text.pipeline import Sed, grep

# ── Bash helper ───────────────────────────────────────────────────────────────

_HELPER_LINES_REPLACE = """\
# lines_replace <file> <ere> <root> <line> <append:true|false>
# Replaces the first matching line and removes later matches. With no match it
# is a no-op if <line> is already there, appends if asked to, and dies otherwise.
lines_replace() {
  local file="$1" src="$1" new hit first re
  if [[ ! -f "$file" ]]; then
    [[ "$5" == true ]] || die "$file not found"
    src=/dev/null
  fi
  hit="$(grep -n -E -m1 -e "$2" "$src")" || (($? == 1)) || die "could not search $file"
  if [[ -n "$hit" ]]; then
    first="${hit%%:*}"
    re="$(printf '%s' "$2" | sed 's#/#\\\\/#g')"
    new="$(sed -E -e "${first}s/.*/$(_sed_repl "$4")/" -e "$((first + 1)),\\${/$re/d;}" "$src")" \\
      || die "could not edit $file"
  elif grep -qxF -e "$4" "$src"; then
    echo "  $file: already up to date"
    return 0
  else
    [[ "$5" == true ]] || die "$file: no line matches $2"
    new="$(cat "$src")"
    if [[ -n "$new" ]]; then new+=$'\\n'; fi
    new+="$4"
  fi
  _save "$file" "$new" "$3"
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    if s["type"] != "lines_replace":
        return None
    root = "true" if s["root"] else "false"
    append = "true" if s["append"] else "false"
    return [f'{compiler.flag(s)}lines_replace "{s["file"]}" {shlex.quote(s["pattern"])} '
            f'{root} {_bash_dollar_quote(s["line"])} {append}']


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={"lines_replace": _HELPER_LINES_REPLACE},
    helper_deps={"lines_replace": ["_save", "_sed_escape"]},
    step_helper_needs={"lines_replace": ["lines_replace"]},
    step_compiler=_compile,
    changed_setters={"lines_replace"},
)


# ── DSL objects ───────────────────────────────────────────────────────────────

class _Matching:
    def __init__(self, file: str, pattern: str, root: bool) -> None:
        self.file, self.pattern, self.root = file, pattern, root

    def get(self, *, into: str) -> None:
        """Read all matching lines into a bash variable; the script dies if none."""
        grep(self.pattern, self.file).into(into)

    def replace(self, line: str, *, append: bool = False):
        """Replace the first matching line with line, and remove later matches.

        The whole line is replaced. With no match, nothing happens if line is
        already in the file exactly; otherwise the script dies, or with
        append=True adds the line at the end of the file (in sshd_config that can
        be inside a Match block). A missing file is only created with append=True.
        """
        if "\n" in line:
            raise ValueError("replace() takes a single line")
        return _state.add({"type": "lines_replace", "file": self.file, "pattern": self.pattern,
                           "line": line, "append": append, "root": self.root})

    def delete(self):
        """Remove every matching line. No match is not an error."""
        # a bare / would end the sed address
        address = re.sub(r"\\.|/", lambda m: r"\/" if m[0] == "/" else m[0], self.pattern)
        return _state.add({"type": "sed_edit", "file": self.file,
                           "script": Sed().delete(address).script(), "root": self.root})


class _Lines:
    def __init__(self, file: str, root: bool) -> None:
        self.file, self.root = file, root

    def matching(self, pattern: str) -> _Matching:
        """Pick lines by extended regex."""
        if not pattern or "\n" in pattern:
            raise ValueError(f"invalid pattern: {pattern!r}")
        return _Matching(self.file, pattern, self.root)


def lines(file: str, *, root: bool = False) -> _Lines:
    """Address lines of a file. replace and delete return handles for if_changed()."""
    return _Lines(file, root)
