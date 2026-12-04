"""shellgen.text region module: between() and marked().

Both work on a region bounded by a start line and an end line. Only the first
region in a file is used, and a start line with no end line stops the script.
"""

import shlex

from shellgen._core import _bash_dollar_quote, _state, register
from shellgen.text.pipeline import ere

# ── Bash helpers ──────────────────────────────────────────────────────────────

_HELPER_FIND_REGION = """\
# _find_region <file> <start-ere> <end-ere>
# Sets _start and _end to the boundary line numbers; _start is empty if absent.
_find_region() {
  local hit
  _start="" _end=""
  # grep status 1 means no match; anything higher is a real error
  hit="$(grep -n -E -m1 -e "$2" "$1")" || (($? == 1)) || die "could not search $1"
  [[ -n "$hit" ]] || return 0
  _start="${hit%%:*}"
  hit="$(sed "1,${_start}d" "$1" | grep -n -E -m1 -e "$3")" || (($? == 1)) || die "could not search $1"
  [[ -n "$hit" ]] || die "$1: no end line after line $_start"
  _end=$((_start + ${hit%%:*}))
}"""


_HELPER_REGION_GET = """\
# region_get <file> <start-ere> <end-ere>: print the lines inside the region
region_get() {
  local _start _end
  [[ -f "$1" ]] || die "$1 not found"
  _find_region "$1" "$2" "$3"
  [[ -n "$_start" ]] || die "$1: start line not found"
  # guard: sed treats a backwards range as one line
  if ((_end > _start + 1)); then sed -n "$((_start + 1)),$((_end - 1))p" "$1"; fi
}"""


_HELPER_REGION_REPLACE = """\
# region_replace <file> <start-ere> <end-ere> <root> <body> [start-line end-line]
# Replaces the lines inside the region. Given start and end lines, a missing
# region is appended instead of being an error.
region_replace() {
  local file="$1" src="$1" body="$5" begin="${6:-}" finish="${7:-}" new _start _end
  if [[ ! -f "$file" ]]; then
    [[ -n "$begin" ]] || die "$file not found"
    src=/dev/null
  fi
  _find_region "$src" "$2" "$3"
  if [[ -n "$_start" ]]; then
    new="$(
      sed -n "1,${_start}p" "$src"
      if [[ -n "$body" ]]; then printf '%s\\n' "$body"; fi
      sed -n "${_end},\\$p" "$src"
    )" || die "could not edit $file"
  else
    [[ -n "$begin" ]] || die "$file: start line not found"
    new="$(cat "$src")"
    if [[ -n "$new" ]]; then new+=$'\\n'; fi
    new+="$begin"$'\\n'
    if [[ -n "$body" ]]; then new+="$body"$'\\n'; fi
    new+="$finish"
  fi
  _save "$file" "$new" "$4"
}"""


_HELPER_REGION_DELETE = """\
# region_delete <file> <start-ere> <end-ere> <root> <keep-boundaries:true|false>
# An absent region is not an error.
region_delete() {
  local new _start _end
  [[ -f "$1" ]] || die "$1 not found"
  _find_region "$1" "$2" "$3"
  if [[ -z "$_start" ]]; then
    echo "  $1: already up to date"
    return 0
  fi
  if [[ "$5" == true ]]; then
    new="$(sed -n "1,${_start}p" "$1"; sed -n "${_end},\\$p" "$1")" || die "could not edit $1"
  else
    new="$(sed "${_start},${_end}d" "$1")" || die "could not edit $1"
  fi
  _save "$1" "$new" "$4"
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    t = s["type"]
    if t not in ("region_get", "region_replace", "region_delete"):
        return None
    bounds = f'"{s["file"]}" {shlex.quote(s["start"])} {shlex.quote(s["end"])}'
    if t == "region_get":
        return [f'{s["var"]}="$(region_get {bounds})" \\', f'  || die "could not read {s["var"]}"']
    root = "true" if s["root"] else "false"
    call = f"{compiler.flag(s)}{t} {bounds} {root}"
    if t == "region_delete":
        return [f'{call} {"true" if s["keep"] else "false"}']
    call += f' {_bash_dollar_quote(s["body"])}'
    if s["lines"]:
        call += " " + " ".join(_bash_dollar_quote(line) for line in s["lines"])
    return [call]


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={
        "_find_region":   _HELPER_FIND_REGION,
        "region_get":     _HELPER_REGION_GET,
        "region_replace": _HELPER_REGION_REPLACE,
        "region_delete":  _HELPER_REGION_DELETE,
    },
    helper_deps={
        "_find_region":   ["die"],
        "region_get":     ["_find_region"],
        "region_replace": ["_find_region", "_save"],
        "region_delete":  ["_find_region", "_save"],
    },
    step_helper_needs={
        "region_get":     ["region_get"],
        "region_replace": ["region_replace"],
        "region_delete":  ["region_delete"],
    },
    step_compiler=_compile,
    changed_setters={"region_replace", "region_delete"},
)


# ── DSL objects ───────────────────────────────────────────────────────────────

class _Region:
    def __init__(self, file: str, start: str, end: str, root: bool,
                 lines: tuple[str, ...] = ()) -> None:
        self.file, self.start, self.end, self.root = file, start, end, root
        self._lines = lines  # boundary lines to create, for marked()

    def _add(self, kind: str, **fields):
        return _state.add({"type": kind, "file": self.file, "start": self.start,
                           "end": self.end, "root": self.root, **fields})

    def get(self, *, into: str) -> None:
        """Read the lines inside the region into a bash variable."""
        if not into.isidentifier() or not into.isascii():
            raise ValueError(f"invalid variable name: {into!r}")
        self._add("region_get", var=into)

    def replace(self, body: str):
        """Replace the lines inside the region.

        Anything edited by hand inside it is lost. The script dies if the file or
        the region is missing.
        """
        return self._add("region_replace", body=body.rstrip("\n"), lines=self._lines)

    def delete(self):
        """Remove the lines inside the region, keeping its boundary lines.

        Unlike marked().delete(), the boundary lines stay: they belong to the
        file. An absent region is not an error; a missing file is.
        """
        return self._add("region_delete", keep=True)


class _Marked(_Region):
    def replace(self, body: str):
        """Replace the block's contents.

        Unlike between().replace(), a missing block is appended and a missing
        file is created. Hand edits inside the block are lost.
        """
        return super().replace(body)

    def delete(self):
        """Remove the block together with its marker lines.

        Unlike between().delete(), nothing is left behind: the script owns the
        markers. An absent block is not an error; a missing file is.
        """
        return self._add("region_delete", keep=False)


def between(file: str, start: str, end: str, *, root: bool = False) -> _Region:
    """The lines between two lines matching extended regexes.

    replace and delete return handles usable with if_changed().
    """
    if not start or not end or "\n" in start + end:
        raise ValueError("between() needs a one-line start and end pattern")
    return _Region(file, start, end, root)


def marked(file: str, name: str, *, root: bool = False) -> _Marked:
    """A block owned by the script, between "# >>> name >>>" marker comments."""
    if not name or "\n" in name:
        raise ValueError(f"invalid block name: {name!r}")
    begin, finish = f"# >>> {name} >>>", f"# <<< {name} <<<"
    return _Marked(file, f"^{ere(begin)}$", f"^{ere(finish)}$", root, (begin, finish))
