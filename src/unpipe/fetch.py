"""Get the script text. Fetching is the only network access done during analysis."""

from __future__ import annotations

import os
import sys
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .shparse import Pipeline, Simple, ParseError, parse, word_literal

MAX_SCRIPT = 5 << 20
SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh"}


@dataclass
class Source:
    text: str
    origin: str
    args: list = field(default_factory=list)   # arguments the one-liner passes to the script


def fetch_url(url: str, allow_http: bool = False) -> str:
    u = urlparse(url)
    if u.scheme != "https" and not (u.scheme == "http" and allow_http):
        raise ValueError(f"refusing to fetch non-https URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "unpipe"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
        data = r.read(MAX_SCRIPT + 1)
    if len(data) > MAX_SCRIPT:
        raise ValueError("script larger than 5 MiB; refusing")
    if b"\0" in data:
        raise ValueError("response looks binary, not a shell script")
    return data.decode("utf-8", errors="replace")


def parse_oneliner(spec: str) -> tuple[str, list] | None:
    """`curl -fsSL URL | bash -s -- -y`  ->  (URL, ['-y']); None if spec isn't one."""
    try:
        tree = parse(spec)
    except ParseError:
        return None
    if len(tree.items) != 1 or not isinstance(tree.items[0], Pipeline) or len(tree.items[0].cmds) != 2:
        return None
    first, last = tree.items[0].cmds
    if not (isinstance(first, Simple) and isinstance(last, Simple)):
        return None
    f = [word_literal(w) for w in first.words]
    l = [word_literal(w) for w in last.words]
    if None in f or None in l:
        raise ValueError("one-liner contains shell expansions; pass the script URL or file instead")
    while l and l[0] in ("sudo", "doas"):
        l = l[1:]
    if not f or f[0] not in ("curl", "wget") or not l or os.path.basename(l[0]) not in SHELLS:
        return None
    urls = [a for a in f[1:] if a.startswith(("http://", "https://"))]
    if len(urls) != 1:
        return None
    rest = l[1:]
    args = rest[rest.index("--") + 1:] if "--" in rest else (rest[rest.index("-s") + 1:] if "-s" in rest else [])
    return urls[0], args


def load(spec: str, extra_args: list | None = None, allow_http: bool = False) -> Source:
    extra = list(extra_args or [])
    if spec == "-":
        return Source(sys.stdin.read(), "<stdin>", extra)
    if os.path.isfile(spec):
        with open(spec, encoding="utf-8", errors="replace") as f:
            return Source(f.read(), spec, extra)
    one = parse_oneliner(spec) if " " in spec else None
    if one:
        url, args = one
        return Source(fetch_url(url, allow_http), url, args + extra)
    if spec.startswith(("http://", "https://")):
        return Source(fetch_url(spec, allow_http), spec, extra)
    raise ValueError(f"don't know how to load {spec!r} (expected URL, file, '-', or a 'curl ... | sh' one-liner)")
