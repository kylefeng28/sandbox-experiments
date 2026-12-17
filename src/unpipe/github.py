"""GitHub release helpers: recognise release-asset URLs and look up their published digest."""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass

_REL = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/releases/(?:download/([^/]+)|latest/download)/([^/]+)$")


@dataclass
class ReleaseAsset:
    owner: str
    repo: str
    tag: str | None     # None -> latest
    name: str

    @property
    def api_url(self) -> str:
        base = f"https://api.github.com/repos/{self.owner}/{self.repo}/releases"
        return f"{base}/tags/{self.tag}" if self.tag else f"{base}/latest"


def parse_release_url(url: str) -> ReleaseAsset | None:
    m = _REL.match(url)
    return ReleaseAsset(m[1], m[2], m[3], m[4]) if m else None


def published_digest(asset: ReleaseAsset, timeout: int = 15) -> str | None:
    """sha256 GitHub recorded for the asset at upload time (None if unavailable)."""
    req = urllib.request.Request(asset.api_url, headers={"Accept": "application/vnd.github+json", "User-Agent": "unpipe"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https host)
            data = json.load(r)
    except Exception:
        return None
    for a in data.get("assets", []):
        if a.get("name") == asset.name:
            d = a.get("digest") or ""
            return d.split(":", 1)[1] if d.startswith("sha256:") else None
    return None
