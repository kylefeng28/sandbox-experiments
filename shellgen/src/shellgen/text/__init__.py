"""shellgen.text: build text-processing pipelines and edit config files.

Usage::

    from shellgen.text import cat, sed, tail, ini

    (cat("/etc/pacman.conf")
     | sed().quiet().sub(r"^ParallelDownloads *= *", "", "p")
     | tail(1)
    ).into("JOBS")
"""

from shellgen.text.pipeline import Cmd, Pipeline, Sed, awk, cat, cut, ere, grep, head, non_empty, sed, tail
from shellgen.text.ini import ini
from shellgen.text.region import between, marked
from shellgen.text.lines import lines

__all__ = [
    "Cmd", "Pipeline", "Sed", "awk", "between", "cat", "cut", "ere", "grep", "head", "ini",
    "lines", "marked", "non_empty", "sed", "tail",
]
