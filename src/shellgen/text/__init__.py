"""shellgen.text: build text-processing pipelines and edit config files.

Usage::

    from shellgen.text import cat, sed, tail, ini

    (cat("/etc/pacman.conf")
     | sed().quiet().sub(r"^ParallelDownloads *= *", "", "p")
     | tail(1)
    ).into("JOBS")
"""

from shellgen.text.pipeline import Cmd, Pipeline, Sed, awk, cat, cut, ere, grep, non_empty, sed, tail
from shellgen.text.ini import ini

__all__ = ["Cmd", "Pipeline", "Sed", "awk", "cat", "cut", "ere", "grep", "ini", "non_empty", "sed", "tail"]
