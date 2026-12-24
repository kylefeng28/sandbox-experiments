#!/usr/bin/env python3
"""Pretend you ran the OLDER sample installers a while ago, so unpipe has history to compare against.

    python3 examples/seed_history.py                 # seeds $UNPIPE_STATE_DIR (or the default state dir)
    python3 examples/seed_history.py --dir /tmp/demo --days 45

The three sources are the real installer URLs, so afterwards `unpipe --plan https://mise.run` (needs network) compares the
live script with the synthetic older one. Offline, compare the bundled snapshots instead:

    export UNPIPE_STATE_DIR=/tmp/demo
    unpipe --plan --as https://mise.run examples/current/mise.sh
"""

import argparse
import datetime as dt
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from unpipe import history, hostinfo                    # noqa: E402
from unpipe.interp import analyze                        # noqa: E402

SOURCES = {"mise": "https://mise.run", "rustup": "https://sh.rustup.rs", "claude": "https://claude.ai/install.sh"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", help="state dir to seed (default: $UNPIPE_STATE_DIR / the usual state dir)")
    ap.add_argument("--days", type=int, default=30, help="how many days ago the older versions were 'run' (default 30)")
    ns = ap.parse_args()
    root = ns.dir or history.state_dir()
    when = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=ns.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = hostinfo.detect()
    h = history.History(root)
    for name, url in SOURCES.items():
        with open(os.path.join(HERE, "older", f"{name}.sh"), encoding="utf-8") as f:
            text = f.read()
        args = ["-y"] if name == "rustup" else []
        plan = analyze(text, host, url, args)
        h.record_seen(url, text, plan.sha256, args, plan.max_risk, len(plan.blockers()), when)
        h.record_run(url, plan.sha256, "ok", when)
        print(f"seeded {url}  (older version {plan.sha256[:8]}, 'run' {when[:10]})")
    print(f"\nstate dir: {root}\ntry:  UNPIPE_STATE_DIR={root} python3 -m unpipe --plan --as {SOURCES['mise']} examples/current/mise.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
