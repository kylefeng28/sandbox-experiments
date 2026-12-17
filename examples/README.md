# Examples for testing history / change detection

* `older/{mise,rustup,claude}.sh` — **synthetic** older revisions of three real installers (derived from real scripts with
  small, deliberate edits; not real releases). Each has a banner saying what differs.
* `current/{mise,rustup,claude}.sh` — snapshots of the real installers as fetched when these samples were made.
* `seed_history.py` — records the older versions as if you had run them N days ago.

```sh
export UNPIPE_STATE_DIR=/tmp/unpipe-demo           # keep the demo away from your real history
python3 examples/seed_history.py                    # "you ran the older versions 30 days ago"

# offline: compare the bundled current snapshots against the seeded older versions
python3 -m unpipe --plan --as https://mise.run              examples/current/mise.sh
python3 -m unpipe --plan --as https://claude.ai/install.sh  examples/current/claude.sh
python3 -m unpipe --plan --as https://sh.rustup.rs --arg=-y examples/current/rustup.sh
python3 -m unpipe --plan --diff --as https://mise.run       examples/current/mise.sh   # also print the text diff

# online: compare the live scripts
python3 -m unpipe --plan https://mise.run
python3 -m unpipe --history https://mise.run        # list recorded versions
```

Run these from the repo root with `PYTHONPATH=src` (or `uv run unpipe ...`). In a terminal, without `--diff`, unpipe asks
whether to show the text diff after printing the summary of parsed changes.

What differs in the older samples:

| script | older revision |
|---|---|
| `mise.sh` | version `2024.9.5`, default install dir `~/bin`, archives from the mirror (not GitHub), gzip tarballs only, different (fake) pinned digests |
| `rustup.sh` | default update root pinned to `.../rustup/archive/1.26.0` |
| `claude.sh` | legacy download host, no zstd path, the downloaded binary is **not** checksum-verified |
