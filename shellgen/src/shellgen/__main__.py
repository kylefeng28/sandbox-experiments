"""Runner mode: python -m shellgen <dsl-file.py> [-o out.sh]"""

import argparse
import importlib.util
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python -m shellgen",
        description="Compile a shellgen DSL file to bash.",
    )
    parser.add_argument("dsl", help="DSL .py file to compile")
    parser.add_argument("-o", "--output", help="Output .sh file (default: stdout)")
    args = parser.parse_args()

    dsl_path = Path(args.dsl)
    if not dsl_path.exists():
        sys.exit(f"error: {dsl_path} not found")

    # Inject -o into argv so the atexit handler in shellgen.__init__ sees it.
    sys.argv = [str(dsl_path)]
    if args.output:
        sys.argv += ["-o", args.output]

    spec = importlib.util.spec_from_file_location("_dsl", dsl_path)
    mod = importlib.util.module_from_spec(spec)   # type: ignore[arg-type]
    spec.loader.exec_module(mod)                   # type: ignore[union-attr]


if __name__ == "__main__":
    main()
