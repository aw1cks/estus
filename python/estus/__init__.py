"""Launch the packaged Rust application without proxying its stdio."""

import os
from pathlib import Path
import sys


def main() -> None:
    package_root = Path(__file__).resolve(strict=True).parent
    # Installed inert data is selected by this launcher, never the caller's cwd.
    os.environ["ESTUS_CATALOG_ROOT"] = str(package_root / "_catalog")
    if sys.platform == "win32":
        from estus._windows import run

        sys.exit(run(package_root / "_bin" / "estus.exe", sys.argv[1:]))
    os.execv(package_root / "_bin" / "estus", sys.argv)
