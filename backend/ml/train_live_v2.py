"""Compatibility launcher for the original live-candidate training entrypoint."""

import sys
from pathlib import Path

if __package__:
    from .train_live_candidate import main
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from ml.train_live_candidate import main


if __name__ == "__main__":
    main()
