"""Allow ``python -m gpu_posture``."""

from __future__ import annotations

import sys

from gpu_posture.cli import main

if __name__ == "__main__":
    sys.exit(main())
