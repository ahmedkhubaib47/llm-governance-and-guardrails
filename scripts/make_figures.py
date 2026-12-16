"""Render result figures (results/figures/*.svg); needs matplotlib."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guardrails.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(["evaluate", "--figures", *sys.argv[1:]]))
