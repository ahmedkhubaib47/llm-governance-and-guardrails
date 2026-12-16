"""Generate the error-analysis report (results/error_analysis.{md,json})."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guardrails.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(["errors", *sys.argv[1:]]))
