#!/usr/bin/env bash
#
# Every check CI runs, so a push can't fail on something you could have
# seen first:
#
#     pip install -e ".[dev]"        # once
#     bash scripts/check.sh
#
# To run it before each commit:
#
#     chmod +x scripts/check.sh
#     ln -s ../../scripts/check.sh .git/hooks/pre-commit

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

PYTHON="${PYTHON:-python3}"

echo "== Lint"
"$PYTHON" -m ruff check .

echo "== Detection rules"
"$PYTHON" -m homesoc.cli rules check

echo "== Tests"
"$PYTHON" -m coverage run -m unittest discover -s tests --buffer
"$PYTHON" -m coverage report --skip-covered

echo "All checks passed"
