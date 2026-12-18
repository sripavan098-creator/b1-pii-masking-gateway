#!/usr/bin/env bash
# Run the test suite and regenerate every report in reports/.
set -eu
cd "$(dirname "$0")/.."
mkdir -p reports
python -m pytest -q --junitxml=reports/pytest-junit.xml "$@"
python cli.py report
