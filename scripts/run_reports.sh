#!/usr/bin/env bash
# Run the test suite and regenerate every report in reports/.
set -eu
cd "$(dirname "$0")/.."
mkdir -p reports

if python -c "import pytest_cov" >/dev/null 2>&1; then
  python -m pytest -q --junitxml=reports/pytest-junit.xml \
    --cov=b1gate --cov-report=json:reports/coverage.json "$@"
else
  echo "pytest-cov is not installed (pip install -r requirements-dev.txt); skipping coverage."
  rm -f reports/coverage.json
  python -m pytest -q --junitxml=reports/pytest-junit.xml "$@"
fi

python cli.py report
