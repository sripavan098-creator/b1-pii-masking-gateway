#!/usr/bin/env python3
"""Build the submission zip in dist/ (no external `zip` binary required).

    python scripts/package_submission.py

Excluded: VCS metadata, virtualenvs, caches, database files, logs, backups, the
organizers' PDFs and any local .env. Everything needed to run the project is included,
including data/sample/*.csv and reports/.
"""

from __future__ import annotations

import os
import sys
import time
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "dist"

EXCLUDED_DIRS = {
    ".git",
    ".github",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    ".openhands",
    "logs",
    "backups",
}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".zip", ".pdf", ".log"}
EXCLUDED_NAMES = {".env", ".DS_Store", "b1gate_audit.jsonl"}


def is_included(path: Path) -> bool:
    rel = path.relative_to(REPO_ROOT)
    if any(part in EXCLUDED_DIRS for part in rel.parts):
        return False
    if path.name in EXCLUDED_NAMES:
        return False
    if path.suffix in EXCLUDED_SUFFIXES:
        # Keep only a real dataset (the official dump); demo databases are regenerated.
        if not (rel.as_posix() == "data/saffron_bank.db" and path.stat().st_size > 10 * 1024 * 1024):
            return False
    if path.name.startswith("WhatsApp "):
        return False
    return path.is_file()


def collect() -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for name in sorted(filenames):
            candidate = Path(dirpath) / name
            if is_included(candidate):
                files.append(candidate)
    return files


def main() -> None:
    files = collect()
    required = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "requirements.txt",
        REPO_ROOT / "cli.py",
        REPO_ROOT / "data" / "sample" / "customers.csv",
        REPO_ROOT / "reports" / "TEST_REPORT.md",
        REPO_ROOT / "reports" / "SECURITY_VERIFICATION.md",
        REPO_ROOT / "reports" / "DATA_PROFILE.md",
    ]
    missing = [str(p.relative_to(REPO_ROOT)) for p in required if not p.exists()]
    if missing:
        print("Refusing to package — missing required files:")
        for item in missing:
            print(f"  - {item}")
        print("\nRun `./scripts/run_reports.sh` first.")
        raise SystemExit(1)

    DIST_DIR.mkdir(exist_ok=True)
    archive = DIST_DIR / time.strftime("b1gate-zenith26-%Y%m%d-%H%M.zip")
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        for path in files:
            bundle.write(path, path.relative_to(REPO_ROOT).as_posix())

    size_mb = archive.stat().st_size / (1024 * 1024)
    print(f"{archive.relative_to(REPO_ROOT)}  ({len(files)} files, {size_mb:.2f} MB)")
    by_top: dict[str, int] = {}
    for path in files:
        top = path.relative_to(REPO_ROOT).parts[0]
        by_top[top] = by_top.get(top, 0) + 1
    for top, count in sorted(by_top.items()):
        print(f"  {top:<24} {count:>4} files")
    print("\nUpload this zip to Drive and keep the GitHub repository public.")
    print("Verify locally with: unzip -l " + str(archive.relative_to(REPO_ROOT)))


if __name__ == "__main__":
    sys.exit(main())
