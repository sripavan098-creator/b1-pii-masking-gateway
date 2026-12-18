#!/usr/bin/env python3
"""Build the organiser-facing submission zip: <TeamID>_<UsecaseID>.zip.

    python scripts/package_submission.py --team-id ZE2KH01 --usecase-id BFSI01
    python scripts/package_submission.py --team-id ZE2KH01 --usecase-id BFSI01 --verify

The archive is built from a fresh clone of the GitHub remote (not the working tree), so
untracked or half-saved files cannot reach the judges. Layout, as required by the
organisers:

    README.md
    .gitignore
    FULL_CODE/            every tracked file of the repository
    submission/           only when --outputs DIR is given

Excluded: VCS metadata, virtualenvs, caches, logs, build output, local agent state and
anything gitignored. The archive is scanned for credentials before it is written.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIRS = {
    ".git",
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
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".zip", ".log", ".sql.gz"}
EXCLUDED_NAMES = {".env", ".DS_Store", ".coverage", "b1gate_audit.jsonl"}

SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
# Assignment-shaped hits are only meaningful outside tests and placeholders.
ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(api_key|secret|password|passcode)\b\s*[:=]\s*[\"']([^\"'<]{12,})[\"']"
)
PLACEHOLDER_HINTS = ("replace", "example", "dummy", "your-", "test_", "changeme", "xxx")
SCAN_SUFFIXES = {".py", ".json", ".md", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".txt", ".sh", ".env"}


def clone_remote(dest: Path) -> str:
    """Clone the origin remote shallowly; returns the URL used with credentials stripped."""
    url = subprocess.run(
        ["git", "remote", "get-url", "origin"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    ).stdout.strip()
    display = re.sub(r"//[^@/]+@", "//", url)
    try:
        subprocess.run(["git", "clone", "--depth", "1", "--quiet", url, str(dest)], check=True)
        return display
    except subprocess.CalledProcessError:
        # Offline fallback: HEAD's committed tree is exactly what a clone would deliver.
        tar = dest.parent / "head.tar"
        with tar.open("wb") as handle:
            subprocess.run(["git", "archive", "HEAD"], cwd=REPO_ROOT, stdout=handle, check=True)
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "-xf", str(tar), "-C", str(dest)], check=True)
        tar.unlink()
        return f"{display} (offline: exported from HEAD)"


def wanted(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    if any(part in EXCLUDED_DIRS for part in rel.parts):
        return False
    if path.name in EXCLUDED_NAMES or path.suffix in EXCLUDED_SUFFIXES:
        return False
    if path.name.startswith("WhatsApp "):
        return False
    return True


def stage(source: Path, stage_dir: Path, outputs: Path | None) -> list[Path]:
    code_dir = stage_dir / "FULL_CODE"
    files: list[Path] = []
    for path in sorted(source.rglob("*")):
        if not path.is_file() or not wanted(path, source):
            continue
        target = code_dir / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        files.append(target)

    for name in ("README.md", ".gitignore"):
        src = source / name
        if src.exists():
            shutil.copy2(src, stage_dir / name)

    if outputs is not None and outputs.exists():
        shutil.copytree(outputs, stage_dir / "submission")
        files.extend(p for p in (stage_dir / "submission").rglob("*") if p.is_file())
    return files


def scan_for_secrets(files: list[Path]) -> list[str]:
    hits: list[str] = []
    for path in files:
        if path.suffix.lower() not in SCAN_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                line = text[: match.start()].count("\n") + 1
                hits.append(f"{path}:{line}: {match.group(0)[:60]}")
        if "tests" in path.parts:
            continue
        for match in ASSIGNMENT_PATTERN.finditer(text):
            value = match.group(2).lower()
            if any(hint in value for hint in PLACEHOLDER_HINTS):
                continue
            line = text[: match.start()].count("\n") + 1
            hits.append(f"{path}:{line}: {match.group(0)[:60]}")
    return hits


def write_zip(stage_dir: Path, zip_path: Path) -> int:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(stage_dir.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(stage_dir).as_posix())
    return len(zipfile.ZipFile(zip_path).namelist())


def verify(zip_path: Path) -> bool:
    """Extract and run the suite plus the self-test exactly as a judge would."""
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(tmp)
        code = Path(tmp) / "FULL_CODE"
        print(f"\nverify: extracted {zip_path.name}")
        ok = True
        for cmd in (["python3", "-m", "pytest", "-q"], ["python3", "cli.py", "selftest"]):
            proc = subprocess.run(cmd, cwd=code, capture_output=True, text=True)
            tail = (proc.stdout.strip().splitlines() or ["<no output>"])[-1]
            print(f"  {'PASS' if proc.returncode == 0 else 'FAIL'}  {' '.join(cmd)}  -> {tail}")
            ok = ok and proc.returncode == 0
        return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Build <TeamID>_<UsecaseID>.zip from a fresh clone.")
    parser.add_argument(
        "--team-id", default=os.environ.get("B1_TEAM_ID", "TEAMID"), help="assigned team id, e.g. ZE2KH01"
    )
    parser.add_argument("--usecase-id", default="BFSI01", help="use case id, e.g. BFSI01")
    parser.add_argument("--outputs", type=Path, default=None, help="folder of prediction/output files")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "dist", help="where to write the zip")
    parser.add_argument("--source", type=Path, default=None, help="use this tree instead of cloning")
    parser.add_argument("--verify", action="store_true", help="extract and run pytest + selftest")
    args = parser.parse_args()

    zip_path = args.out / f"{args.team_id}_{args.usecase_id}.zip"
    if args.team_id == "TEAMID":
        print("warning: --team-id not given, using placeholder name TEAMID_BFSI01.zip", file=sys.stderr)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        if args.source:
            source, origin = args.source, str(args.source)
        else:
            source = tmp_path / "repo"
            origin = clone_remote(source)
        print(f"source: {origin}")
        stage_dir = tmp_path / "stage"
        files = stage(source, stage_dir, args.outputs)

        hits = scan_for_secrets(files)
        if hits:
            print("refusing to package: credential-shaped strings found", file=sys.stderr)
            for hit in hits:
                print(f"  {hit}", file=sys.stderr)
            return 2

        count = write_zip(stage_dir, zip_path)
        code_files = sum(1 for f in files if "FULL_CODE" in f.parts)

    size_mb = zip_path.stat().st_size / (1024 * 1024)
    print(f"\nwrote {zip_path}  ({count} entries, {size_mb:.1f} MiB)")
    print("  README.md")
    print("  .gitignore")
    print(f"  FULL_CODE/   ({code_files} files)")
    if args.outputs:
        print("  submission/")
    print(f"\nList contents with: unzip -l {zip_path}")

    if args.verify and not verify(zip_path):
        print("verification failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
