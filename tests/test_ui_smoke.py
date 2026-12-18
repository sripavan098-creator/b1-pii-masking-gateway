"""Browser smoke test: the shipped UI must mask what the API masks.

Skipped when Playwright (or its Chromium build) is not installed, so a plain
``pytest`` run stays fast. CI installs it and runs this file.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

playwright = pytest.importorskip("playwright.sync_api", reason="playwright not installed")

REPO_ROOT = Path(__file__).resolve().parent.parent
RAW_CARD = re.compile(r"\b\d{16}\b")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    env = dict(os.environ)
    env.setdefault("B1_DB_PATH", str(REPO_ROOT / "data" / "saffron_bank.db"))
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "b1gate.app:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{base}/api/health", timeout=2):
                break
        except Exception:
            time.sleep(0.5)
    else:
        proc.terminate()
        pytest.fail("server did not become healthy")
    yield base
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def test_support_sees_masked_card_in_the_ui(server: str) -> None:
    from playwright.sync_api import expect

    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.goto(server, wait_until="domcontentloaded")

        page.click("button[onclick=\"loginAs('Support')\"]")
        expect(page.locator("#auth-gate")).to_be_hidden(timeout=15000)

        page.fill("#sql-input", "SELECT card_no FROM cards LIMIT 1;")
        page.click("text=Execute SQL & Analyze")

        panel = page.locator("#res-single")
        expect(panel).to_contain_text("****", timeout=20000)
        text = panel.inner_text()
        assert RAW_CARD.search(text) is None, text[:400]
        browser.close()
