#!/usr/bin/env python3
"""Interactive local HTTP dashboard & API for b1-pii-masking-gateway."""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
ROOT_DIR = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from db_adapter import DatabaseAdapter  # noqa: E402
from gateway import MaskingGateway  # noqa: E402
from scanner import scan_database  # noqa: E402

_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Saffron Bank — B1 PII Masking Gateway</title>
<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}
textarea,select{width:100%;padding:.5rem;margin:.25rem 0}button{padding:.5rem 1rem;margin-top:.5rem}
pre{background:#f4f4f4;padding:1rem;border-radius:6px;overflow:auto}</style></head>
<body><h2>Saffron Bank — Pre-Inference Role-Aware PII Gateway</h2>
<label>User / Role:</label>
<select id="u"><option>admin_anita</option><option selected>support_ravi</option><option>analyst_kavya</option></select>
<label>Read-Only SQL Query:</label>
<textarea id="sql" rows="3">SELECT c.customer_id, c.cust_nm, c.mob_no, k.pan_no, k.aadhaar_no, a.curr_bal FROM customers c JOIN kyc_records k ON c.customer_id=k.customer_id JOIN accounts a ON c.customer_id=a.customer_id LIMIT 5</textarea>
<button onclick="runQ()">Execute Masked Query</button>
<pre id="out"></pre>
<script>
async function runQ(){
  const r = await fetch('/api/query',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({user:document.getElementById('u').value,sql:document.getElementById('sql').value})});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}
</script></body></html>"""


def run_server(db_path: Path, users_csv: Path | None, port: int = 8086) -> None:
    gw = MaskingGateway(ROOT_DIR / "config" / "masking_policy.json", ROOT_DIR / "config" / "pii_patterns.json", users_csv)
    db = DatabaseAdapter("sqlite", db_path)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/scan":
                body = json.dumps(scan_database(db, gw.detector, sample_limit=100)).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(_HTML.encode("utf-8"))

        def do_POST(self) -> None:
            if self.path != "/api/query":
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            try:
                res = gw.execute_query(db, payload["user"], payload["sql"])
                self.send_response(200)
            except Exception as exc:
                res = {"error": str(exc)}
                self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(res, default=str).encode("utf-8"))

    print(f"B1 PII Masking Gateway running on http://127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, required=True)
    ap.add_argument("--users", type=Path, default=None)
    ap.add_argument("--port", type=int, default=8086)
    a = ap.parse_args()
    run_server(a.db, a.users, a.port)
