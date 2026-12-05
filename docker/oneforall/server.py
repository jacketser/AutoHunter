"""OneForAll sidecar：内网 HTTP 服务，收到域名后跑一次 OneForAll，返回 CSV 行。

只用标准库，避免额外依赖。同一时间只跑一个任务（DNS 爆破很吃资源）。
"""
from __future__ import annotations

import csv
import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = "/opt/OneForAll"
RESULTS = os.path.join(ROOT, "results")
TOKEN = os.environ.get("ONEFORALL_TOKEN", "")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
_LOCK = threading.Lock()


def _read_csv(domain: str) -> list[dict]:
    path = os.path.join(RESULTS, f"{domain}.csv")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def _is_wildcard(domain: str) -> bool:
    """随机子域能解析 → 泛解析。爆破对泛解析没有意义（全部会解析到同一个 IP 被丢弃）。"""
    probe = f"{uuid.uuid4().hex[:10]}.{domain}"
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(5)
    try:
        socket.gethostbyname(probe)
        return True
    except Exception:
        return False
    finally:
        socket.setdefaulttimeout(old)


def run_oneforall(payload: dict) -> dict:
    domain = str(payload.get("domain") or "").strip().lower()
    if not DOMAIN_RE.match(domain):
        return {"ok": False, "error": "invalid domain"}
    brute = payload.get("brute", True) is not False
    port = str(payload.get("port") or "small")
    if port not in ("small", "medium", "large"):
        port = "small"
    timeout = max(60, min(int(payload.get("timeout") or 900), 1800))

    wildcard = _is_wildcard(domain)
    brute_skipped = wildcard and brute
    if wildcard:
        brute = False

    cmd = [os.sys.executable, "oneforall.py", "--target", domain,
           "--alive", "True", "--port", port, "--fmt", "csv"]
    if not brute:
        cmd += ["--brute", "False"]
    cmd.append("run")

    started = time.time()
    try:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout after {timeout}s", "domain": domain}
    rows = _read_csv(domain)
    return {
        "ok": proc.returncode == 0,
        "domain": domain,
        "wildcard": wildcard,
        "brute_skipped": brute_skipped,
        "exit_code": proc.returncode,
        "duration": round(time.time() - started, 1),
        "csv_rows": len(rows),
        "rows": rows[:5000],
        "stderr_tail": (proc.stderr or "")[-800:],
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # 静默访问日志，避免刷屏
        pass

    def _send(self, code: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"ok": True})
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path != "/run":
            return self._send(404, {"ok": False, "error": "not found"})
        if TOKEN and self.headers.get("X-OneForAll-Token") != TOKEN:
            return self._send(401, {"ok": False, "error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._send(400, {"ok": False, "error": "bad json"})
        if not _LOCK.acquire(blocking=False):
            return self._send(429, {"ok": False, "error": "busy"})
        try:
            result = run_oneforall(payload)
        finally:
            _LOCK.release()
        return self._send(200, result)


if __name__ == "__main__":
    port = int(os.environ.get("ONEFORALL_PORT", "8765"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
