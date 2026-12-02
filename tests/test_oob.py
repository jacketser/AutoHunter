"""OOB 带外验证客户端单测（全部离线，不打真实网络）。"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.tools.oob import OobError, OobSession  # noqa: E402


class _FakeResp:
    def __init__(self, text: str, status: int = 200):
        self.text = text
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeClient:
    """按 URL 依次返回预设响应。"""

    def __init__(self, domain: str, records: list):
        self.domain = domain
        self.records = records
        self.calls = 0

    def get(self, url, params=None):
        self.calls += 1
        if url.endswith("/getdomain.php"):
            return _FakeResp(self.domain)
        return _FakeResp(json.dumps(self.records, ensure_ascii=False))

    def close(self):
        pass


def _session(client) -> OobSession:
    s = OobSession()
    s._client = client
    return s


class OobCreateTests(unittest.TestCase):
    def test_create_returns_domain(self):
        s = _session(_FakeClient("abc123.dnslog.cn", []))
        self.assertEqual(s.create(), "abc123.dnslog.cn")

    def test_create_rejects_garbage(self):
        s = _session(_FakeClient("<html>error</html>", []))
        with self.assertRaises(OobError):
            s.create()


class OobPollTests(unittest.TestCase):
    def _ready(self, records):
        s = _session(_FakeClient("abc123.dnslog.cn", records))
        s.create()
        return s

    def test_poll_returns_own_domain_hits(self):
        s = self._ready([
            ["abc123.dnslog.cn", "1.1.1.1", "2026-12-02 20:00:00"],
            ["ssrf.abc123.dnslog.cn", "203.0.113.9", "2026-12-02 20:00:05"],
        ])
        hits = s.poll()
        # 基础域名被预置为已见，只应返回子域那条
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["host"], "ssrf.abc123.dnslog.cn")
        self.assertEqual(hits[0]["ip"], "203.0.113.9")

    def test_poll_dedupes_repeated_records(self):
        s = self._ready([["a.abc123.dnslog.cn", "1.1.1.1", "t"]])
        self.assertEqual(len(s.poll()), 1)
        self.assertEqual(len(s.poll()), 0)

    def test_poll_ignores_foreign_domains(self):
        s = self._ready([["evil.other.net", "1.1.1.1", "t"]])
        self.assertEqual(s.poll(), [])

    def test_poll_tolerates_bad_json(self):
        s = _session(_FakeClient("abc123.dnslog.cn", []))
        s.create()
        s._client.records = None
        s._client.get = lambda url, params=None: _FakeResp("not json")
        self.assertEqual(s.poll(), [])

    def test_poll_before_create_raises(self):
        s = _session(_FakeClient("abc123.dnslog.cn", []))
        with self.assertRaises(OobError):
            s.poll()


class SchemaMountTests(unittest.TestCase):
    def test_oob_tools_in_worker_toolset(self):
        from app.tools.schemas import OOB_TOOL_SCHEMAS, TOOL_SCHEMAS

        names = {t["function"]["name"] for t in TOOL_SCHEMAS + OOB_TOOL_SCHEMAS}
        self.assertIn("oob_new", names)
        self.assertIn("oob_poll", names)


if __name__ == "__main__":
    unittest.main()
