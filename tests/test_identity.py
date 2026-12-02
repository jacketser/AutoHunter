"""多身份（越权/IDOR 取证）单测：身份隔离、切换、对比结论。全部离线 mock。"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.tools.executor import ToolExecutor  # noqa: E402


def _executor() -> ToolExecutor:
    return ToolExecutor("https://t.example.com")


class IdentityRegistryTests(unittest.TestCase):
    def test_set_and_list(self):
        ex = _executor()
        self.assertTrue(ex.identity_set("a", headers={"Authorization": "Bearer A"})["ok"])
        self.assertTrue(ex.identity_set("b", headers={"Authorization": "Bearer B"})["ok"])
        listing = ex.identity_list()
        names = [i["name"] for i in listing["identities"]]
        self.assertEqual(names, ["a", "b"])
        self.assertEqual(ex._active_identity, "b")

    def test_empty_name_rejected(self):
        ex = _executor()
        self.assertFalse(ex.identity_set("")["ok"])

    def test_use_unknown_identity(self):
        ex = _executor()
        ex.identity_set("a", headers={"Authorization": "Bearer A"})
        self.assertFalse(ex.identity_use("zzz")["ok"])

    def test_headers_are_isolated_per_identity(self):
        ex = _executor()
        ex.identity_set("a", headers={"Authorization": "Bearer A"})
        ex.identity_set("b", headers={"Authorization": "Bearer B"})
        ex.identity_use("a")
        self.assertEqual(ex._session_headers.get("Authorization"), "Bearer A")
        ex.identity_use("b")
        self.assertEqual(ex._session_headers.get("Authorization"), "Bearer B")

    def test_cookies_isolated_per_identity(self):
        ex = _executor()
        ex.identity_set("a", cookies={"SID": "a-session"})
        ex.identity_set("b", cookies={"SID": "b-session"})
        ex.identity_use("a")
        self.assertEqual(ex._session_cookies.get("SID"), "a-session")
        ex.identity_use("b")
        self.assertEqual(ex._session_cookies.get("SID"), "b-session")


class CompareAsTests(unittest.TestCase):
    def _fake(self, by_identity: dict):
        def fake_http(url, identity="", **kwargs):
            return by_identity[identity]
        return fake_http

    def test_requires_two_identities(self):
        ex = _executor()
        ex.identity_set("a")
        r = ex.compare_as("https://t.example.com/x", identities=["a"])
        self.assertFalse(r["ok"])

    def test_unknown_identity_rejected(self):
        ex = _executor()
        ex.identity_set("a")
        r = ex.compare_as("https://t.example.com/x", identities=["a", "zzz"])
        self.assertFalse(r["ok"])
        self.assertIn("未登记", r["error"])

    def test_identical_access_is_flagged_as_access_control_risk(self):
        ex = _executor()
        ex.identity_set("a")
        ex.identity_set("b")
        body = '{"id":2,"secret":"s2"}'
        fake = self._fake({
            "a": {"ok": True, "status_code": 200, "body": body, "body_len": len(body)},
            "b": {"ok": True, "status_code": 200, "body": body, "body_len": len(body)},
        })
        with patch.object(ex, "http_request", side_effect=fake):
            r = ex.compare_as("https://t.example.com/api?id=2", identities=["a", "b"])
        self.assertTrue(r["identical"])
        # 关键语义：两身份一致不等于安全，必须提示可能是访问控制缺失
        self.assertIn("不等于安全", r["verdict"])

    def test_denied_vs_allowed(self):
        ex = _executor()
        ex.identity_set("a")
        ex.identity_set("b")
        fake = self._fake({
            "a": {"ok": True, "status_code": 403, "body": "forbidden", "body_len": 9},
            "b": {"ok": True, "status_code": 200, "body": '{"id":2}', "body_len": 8},
        })
        with patch.object(ex, "http_request", side_effect=fake):
            r = ex.compare_as("https://t.example.com/api?id=2", identities=["a", "b"])
        self.assertFalse(r["identical"])
        self.assertIn("状态码不一致", r["verdict"])

    def test_all_failed(self):
        ex = _executor()
        ex.identity_set("a")
        ex.identity_set("b")
        fake = self._fake({
            "a": {"ok": False, "error": "boom"},
            "b": {"ok": False, "error": "boom"},
        })
        with patch.object(ex, "http_request", side_effect=fake):
            r = ex.compare_as("https://t.example.com/api", identities=["a", "b"])
        self.assertTrue(r["ok"])
        self.assertIn("全部身份请求失败", r["verdict"])


if __name__ == "__main__":
    unittest.main()
