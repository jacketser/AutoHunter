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



class RegisterAccountTests(unittest.TestCase):
    """注册测试账号：必须用干净会话，且不能污染已有身份。"""

    def _ex(self):
        from app.tools.executor import ToolExecutor
        ex = ToolExecutor("https://t.example.com")
        ex.identity_set("a", cookies={"SID": "main-session"})
        return ex

    def test_registers_identity_from_set_cookie(self):
        ex = self._ex()

        def fake_http(url, **kwargs):
            # 注册时用的是干净 jar，这里断言没带主账号 cookie
            assert "main-session" not in str(ex._session_headers)
            assert all(e["value"] != "main-session" for e in ex._cookie_jar)
            ex._put_cookie_entry("SID", "new-session", domain="t.example.com", path="/")
            return {"ok": True, "status_code": 200, "body": "ok"}

        with patch.object(ex, "http_request", side_effect=fake_http):
            r = ex.register_account("b", "https://t.example.com/register", data="u=SRC_TEST_x")
        self.assertTrue(r["ok"])
        self.assertEqual(r["identity"], "b")
        # 主账号未被污染，新身份独立
        self.assertEqual(ex._identities["a"]["jar"][0]["value"], "main-session")
        self.assertEqual(ex._identities["b"]["jar"][0]["value"], "new-session")

    def test_no_session_returns_error(self):
        ex = self._ex()
        with patch.object(ex, "http_request", return_value={"ok": True, "status_code": 200, "body": "registered"}):
            r = ex.register_account("b", "https://t.example.com/register")
        self.assertFalse(r["ok"])
        self.assertIn("没拿到任何会话", r["error"])

    def test_requires_identity_and_url(self):
        ex = self._ex()
        self.assertFalse(ex.register_account("", "https://t.example.com/r")["ok"])
        self.assertFalse(ex.register_account("b", "")["ok"])


class BindingSplitTests(unittest.TestCase):
    """任务里绑了多个账号时，要拆成彼此独立的身份，而不是合并成一个。"""

    def test_each_binding_becomes_separate_context(self):
        from app.agents import auth_bootstrap

        bindings = [
            {"target": "t.example.com", "cookie": "SID=a-session"},
            {"target": "t.example.com", "authorization": "Bearer token-b"},
        ]
        ctxs = auth_bootstrap.match_auth_contexts_each("https://t.example.com/", bindings)
        self.assertEqual(len(ctxs), 2)
        self.assertEqual(ctxs[0]["cookies"].get("SID"), "a-session")
        self.assertEqual(ctxs[1]["headers"].get("Authorization"), "Bearer token-b")

    def test_merged_match_would_lose_separation(self):
        from app.agents import auth_bootstrap

        bindings = [
            {"target": "*", "cookie": "SID=a-session"},
            {"target": "*", "authorization": "Bearer token-b"},
        ]
        merged = auth_bootstrap.match_auth_to_target("https://t.example.com/", bindings)
        self.assertTrue(merged.matched)
        # 合并上下文里两个凭证混在一起 —— 所以多身份必须用 match_auth_contexts_each
        self.assertIn("SID", merged.context.get("cookies") or {})
        self.assertIn("Authorization", merged.context.get("headers") or {})


class WorkerBoundIdentityTests(unittest.TestCase):
    """worker 启动时把任务绑定的多个账号登记成身份。"""

    def _worker(self, meta):
        from app.agents.worker import Worker

        w = Worker.__new__(Worker)
        w.target_meta = meta
        w.on_event = lambda kind, data: None
        w._emit = lambda kind, **data: None
        calls = []

        class _Ex:
            def identity_set(self, name, cookies=None, headers=None, activate=True):
                calls.append({"name": name, "cookies": cookies or {}, "headers": headers or {}})
                return {"ok": True}

        w.executor = _Ex()
        return w, calls

    def test_registers_primary_as_a_and_extras_as_b(self):
        w, calls = self._worker({
            "user_auth": {"cookies": {"SID": "main"}, "headers": {}},
            "auth_extra": [{"cookies": {"SID": "second"}, "headers": {}, "binding_target": "x"}],
        })
        w._register_bound_identities()
        names = [c["name"] for c in calls]
        self.assertEqual(names, ["a", "b"])
        self.assertEqual(calls[0]["cookies"]["SID"], "main")
        self.assertEqual(calls[1]["cookies"]["SID"], "second")

    def test_no_extra_does_nothing(self):
        w, calls = self._worker({"user_auth": {"cookies": {"SID": "main"}}, "auth_extra": []})
        w._register_bound_identities()
        self.assertEqual(calls, [])

    def test_extras_without_session_are_skipped(self):
        w, calls = self._worker({
            "user_auth": {},
            "auth_extra": [{"username": "u", "password": "p", "cookies": {}, "headers": {}}],
        })
        w._register_bound_identities()
        self.assertEqual(calls, [])
