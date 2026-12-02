"""worker 韧性相关单测：错误归因、端点长冷却、轮次自适应、覆盖去重、深挖台账注入。

这些行为对应 2026-12-02 的数据结论：
- 59% 目标撞 llm_provider_failed；
- 深挖第 4 轮起出洞率 0.9%；
- coverage_reported 累积 7463 条。
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.agents.worker import Worker  # noqa: E402
from app.llm import health  # noqa: E402
from app.llm.client import _classify_error  # noqa: E402
from app.llm.preflight import _classify as preflight_classify  # noqa: E402


class _FakeHTTPError(Exception):
    """模拟 SDK 抛出的 HTTP 错误：str(e) 里带上游原始 body。"""

    def __init__(self, text: str):
        super().__init__(text)
        self.response = None


class ErrorClassificationTests(unittest.TestCase):
    def test_marketplace_no_sellers_is_upstream_not_invalid_request(self):
        raw = (
            "Error code: 404 - {'error': {'message': \"No marketplace sellers currently meet "
            "the minimum 60% estimated discount for 'deepseek-v3'\", 'type': 'invalid_request_error'}}"
        )
        err = _classify_error(_FakeHTTPError(raw))
        self.assertEqual(err.kind, "upstream")
        self.assertIn("无货", str(err))

    def test_group_permission_denied_is_permission_not_blocked(self):
        raw = (
            "Error code: 403 - {'error': {'code': '', 'message': 'No permission to access group vip',"
            " 'type': 'new_api_error'}}"
        )
        err = _classify_error(_FakeHTTPError(raw))
        self.assertEqual(err.kind, "permission")
        self.assertIn("无权访问", str(err))

    def test_generic_400_still_invalid_request(self):
        err = _classify_error(_FakeHTTPError("Error code: 400 - invalid_request: missing field foo"))
        self.assertEqual(err.kind, "invalid_request")


class PreflightClassifyTests(unittest.TestCase):
    def test_no_sellers_is_soft_fail(self):
        kind, reason = preflight_classify(404, "No marketplace sellers currently meet the minimum 90%")
        self.assertEqual(kind, "upstream")
        self.assertIn("无货", reason)

    def test_permission_is_hard_fail(self):
        kind, _ = preflight_classify(403, "No permission to access group vip")
        self.assertEqual(kind, "permission")

    def test_ok(self):
        self.assertEqual(preflight_classify(200, "{}")[0], "ok")


class ProviderHealthTests(unittest.TestCase):
    def setUp(self):
        health._HEALTH.clear()

    def tearDown(self):
        health._HEALTH.clear()

    def test_permission_failure_longs_cools_endpoint(self):
        state = health.mark_provider_failed(
            "https://perm.invalid/v1", "m", "No permission to access group vip",
            "k", "openai_chat", kind="permission",
        )
        self.assertEqual(state["transition"], "permission_denied")
        self.assertEqual(state["status"], "cooldown")
        self.assertGreaterEqual(state["cooldown_seconds"], 60)
        allowed, reason = health.acquire_provider_slot(
            "https://perm.invalid/v1", "m", "k", "openai_chat", owner="w1"
        )
        self.assertFalse(allowed)
        self.assertEqual(reason, "cooldown")

    def test_invalid_request_does_not_cool_endpoint(self):
        state = health.mark_provider_failed(
            "https://ok.invalid/v1", "m", "bad params", "k", "openai_chat", kind="invalid_request",
        )
        self.assertEqual(state["transition"], "request_rejected")
        allowed, _ = health.acquire_provider_slot(
            "https://ok.invalid/v1", "m", "k", "openai_chat", owner="w1"
        )
        self.assertTrue(allowed)


def _bare_worker() -> Worker:
    worker = Worker.__new__(Worker)
    worker.deepen_context = None
    return worker


class AdaptiveRoundTests(unittest.TestCase):
    def test_no_history_keeps_budget(self):
        worker = _bare_worker()
        self.assertEqual(worker._adaptive_rounds(90, 45), (90, 45))

    def test_barren_history_shrinks_budget(self):
        worker = _bare_worker()
        worker.deepen_context = {"history": [
            {"n": 1, "directive": "x", "coverage": 0},
            {"n": 2, "directive": "y", "coverage": 0},
        ]}
        max_rounds, soft_rounds = worker._adaptive_rounds(90, 45)
        # 空转 2 轮打七折；用 int() 截断，90*0.7 的浮点结果是 62.999… → 62
        self.assertEqual(max_rounds, 62)
        self.assertEqual(soft_rounds, 31)

    def test_three_barren_rounds_halves_budget(self):
        worker = _bare_worker()
        worker.deepen_context = {"history": [
            {"n": 1, "coverage": 0}, {"n": 2, "coverage": 0}, {"n": 3, "coverage": 0},
        ]}
        self.assertEqual(worker._adaptive_rounds(90, 45), (45, 22))

    def test_productive_history_keeps_budget(self):
        worker = _bare_worker()
        worker.deepen_context = {"history": [
            {"n": 1, "coverage": 3}, {"n": 2, "coverage": 2},
        ]}
        self.assertEqual(worker._adaptive_rounds(90, 45), (90, 45))


class DeepenBriefTests(unittest.TestCase):
    def test_history_is_injected(self):
        worker = _bare_worker()
        worker.target = "https://a.example"
        worker.deepen_context = {
            "directive": "去打个穿 /api/x",
            "original_title": "未授权访问",
            "history": [
                {"n": 1, "directive": "试 /login 弱口令", "coverage": 0},
                {"n": 2, "directive": "试 dwr 枚举", "coverage": 2},
            ],
        }
        brief = worker._deepen_brief()
        self.assertIn("前几轮已经试过", brief)
        self.assertIn("试 /login 弱口令", brief)
        self.assertIn("第2轮", brief)

    def test_no_history_no_block(self):
        worker = _bare_worker()
        worker.target = "https://a.example"
        worker.deepen_context = {"directive": "x", "original_title": "t"}
        self.assertNotIn("前几轮已经试过", worker._deepen_brief())


class CoverageDedupeTests(unittest.TestCase):
    def _worker(self):
        worker = _bare_worker()
        worker._reported_coverage = []
        worker._coverage_sigs = set()
        worker.target_meta = {}
        worker.on_event = lambda kind, data: None
        return worker

    @staticmethod
    def _args():
        return {
            "route": "auth",
            "summary": "测了登录接口",
            "endpoints": [{"method": "post", "path": "/api/login", "status": "200"}],
        }

    def test_duplicate_coverage_is_skipped(self):
        worker = self._worker()
        first = worker._report_coverage(self._args())
        second = worker._report_coverage(self._args())
        self.assertEqual(len(worker._reported_coverage), 1)
        self.assertIn("无需重复上报", second["message"])
        self.assertTrue(first["ok"])

    def test_new_endpoint_still_recorded(self):
        worker = self._worker()
        worker._report_coverage(self._args())
        args = self._args()
        args["endpoints"] = [{"method": "get", "path": "/api/user/list", "status": "200"}]
        worker._report_coverage(args)
        self.assertEqual(len(worker._reported_coverage), 2)


if __name__ == "__main__":
    unittest.main()


class PreflightCacheTests(unittest.IsolatedAsyncioTestCase):
    """预检结果短时缓存：前端展示 + 启动不应触发两次真实探测。"""

    async def test_second_call_reuses_cache(self):
        from unittest.mock import AsyncMock, patch

        from app.llm import preflight as pf

        pf._CACHE.clear()
        task = type("T", (), {"id": "task-cache-1"})()
        fake = {"ok": True, "blocking": False, "reason": "1/1 可用", "items": [{"ok": True}]}
        with patch.object(pf, "_preflight_uncached", AsyncMock(return_value=fake)) as mocked:
            first = await pf.preflight_task(task)
            second = await pf.preflight_task(task)
        self.assertEqual(mocked.await_count, 1)
        self.assertEqual(first["ok"], second["ok"])

    async def test_refresh_bypasses_cache(self):
        from unittest.mock import AsyncMock, patch

        from app.llm import preflight as pf

        pf._CACHE.clear()
        task = type("T", (), {"id": "task-cache-2"})()
        fake = {"ok": False, "blocking": True, "reason": "x", "items": []}
        with patch.object(pf, "_preflight_uncached", AsyncMock(return_value=fake)) as mocked:
            await pf.preflight_task(task)
            await pf.preflight_task(task, refresh=True)
        self.assertEqual(mocked.await_count, 2)
