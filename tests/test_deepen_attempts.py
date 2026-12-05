"""深挖台账：每轮试过的调用要能回放到下一轮 prompt。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.agents.deepen import apply_deepen, summarize_attempts
from app.agents.worker import Worker, _record_attempt


class SummarizeAttemptsTests(unittest.TestCase):
    def test_limits_and_truncates(self) -> None:
        raw = [
            {"tool": f"t{i}", "arg": "a" * 500, "ok": i % 2 == 0, "error": "e" * 300}
            for i in range(10)
        ]
        out = summarize_attempts(raw, limit=3)
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0]["tool"], "t7")
        self.assertLessEqual(len(out[0]["arg"]), 160)
        self.assertLessEqual(len(out[0]["error"]), 120)

    def test_drops_empty_calls(self) -> None:
        out = summarize_attempts([
            {"tool": "", "arg": "", "ok": True},
            {"tool": "http_request", "arg": "GET /", "ok": True},
        ])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["tool"], "http_request")

    def test_bad_input(self) -> None:
        self.assertEqual(summarize_attempts(None), [])
        self.assertEqual(summarize_attempts("x"), [])


class ApplyDeepenHistoryTests(unittest.TestCase):
    def test_preserves_previous_history(self) -> None:
        finding = SimpleNamespace(
            id="f1", dedup_key="dk1", vuln_type="idor", title="old", description="desc",
            status="pending",
        )
        tgt = SimpleNamespace(
            deepen_count=2,
            deepen_context={
                "directive": "上一轮指令",
                "round": 2,
                "coverage_count": 3,
                "history": [{"n": 1, "directive": "第一轮", "result": "未打穿"}],
            },
            status="done", assigned_worker="w", retry_count=1,
            priority_score=10.0, priority_reason="",
        )
        ok, _ = apply_deepen(None, finding, tgt, "新指令", source="ai", cap=5)
        self.assertTrue(ok)
        ctx = tgt.deepen_context
        self.assertEqual(ctx["directive"], "新指令")
        self.assertEqual(ctx["round"], 3)
        self.assertEqual(len(ctx["history"]), 2)
        self.assertEqual(ctx["history"][1]["directive"], "上一轮指令")
        self.assertEqual(ctx["history"][1]["n"], 2)

    def test_cap_blocks_and_keeps_finding(self) -> None:
        finding = SimpleNamespace(id="f1", dedup_key="dk", vuln_type="x", title="t",
                                  description="d", status="pending")
        tgt = SimpleNamespace(deepen_count=2, deepen_context=None, status="done",
                              assigned_worker="", retry_count=0,
                              priority_score=0.0, priority_reason="")
        ok, why = apply_deepen(None, finding, tgt, "dir", cap=2)
        self.assertFalse(ok)
        self.assertEqual(finding.status, "reviewed")
        self.assertIn("上限", why)


class RecordAttemptTests(unittest.TestCase):
    def test_records_failure_and_caps(self) -> None:
        attempts: list[dict] = []
        for i in range(30):
            _record_attempt(
                attempts, 1, "http_request",
                {"method": "POST", "url": f"https://a.test/{i}"},
                {"ok": False, "error": "403 Forbidden"},
            )
        self.assertEqual(len(attempts), 24)
        self.assertEqual(attempts[-1]["arg"], "POST https://a.test/29")
        self.assertFalse(attempts[-1]["ok"])
        self.assertIn("403", attempts[-1]["error"])

    def test_skips_control_tools(self) -> None:
        attempts: list[dict] = []
        _record_attempt(attempts, 1, "finish", {"verdict": "no_vuln"}, {"ok": True})
        self.assertEqual(attempts, [])


class DeepenBriefTests(unittest.TestCase):
    def test_renders_tried_attempts(self) -> None:
        worker = Worker.__new__(Worker)
        worker.target = "https://a.test"
        worker.deepen_context = {
            "directive": "打穿这个越权",
            "original_title": "IDOR",
            "original_summary": "desc",
            "history": [
                {
                    "n": 1,
                    "directive": "先拿管理员",
                    "coverage": 2,
                    "tried": [
                        {"tool": "http_request", "arg": "POST /api/admin", "ok": False,
                         "error": "403 Forbidden"},
                        {"tool": "run_shell", "arg": "curl -sk /login", "ok": True},
                    ],
                }
            ],
        }
        text = worker._deepen_brief()
        self.assertIn("第1轮", text)
        self.assertIn("已试 http_request POST /api/admin", text)
        self.assertIn("403 Forbidden", text)
        self.assertIn("已试 run_shell curl -sk /login → 成功", text)


if __name__ == "__main__":
    unittest.main()
