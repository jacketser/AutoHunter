"""硬骨头库回捞单测：复位字段、保留前情、按条件筛选。"""

from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.api.tasks import _reset_target_for_requeue  # noqa: E402


def _target(**kw) -> SimpleNamespace:
    base = dict(
        status="dead", verdict="error", assigned_worker="w1", heartbeat_at=object(),
        retry_count=3, last_error="LLM API Key 无效", dead_reason="LLM API Key 无效或无权限",
        priority_score=100.0, priority_reason="[自动深挖#2] x",
        deepen_count=2, deepen_context={"history": [{"n": 1}]},
    )
    base.update(kw)
    return SimpleNamespace(**base)


class RequeueResetTests(unittest.TestCase):
    def test_resets_terminal_fields(self):
        tgt = _target()
        reason = _reset_target_for_requeue(tgt, 50)
        self.assertEqual(tgt.status, "queued")
        self.assertEqual(tgt.verdict, "")
        self.assertEqual(tgt.assigned_worker, "")
        self.assertIsNone(tgt.heartbeat_at)
        self.assertEqual(tgt.retry_count, 0)
        self.assertEqual(tgt.last_error, "")
        self.assertEqual(tgt.dead_reason, "")
        self.assertIn("LLM", reason)

    def test_boosts_priority_and_marks_reason(self):
        tgt = _target()
        _reset_target_for_requeue(tgt, 50)
        self.assertEqual(tgt.priority_score, 150.0)
        self.assertTrue(tgt.priority_reason.startswith("[回捞] 原死因："))

    def test_keeps_deepen_history(self):
        """回捞不能把前几轮的失败台账抹掉，否则新一轮 worker 又会重走死路。"""
        tgt = _target()
        _reset_target_for_requeue(tgt, 50)
        self.assertEqual(tgt.deepen_count, 2)
        self.assertEqual(tgt.deepen_context["history"], [{"n": 1}])

    def test_falls_back_to_last_error(self):
        tgt = _target(dead_reason="", last_error="连续 3 次超时")
        reason = _reset_target_for_requeue(tgt, 0)
        self.assertIn("超时", reason)

    def test_zero_boost_keeps_score(self):
        tgt = _target(priority_score=12.5)
        _reset_target_for_requeue(tgt, 0)
        self.assertEqual(tgt.priority_score, 12.5)

    def test_reason_truncated(self):
        tgt = _target(dead_reason="x" * 500)
        _reset_target_for_requeue(tgt, 10)
        self.assertLessEqual(len(tgt.priority_reason), 300)


if __name__ == "__main__":
    unittest.main()
