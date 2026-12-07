"""LLM 自身问题不判死：目标应一直留在队列等端点恢复（2026-12-07）。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from app.orchestrator import TaskRunner
from app.schemas import Verdict


class _SessionContext:
    def __init__(self, session) -> None:
        self._session = session

    async def __aenter__(self):
        return self._session

    async def __aexit__(self, *exc) -> bool:
        return False


class LlmHoldTests(unittest.IsolatedAsyncioTestCase):
    def _make(self):
        target = SimpleNamespace(
            assigned_worker="w-1", url="https://example.invalid",
            host="example.invalid", source="manual", status="scanning",
            verdict="error", heartbeat_at=object(), last_error="",
            dead_reason="", retry_count=0, prefilter_retry_at=None,
            priority_score=0.0, deepen_count=0, task_id="task-1",
        )

        async def _get(model, pk):
            return target if pk == "target-1" else SimpleNamespace(model_config_json={})

        session = SimpleNamespace(
            get=AsyncMock(side_effect=_get), commit=AsyncMock(), add=Mock(),
        )
        runner = TaskRunner("task-1")
        runner._harvest_intel = AsyncMock()
        runner._log = AsyncMock()
        return target, session, runner

    async def test_repeated_llm_errors_never_dead(self) -> None:
        target, session, runner = self._make()
        for n in range(1, 7):
            with patch("app.orchestrator.SessionLocal", return_value=_SessionContext(session)):
                await runner._persist_worker_result("task-1", "target-1", {
                    "verdict": Verdict.error.value,
                    "findings": [],
                    "error": "LLM 调用失败: 连接超时",
                    "failure_kind": "upstream",
                })
            self.assertEqual(target.status, "queued", f"第 {n} 次 LLM 错误不应判死")
            self.assertEqual(target.verdict, "")
            self.assertEqual(target.retry_count, 0)
            self.assertIsNotNone(target.prefilter_retry_at)

    async def test_timeout_while_waiting_llm_holds(self) -> None:
        target, session, runner = self._make()
        with patch("app.orchestrator.SessionLocal", return_value=_SessionContext(session)):
            await runner._persist_worker_result("task-1", "target-1", {
                "verdict": "timeout",
                "findings": [],
                "error": "worker 空闲超时(>1800s 无新动作)，强制回收",
                "last_action": "LLM 思考中…",
            })
        self.assertEqual(target.status, "queued")
        self.assertEqual(target.retry_count, 0)
        self.assertIsNotNone(target.prefilter_retry_at)

    async def test_timeout_while_running_tool_retries_once(self) -> None:
        target, session, runner = self._make()
        with patch("app.orchestrator.SessionLocal", return_value=_SessionContext(session)):
            await runner._persist_worker_result("task-1", "target-1", {
                "verdict": "timeout",
                "findings": [],
                "error": "worker 空闲超时(>1800s 无新动作)，强制回收",
                "last_action": "$ curl -m 8 https://example.invalid",
            })
        self.assertEqual(target.status, "queued")
        self.assertEqual(target.retry_count, 1)

    async def test_provider_cooldown_also_holds(self) -> None:
        target, session, runner = self._make()
        with patch("app.orchestrator.SessionLocal", return_value=_SessionContext(session)):
            await runner._persist_worker_result("task-1", "target-1", {
                "verdict": Verdict.error.value,
                "findings": [],
                "error": "LLM 调用失败: all providers cooling",
                "failure_kind": "provider_cooldown",
                "retry_after_seconds": 17,
            })
        self.assertEqual(target.status, "queued")
        self.assertNotEqual(target.status, "dead")


if __name__ == "__main__":
    unittest.main()
