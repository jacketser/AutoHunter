"""429 限流不再触发 300 秒长冷却（2026-12-05）。"""
from __future__ import annotations

import unittest

from app.llm import health


class RateLimitCooldownTests(unittest.TestCase):
    def setUp(self) -> None:
        with health._LOCK:
            health._HEALTH.clear()

    def test_rate_limit_uses_short_cooldown(self) -> None:
        state = health.mark_provider_failed(
            "https://llm.test/v1", "demo-model", "429 too many requests", "sk-x",
            kind="rate_limit",
        )
        self.assertEqual(state["transition"], "rate_limited")
        self.assertEqual(state["transport_status"], "cooldown")
        self.assertGreaterEqual(state["cooldown_seconds"], 1)
        self.assertLessEqual(state["cooldown_seconds"], 120)
        # 限流不推进冷却阶梯，也不计入传输故障阈值
        self.assertEqual(int(state.get("cooldown_count") or 0), 0)
        self.assertEqual(int(state.get("consecutive_failures") or 0), 0)

    def test_rate_limit_honors_upstream_retry_after(self) -> None:
        state = health.mark_provider_failed(
            "https://llm.test/v1", "demo-model", "429", "sk-x",
            kind="rate_limit", retry_after=45,
        )
        self.assertEqual(state["cooldown_seconds"], 45)

    def test_rate_limit_retry_after_is_capped(self) -> None:
        state = health.mark_provider_failed(
            "https://llm.test/v1", "demo-model", "429", "sk-x",
            kind="rate_limit", retry_after=99999,
        )
        self.assertLessEqual(state["cooldown_seconds"], 120)

    def test_repeated_rate_limits_stay_short(self) -> None:
        state: dict = {}
        for _ in range(10):
            state = health.mark_provider_failed(
                "https://llm.test/v1", "demo-model", "429", "sk-x", kind="rate_limit",
            )
        self.assertLessEqual(state["cooldown_seconds"], 120)
        self.assertEqual(state["transition"], "rate_limited")

    def test_rate_limit_blocks_slot_but_shortly(self) -> None:
        health.mark_provider_failed(
            "https://llm.test/v1", "demo-model", "429", "sk-x", kind="rate_limit",
        )
        ok, slot = health.acquire_provider_slot("https://llm.test/v1", "demo-model", "sk-x")
        self.assertFalse(ok)
        self.assertEqual(slot, "cooldown")

    def test_permission_failure_still_long_cooldown(self) -> None:
        state = health.mark_provider_failed(
            "https://llm.test/v1", "demo-model", "403 no permission", "sk-x",
            kind="permission",
        )
        self.assertGreaterEqual(state["cooldown_seconds"], 3600)


if __name__ == "__main__":
    unittest.main()
