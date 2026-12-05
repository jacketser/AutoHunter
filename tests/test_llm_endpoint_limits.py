"""端点级限流 + 429 自适应降速（2026-12-05）。"""
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from app.llm import ratelimit
from app.settings_service import _llm_config_from_provider


class EndpointLimitResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        ratelimit.reset()

    def test_inherits_globals_when_endpoint_unset(self) -> None:
        with patch.dict(os.environ, {"LLM_MAX_INFLIGHT": "8", "LLM_RATE_PER_SECOND": "3",
                                     "LLM_RATE_PER_MINUTE": "0"}):
            inflight, rate = ratelimit.effective_limits("ref-a")
        self.assertEqual(inflight, 8)
        self.assertAlmostEqual(rate, 3.0, places=3)

    def test_endpoint_override_inflight_and_per_minute(self) -> None:
        with patch.dict(os.environ, {"LLM_MAX_INFLIGHT": "8", "LLM_RATE_PER_SECOND": "3",
                                     "LLM_RATE_PER_MINUTE": "0"}):
            inflight, rate = ratelimit.effective_limits(
                "ref-b", max_inflight=2, rate_per_minute=15
            )
        self.assertEqual(inflight, 2)
        self.assertAlmostEqual(rate, 0.25, places=3)

    def test_endpoint_per_second_wins_when_minute_unset(self) -> None:
        with patch.dict(os.environ, {"LLM_MAX_INFLIGHT": "8", "LLM_RATE_PER_SECOND": "3",
                                     "LLM_RATE_PER_MINUTE": "0"}):
            _, rate = ratelimit.effective_limits("ref-c", rate_per_second=1.5)
        self.assertAlmostEqual(rate, 1.5, places=3)

    def test_per_minute_beats_per_second(self) -> None:
        with patch.dict(os.environ, {"LLM_MAX_INFLIGHT": "8", "LLM_RATE_PER_SECOND": "3",
                                     "LLM_RATE_PER_MINUTE": "0"}):
            _, rate = ratelimit.effective_limits(
                "ref-d", rate_per_second=1.5, rate_per_minute=30
            )
        self.assertAlmostEqual(rate, 0.5, places=3)


class AdaptiveThrottleTests(unittest.TestCase):
    def setUp(self) -> None:
        ratelimit.reset()

    def _limits(self, ref: str) -> tuple[int, float]:
        with patch.dict(os.environ, {"LLM_MAX_INFLIGHT": "8", "LLM_RATE_PER_SECOND": "3",
                                     "LLM_RATE_PER_MINUTE": "0"}):
            return ratelimit.effective_limits(ref)

    def test_rate_limit_halves_until_floor(self) -> None:
        self.assertEqual(self._limits("ref-x")[0], 8)
        ratelimit.note_rate_limited("ref-x")
        self.assertAlmostEqual(ratelimit.adaptive_factor("ref-x"), 0.5, places=3)
        self.assertEqual(self._limits("ref-x")[0], 4)
        ratelimit.note_rate_limited("ref-x")
        self.assertAlmostEqual(ratelimit.adaptive_factor("ref-x"), 0.25, places=3)
        self.assertEqual(self._limits("ref-x")[0], 2)
        for _ in range(10):
            ratelimit.note_rate_limited("ref-x")
        self.assertAlmostEqual(
            ratelimit.adaptive_factor("ref-x"),
            max(0.2, float(os.environ.get("LLM_ADAPT_MIN_FACTOR", "0.2"))),
            places=3,
        )
        self.assertGreaterEqual(self._limits("ref-x")[0], 1)

    def test_success_steps_back_up(self) -> None:
        ratelimit.note_rate_limited("ref-y")  # 0.5
        ratelimit.note_rate_limited("ref-y")  # 0.25
        for _ in range(8):
            ratelimit.note_success("ref-y")
        self.assertAlmostEqual(ratelimit.adaptive_factor("ref-y"), 0.35, places=3)

    def test_success_does_not_exceed_one(self) -> None:
        for _ in range(100):
            ratelimit.note_success("ref-z")
        self.assertAlmostEqual(ratelimit.adaptive_factor("ref-z"), 1.0, places=3)

    def test_adaptive_is_per_endpoint(self) -> None:
        ratelimit.note_rate_limited("ref-only-a")
        self.assertAlmostEqual(ratelimit.adaptive_factor("ref-only-a"), 0.5, places=3)
        self.assertAlmostEqual(ratelimit.adaptive_factor("ref-other"), 1.0, places=3)


class ProviderConfigParsingTests(unittest.TestCase):
    def test_limits_parsed_from_provider_item(self) -> None:
        config = _llm_config_from_provider(
            {
                "base_url": "https://llm.test/v1",
                "api_key": "sk-x",
                "model": "m",
                "max_inflight": "5",
                "rate_per_minute": "15",
                "rate_per_second": "0.5",
            },
            0.3,
        )
        self.assertEqual(config.max_inflight, 5)
        self.assertAlmostEqual(config.rate_per_minute, 15.0, places=3)
        self.assertAlmostEqual(config.rate_per_second, 0.5, places=3)

    def test_bad_limits_fall_back_to_zero(self) -> None:
        config = _llm_config_from_provider(
            {"base_url": "https://llm.test/v1", "api_key": "sk-x", "model": "m",
             "max_inflight": "-3", "rate_per_minute": "abc"},
            0.3,
        )
        self.assertEqual(config.max_inflight, 0)
        self.assertEqual(config.rate_per_minute, 0.0)


if __name__ == "__main__":
    unittest.main()
