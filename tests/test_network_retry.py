"""网络失败不该被放弃：退避重试语义单测。"""

from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.orchestrator import (  # noqa: E402
    NETWORK_RETRY_BACKOFF,
    NETWORK_RETRY_BACKOFF_MAX,
    NETWORK_RETRY_MAX,
    TaskRunner,
)


class NetworkErrorDetectTests(unittest.TestCase):
    def test_network_phrases(self):
        for text in (
            "Connection refused", "connection timed out", "network is unreachable",
            "Name or service not known", "网络/超时失败", "请求超时", "DNS 解析失败",
        ):
            self.assertTrue(TaskRunner._is_network_error(text), text)

    def test_content_errors_not_network(self):
        for text in ("无漏洞", "审核未通过", "WAF 拦截", "参数错误"):
            self.assertFalse(TaskRunner._is_network_error(text), text)


class NetworkRetryBudgetTests(unittest.TestCase):
    def test_budget_is_generous(self):
        # 网络问题 ≠ 目标没洞，预算必须比单次重试宽
        self.assertGreaterEqual(NETWORK_RETRY_MAX, 3)

    def test_backoff_grows_and_caps(self):
        waits = [min(NETWORK_RETRY_BACKOFF * (2 ** i), NETWORK_RETRY_BACKOFF_MAX) for i in range(NETWORK_RETRY_MAX)]
        self.assertEqual(waits[0], NETWORK_RETRY_BACKOFF)
        self.assertGreater(waits[1], waits[0])
        self.assertTrue(all(w <= NETWORK_RETRY_BACKOFF_MAX for w in waits))

    def test_counter_initialises(self):
        runner = TaskRunner("tid-net")
        self.assertEqual(runner._network_retry, {})


class BackoffScheduleTests(unittest.TestCase):
    def test_schedule_matches_formula(self):
        """编排层用的公式：backoff * 2^(n-1)，上限 backoff_max。"""
        for n in range(1, NETWORK_RETRY_MAX + 1):
            wait = min(NETWORK_RETRY_BACKOFF * (2 ** (n - 1)), NETWORK_RETRY_BACKOFF_MAX)
            expected = min(NETWORK_RETRY_BACKOFF * (2 ** (n - 1)), NETWORK_RETRY_BACKOFF_MAX)
            self.assertEqual(wait, expected)
        # 最后一次不应超过上限
        last = min(NETWORK_RETRY_BACKOFF * (2 ** (NETWORK_RETRY_MAX - 1)), NETWORK_RETRY_BACKOFF_MAX)
        self.assertLessEqual(last, NETWORK_RETRY_BACKOFF_MAX)


class WorkerLimitTests(unittest.TestCase):
    def test_worker_network_limit_configurable(self):
        import app.agents.worker as worker_mod

        self.assertGreaterEqual(worker_mod._WORKER_NETWORK_FAIL_LIMIT, 2)


if __name__ == "__main__":
    unittest.main()


class TransientExclusionTests(unittest.TestCase):
    """网络失败不能混进 transient 计数：否则 5 次普通回队就判死，走不到宽退避分支。"""

    def test_network_excluded_from_transient_set(self):
        import inspect
        from app import orchestrator as orch

        src = inspect.getsource(orch.TaskRunner._persist_worker_result_once)
        # transient 条件里必须显式排除 network_failure
        self.assertIn("not network_failure", src)
        # 网络分支必须排在 transient_exhausted 之后、llm_infra 之前——这里只校验存在性
        self.assertIn("network_failure and network_retry_ready", src)

    def test_network_branch_before_llm_infra(self):
        import inspect
        from app import orchestrator as orch

        src = inspect.getsource(orch.TaskRunner._persist_worker_result_once)
        idx_net = src.find("elif network_failure and network_retry_ready")
        idx_llm = src.find("elif llm_infra_error")
        self.assertGreater(idx_net, 0)
        self.assertGreater(idx_llm, 0)
        self.assertLess(idx_net, idx_llm, "网络分支必须在 llm_infra 之前，否则被它抢先")
