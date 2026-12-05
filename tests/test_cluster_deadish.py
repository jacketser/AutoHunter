"""同款簇 deadish 口径：冷却跳过不再自我加固（2026-12-05）。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.orchestrator import TaskRunner


def make_target(status: str = "dead", verdict: str = "", reason: str = "",
                host: str = "a.test") -> SimpleNamespace:
    return SimpleNamespace(
        status=status, verdict=verdict, dead_reason=reason, last_error="",
        host=host, url=f"https://{host}/", title="", org="",
    )


class ClusterDeadishTests(unittest.TestCase):
    def test_cooldown_skip_is_not_deadish(self) -> None:
        target = make_target("skipped", "skip_cluster_cooldown")
        self.assertFalse(TaskRunner._is_cluster_deadish(target))

    def test_real_deadish_still_counts(self) -> None:
        self.assertTrue(TaskRunner._is_cluster_deadish(make_target("dead", "no_vuln")))
        self.assertTrue(TaskRunner._is_cluster_deadish(make_target("dead", "timeout")))
        self.assertTrue(TaskRunner._is_cluster_deadish(
            make_target("dead", "", "自动收敛：多次无新增覆盖")))

    def test_config_error_is_not_deadish(self) -> None:
        target = make_target("dead", "", "LLM 请求参数不被接受，请检查模型名、协议或请求配置。")
        self.assertFalse(TaskRunner._is_cluster_deadish(target))

    def test_cluster_state_ignores_cooldown_skips(self) -> None:
        targets = [
            make_target("skipped", "skip_cluster_cooldown"),
            make_target("skipped", "skip_cluster_cooldown"),
            make_target("dead", "no_vuln"),
        ]
        state = TaskRunner._cluster_state(targets)
        self.assertEqual(state["a.test"]["deadish"], 1)

    def test_cluster_with_only_cooldown_skips_is_clean(self) -> None:
        targets = [make_target("skipped", "skip_cluster_cooldown") for _ in range(5)]
        state = TaskRunner._cluster_state(targets)
        self.assertEqual(state["a.test"]["deadish"], 0)


if __name__ == "__main__":
    unittest.main()
