"""聚类口径与簇解冻计划（2026-12-05）。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.agents import target_cluster as tc


def row(host: str, title: str = "", org: str = "", status: str = "queued",
        verdict: str = "", reason: str = "", score: float = 0.0) -> SimpleNamespace:
    return SimpleNamespace(
        host=host, url=f"https://{host}/", title=title, org=org,
        status=status, verdict=verdict, dead_reason=reason, last_error="",
        priority_score=score, id=host, task_id="t1",
    )


class ClusterKeyTests(unittest.TestCase):
    def test_error_page_title_uses_host(self) -> None:
        for title in ("403 Forbidden", "301 Moved Permanently", "404 Not Found",
                      "502 Bad Gateway", "访问被拒绝"):
            self.assertTrue(tc.is_error_page_title(title), title)
            self.assertEqual(tc.target_cluster_key("a.shcmusic.edu.cn", title), "a.shcmusic.edu.cn")
        self.assertNotEqual(
            tc.target_cluster_key("a.shcmusic.edu.cn", "403 Forbidden"),
            tc.target_cluster_key("b.shcmusic.edu.cn", "403 Forbidden"),
        )

    def test_generic_org_ignored(self) -> None:
        key = tc.target_cluster_key(
            "jw.zzuli.edu.cn", "", "China Education and Research Network Center")
        self.assertEqual(key, "zzuli.edu.cn")

    def test_product_title_still_clusters(self) -> None:
        key = tc.target_cluster_key("jw.a.edu.cn", "作业管理平台")
        self.assertEqual(key, "a.edu.cn|作业管理平台")

    def test_normal_org_used(self) -> None:
        key = tc.target_cluster_key("x.a.edu.cn", "", "某学院")
        self.assertTrue(key.endswith("|org:某学院"))

    def test_business_title_not_error(self) -> None:
        self.assertFalse(tc.is_error_page_title("教务管理系统"))


class PlanRequeueTests(unittest.TestCase):
    def test_blocked_when_cluster_has_deadish(self) -> None:
        rows = [row("a.test", status="dead", verdict="no_vuln") for _ in range(3)]
        cands = [row("a.test", status="skipped", verdict="skip_cluster_cooldown")]
        picked, stats = tc.plan_cluster_requeue(rows + cands, cands)
        self.assertEqual(picked, [])
        self.assertEqual(stats["blocked_deadish"], 1)

    def test_eligible_when_cluster_clean(self) -> None:
        cands = [row("b.test", status="skipped", verdict="skip_cluster_cooldown")]
        picked, stats = tc.plan_cluster_requeue(cands, cands)
        self.assertEqual(len(picked), 1)
        self.assertEqual(stats["eligible"], 1)

    def test_pending_limit_blocks(self) -> None:
        rows = [row(f"u{i}.a.test", status="queued") for i in range(3)]
        cands = [row("u9.a.test", status="skipped", verdict="skip_cluster_pending")]
        picked, stats = tc.plan_cluster_requeue(rows + cands, cands)
        self.assertEqual(picked, [])
        self.assertEqual(stats["blocked_pending"], 1)

    def test_error_page_excluded_by_default(self) -> None:
        cands = [row("a.test", title="403 Forbidden", status="skipped",
                     verdict="skip_cluster_cooldown")]
        picked, stats = tc.plan_cluster_requeue(cands, cands)
        self.assertEqual(picked, [])
        self.assertEqual(stats["skipped_error_page"], 1)

    def test_error_page_included_when_asked(self) -> None:
        cands = [row("a.test", title="403 Forbidden", status="skipped",
                     verdict="skip_cluster_cooldown")]
        picked, _ = tc.plan_cluster_requeue(cands, cands, include_error_pages=True)
        self.assertEqual(len(picked), 1)

    def test_each_pick_increments_pending(self) -> None:
        cands = [row("u9.a.test", status="skipped", verdict="skip_cluster_pending"),
                 row("u8.a.test", status="skipped", verdict="skip_cluster_pending"),
                 row("u7.a.test", status="skipped", verdict="skip_cluster_pending"),
                 row("u6.a.test", status="skipped", verdict="skip_cluster_pending")]
        picked, stats = tc.plan_cluster_requeue(cands, cands, pending_limit=2)
        self.assertEqual(len(picked), 2)
        self.assertEqual(stats["blocked_pending"], 2)


if __name__ == "__main__":
    unittest.main()
