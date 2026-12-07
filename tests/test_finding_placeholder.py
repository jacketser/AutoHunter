"""占位漏洞提交拦截（2026-12-07）。"""
from __future__ import annotations

import unittest
from unittest.mock import Mock

from app.finding_guard import filter_placeholders, is_placeholder_finding


class GuardTests(unittest.TestCase):
    def test_placeholders_detected(self) -> None:
        for title in (
            "无漏洞", "no_vuln placeholder", "N/A（无漏洞，不提交）",
            "placeholder", "占位-不提交", "占位不提交",
            "placeholder-not-submitted", "占位",
        ):
            self.assertTrue(is_placeholder_finding(title), title)

    def test_real_findings_kept(self) -> None:
        for title in (
            "未授权接口 /repairapi/dictionary/selectAccessKey 匿名泄露生产阿里云 "
            "AccessKeyId/AccessKeySecret（已差分验证为真实密钥，非占位值）",
            "上海音乐学院研究生部 WebPlus 全文检索接口 SQL 注入",
            "后台弱口令 admin/admin123 导致接管",
        ):
            self.assertFalse(is_placeholder_finding(title), title)

    def test_filter_returns_dropped_count(self) -> None:
        kept, dropped = filter_placeholders([
            {"title": "占位"},
            {"title": "SQL 注入"},
            {"title": "placeholder"},
        ])
        self.assertEqual(dropped, 2)
        self.assertEqual(len(kept), 1)


class WorkerGuardTests(unittest.TestCase):
    def test_worker_rejects_placeholder_submit(self) -> None:
        from app.agents.worker import Worker

        worker = Worker.__new__(Worker)
        worker._emit = Mock()
        res = worker._submit_finding({"title": "无漏洞", "description": ""})
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "placeholder")


if __name__ == "__main__":
    unittest.main()
