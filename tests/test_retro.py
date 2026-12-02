"""任务复盘单测：死因归一、失败分类、结论判定、负面模式渲染与去重。"""

from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.agents import retro  # noqa: E402
from app.agents.intel import _dedup_hash  # noqa: E402


class NormalizeReasonTests(unittest.TestCase):
    def test_strips_ip_host_and_numbers(self):
        a = retro.normalize_reason("派发前探活失败：https://a.example.edu.cn 10.1.2.3:8080 超时 3 次")
        b = retro.normalize_reason("派发前探活失败：https://b.other.edu.cn 10.9.9.9:8080 超时 7 次")
        self.assertEqual(a, b)

    def test_single_digit_numbers_fold(self):
        # 「已有 3 个 / 4 个」必须聚成同一类，否则会重复沉淀
        a = retro.normalize_reason("同款系统簇已有 3 个目标打不穿")
        b = retro.normalize_reason("同款系统簇已有 4 个目标打不穿")
        self.assertEqual(a, b)

    def test_empty_reason(self):
        self.assertEqual(retro.normalize_reason(""), "")

    def test_truncated(self):
        self.assertLessEqual(len(retro.normalize_reason("x" * 500)), 80)


class ClassifyFailureTests(unittest.TestCase):
    def test_categories(self):
        cases = {
            "LLM API Key 无效": "llm",
            "派发前探活失败：死链/连接超时": "network",
            "命中 WAF 拦截 403": "waf",
            "已深挖 4 轮且本轮无新增覆盖": "deepen",
            "达到最大轮数 90 未主动结束": "budget",
            "本轮确认无可利用漏洞": "no_vuln",
            "随便什么": "other",
        }
        for reason, want in cases.items():
            self.assertEqual(retro.classify_failure(reason), want, reason)


class VerdictTests(unittest.TestCase):
    def test_no_targets(self):
        self.assertIn("还没有目标", retro._verdict_text(0, 0, 0, False))

    def test_found(self):
        self.assertIn("产出正常", retro._verdict_text(100, 5, 0, True))

    def test_llm_dominated(self):
        # LLM 失败占比高时，不能说「没洞」，要指向端点问题
        v = retro._verdict_text(100, 0, 40, True)
        self.assertIn("端点", v)

    def test_clusters_present(self):
        v = retro._verdict_text(100, 0, 0, True)
        self.assertIn("负面模式", v)


class AvoidRenderTests(unittest.TestCase):
    def _item(self, pattern, category="network", hits=1):
        return SimpleNamespace(
            payload={"pattern": pattern, "category": category},
            summary=f"{pattern}（本任务出现 3 次）",
            hit_count=hits,
        )

    def test_render_block(self):
        block = retro.render_avoid_block([self._item("连续网络失败，目标收敛")])
        self.assertIn("负面模式", block)
        self.assertIn("连续网络失败", block)

    def test_empty(self):
        self.assertEqual(retro.render_avoid_block([]), "")

    def test_dedup_hash_differs_by_pattern(self):
        """不同死因必须各自成条，不能被 profile 分支塌成一条。"""
        h1 = _dedup_hash("avoid", "a.edu.cn", {"pattern": "死因A", "category": "llm"})
        h2 = _dedup_hash("avoid", "a.edu.cn", {"pattern": "死因B", "category": "llm"})
        self.assertNotEqual(h1, h2)

    def test_dedup_hash_same_pattern(self):
        h1 = _dedup_hash("avoid", "a.edu.cn", {"pattern": "死因A", "category": "llm"})
        h2 = _dedup_hash("avoid", "a.edu.cn", {"pattern": "死因A", "category": "llm"})
        self.assertEqual(h1, h2)


class AvoidAssessTests(unittest.TestCase):
    """负面模式不能被「低价值/失败结论」规则拦掉，但太短要挡。"""

    def test_avoid_accepted(self):
        from app.agents.intel_curator import assess_intel
        res = assess_intel("avoid", "a.edu.cn",
                           {"pattern": "连续网络失败目标收敛", "category": "network"}, "摘要")
        self.assertTrue(res.ok)

    def test_avoid_too_short_rejected(self):
        from app.agents.intel_curator import assess_intel
        res = assess_intel("avoid", "a.edu.cn", {"pattern": "短", "category": "network"}, "短")
        self.assertFalse(res.ok)

    def test_unknown_kind_still_rejected(self):
        from app.agents.intel_curator import assess_intel
        res = assess_intel("whatever", "a.edu.cn", {"pattern": "xx", "category": "network"}, "x")
        self.assertFalse(res.ok)


if __name__ == "__main__":
    unittest.main()


class GlobalRetroTests(unittest.TestCase):
    """跨任务复盘：只沉淀跨任务重复 + 可行动的类别。"""

    def test_prefilter_reason_classified(self):
        # 派发前评分跳过不是 worker 失败，不能注入提示词
        self.assertEqual(
            retro.classify_failure("评分 -5 <= -5，命中低成功率特征：[LOW] +1 edu_industry"),
            "prefilter",
        )
        self.assertEqual(retro.classify_failure("敏感域名（政府/军政），自动跳过"), "prefilter")

    def test_actionable_categories(self):
        # 环境类/运维类不注入 worker
        self.assertIn("deepen", retro._ACTIONABLE_CATEGORIES)
        self.assertIn("waf", retro._ACTIONABLE_CATEGORIES)
        for bad in ("llm", "network", "other", "prefilter"):
            self.assertNotIn(bad, retro._ACTIONABLE_CATEGORIES)
