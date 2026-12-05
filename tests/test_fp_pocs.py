"""P2-7 指纹→POC 直连：匹配、模板白名单、nuclei 输出解析（2026-12-05）。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from app.tools import fp_pocs


class MatchTests(unittest.TestCase):
    def test_matches_known_systems(self) -> None:
        names = [r["name"] for r in fp_pocs.match_fingerprints("<html>Apache Shiro rememberMe</html>")]
        self.assertIn("Apache Shiro", names)
        names = [r["name"] for r in fp_pocs.match_fingerprints("GET /actuator/env 返回 404")]
        self.assertIn("Spring Boot", names)

    def test_matches_cas_family(self) -> None:
        names = [r["name"] for r in fp_pocs.match_fingerprints("wisedu authserver 统一身份认证")]
        self.assertIn("金智 / 统一认证 CAS", names)

    def test_unknown_page(self) -> None:
        self.assertEqual(fp_pocs.match_fingerprints("<html>hello world</html>"), [])

    def test_limit_rules(self) -> None:
        blob = "seeyon tongda weaver shiro"
        self.assertLessEqual(len(fp_pocs.match_fingerprints(blob, limit=2)), 2)


class ParseTests(unittest.TestCase):
    def test_parse_jsonl(self) -> None:
        line = json.dumps({
            "template-id": "CVE-2020-10199",
            "info": {"name": "Nexus RCE", "severity": "critical"},
            "matched-at": "https://t.test/service/rest",
            "extracted-results": ["admin"],
            "matcher-name": "word",
        })
        items = fp_pocs.parse_nuclei_jsonl("noise\n" + line + "\n")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["severity"], "critical")
        self.assertEqual(items[0]["extracted"], ["admin"])

    def test_ignores_garbage(self) -> None:
        self.assertEqual(fp_pocs.parse_nuclei_jsonl("not json\n{broken"), [])


class RunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        for rel in ("http/vulnerabilities/seeyon", "http/default-logins/seeyon"):
            os.makedirs(os.path.join(self.root, rel), exist_ok=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_runs_only_matched_templates(self) -> None:
        calls: list[list[str]] = []

        def runner(cmd):
            calls.append(cmd)
            return 0, json.dumps({
                "template-id": "seeyon-oa-rce",
                "info": {"name": "致远 OA RCE", "severity": "critical"},
                "matched-at": "https://t.test/",
            }) + "\n"

        with patch.object(fp_pocs, "TEMPLATE_ROOT", self.root):
            result = fp_pocs.run_fp_pocs(
                "https://t.test/",
                fetch=lambda url: "<html>Seeyon OA</html>",
                runner=runner,
            )
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["matched"]), 1)
        self.assertEqual(len(result["findings"]), 1)
        cmd = calls[0]
        self.assertIn("-u", cmd)
        self.assertIn("https://t.test/", cmd)
        self.assertIn("-rate-limit", cmd)
        self.assertTrue(any("vulnerabilities/seeyon" in part for part in cmd))

    def test_no_match_skips_nuclei(self) -> None:
        called = []

        def runner(cmd):
            called.append(cmd)
            return 0, ""

        with patch.object(fp_pocs, "TEMPLATE_ROOT", self.root):
            result = fp_pocs.run_fp_pocs(
                "https://t.test/", fetch=lambda url: "<html>plain</html>", runner=runner
            )
        self.assertEqual(result["matched"], [])
        self.assertEqual(called, [])

    def test_missing_templates_reported(self) -> None:
        with patch.object(fp_pocs, "TEMPLATE_ROOT", os.path.join(self.root, "empty")):
            result = fp_pocs.run_fp_pocs(
                "https://t.test/",
                fetch=lambda url: "<html>seeyon</html>",
                runner=lambda cmd: (0, ""),
            )
        self.assertEqual(result["findings"], [])
        self.assertTrue(result.get("skipped_templates"))

    def test_bad_url(self) -> None:
        self.assertFalse(fp_pocs.run_fp_pocs("t.test")["ok"])


if __name__ == "__main__":
    unittest.main()
