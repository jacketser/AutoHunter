"""统一指纹表：情报侧与 POC 侧同源（2026-12-05）。"""
from __future__ import annotations

import unittest

from app.agents.fingerprints import FINGERPRINTS, detect, detect_ids, template_rules
from app.agents.intel import detect_fingerprints
from app.tools.fp_pocs import FINGERPRINT_RULES


class FingerprintTableTests(unittest.TestCase):
    def test_ids_unique_and_fields_present(self) -> None:
        ids = [rule["id"] for rule in FINGERPRINTS]
        self.assertEqual(len(ids), len(set(ids)))
        for rule in FINGERPRINTS:
            self.assertTrue(rule["id"])
            self.assertTrue(rule["name"])
            self.assertTrue(rule["keywords"])

    def test_template_rules_subset(self) -> None:
        self.assertLess(len(template_rules()), len(FINGERPRINTS))
        for rule in FINGERPRINT_RULES:
            self.assertTrue(rule.get("templates"))
            self.assertTrue(rule is not None)
        # jeecg 只有情报、没有模板，必须仍出现在总表里
        self.assertIn("framework_jeecg", {rule["id"] for rule in FINGERPRINTS})
        self.assertNotIn("framework_jeecg", {rule["id"] for rule in FINGERPRINT_RULES})

    def test_intel_and_poc_use_same_keywords(self) -> None:
        for blob in ("seeyon 致远", "Apache Shiro rememberMe", "wisedu authserver"):
            intel_ids = detect_ids(blob)
            self.assertTrue(intel_ids)
            self.assertEqual(detect_fingerprints(blob), intel_ids)
        # 致远在两侧都能命中
        self.assertIn("oa_seeyon", detect_ids("seeyon"))
        self.assertTrue(any(r["id"] == "oa_seeyon" for r in detect("seeyon")))

    def test_limit(self) -> None:
        self.assertLessEqual(len(detect("seeyon tongda weaver shiro", limit=2)), 2)


if __name__ == "__main__":
    unittest.main()
