"""自动取证：请求解析、分类、各项检查与结论（2026-12-05 P1-4）。"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from app.agents import auto_proof
from app.agents.auto_proof import (
    classify_vuln,
    parse_raw_request,
    proof_brief,
    run_auto_proof,
)

RAW_REQUEST = (
    "GET /api/user/1 HTTP/1.1\n"
    "Host: target.test\n"
    "Cookie: session=abc\n"
    "Accept: application/json\n"
    "\n"
)

RAW_RESPONSE = (
    "HTTP/1.1 200 OK\n"
    "Content-Type: application/json\n"
    "\n"
    '{"id":1,"name":"alice","phone":"13800000000"}'
)


def finding(**overrides):
    base = {
        "vuln_type": "unauthorized_access",
        "title": "未授权访问用户信息",
        "target_url": "https://target.test/api/user/1",
        "raw_request": RAW_REQUEST,
        "raw_response": RAW_RESPONSE,
        "poc": "curl 'https://target.test/api/user/1'",
        "description": "匿名可读取用户信息",
        "evidence": {},
    }
    base.update(overrides)
    return base


class ParseTests(unittest.TestCase):
    def test_parse_raw_request(self) -> None:
        parsed = parse_raw_request(RAW_REQUEST)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["method"], "GET")
        self.assertEqual(parsed["target"], "/api/user/1")
        self.assertEqual(parsed["headers"]["Host"], "target.test")
        self.assertEqual(parsed["body"], "")

    def test_parse_rejects_non_http(self) -> None:
        self.assertIsNone(parse_raw_request("user:pass"))


class ClassifyTests(unittest.TestCase):
    def test_classify(self) -> None:
        self.assertEqual(classify_vuln("unauthorized_access", "未授权"), "auth")
        self.assertEqual(classify_vuln("idor", "越权"), "auth")
        self.assertEqual(classify_vuln("reflected_xss", "反射型XSS"), "xss")
        self.assertEqual(classify_vuln("sql_injection", "SQL注入"), "sqli")
        self.assertEqual(classify_vuln("ssrf", "服务端请求伪造"), "ssrf")
        self.assertEqual(classify_vuln("weak_password", "弱口令"), "generic")


class AutoProofTests(unittest.TestCase):
    def _fake_send(self, authorized_text=RAW_RESPONSE.split("\n\n", 1)[1],
                   anon_status=200, anon_text=None):
        def send(req, headers=None, timeout=15.0):
            if headers is not None:
                return {"ok": True, "status": anon_status, "len": len(anon_text or authorized_text),
                        "content_type": "application/json", "text": anon_text or authorized_text}
            return {"ok": True, "status": 200, "len": len(authorized_text),
                    "content_type": "application/json", "text": authorized_text}
        return send

    def test_replay_likely(self) -> None:
        plain_request = (
            "GET /api/user/1 HTTP/1.1\nHost: target.test\nAccept: application/json\n\n"
        )
        with patch.object(auto_proof, "_send", side_effect=self._fake_send()):
            proof = run_auto_proof(finding(vuln_type="weak_password", raw_request=plain_request))
        self.assertEqual(proof["verdict"], "likely")
        self.assertEqual(proof["checks"][0]["name"], "replay")

    def test_anonymous_same_confirms(self) -> None:
        with patch.object(auto_proof, "_send", side_effect=self._fake_send()) as send:
            proof = run_auto_proof(finding())
        self.assertEqual(proof["verdict"], "confirmed")
        check = next(c for c in proof["checks"] if c["name"] == "auth_diff")
        self.assertTrue(check["same_content"])
        # 第二次调用必须去掉 Cookie
        anon_headers = send.call_args_list[1].kwargs["headers"]
        self.assertNotIn("Cookie", anon_headers)

    def test_anonymous_denied_fails(self) -> None:
        with patch.object(auto_proof, "_send", side_effect=self._fake_send(
                anon_status=401, anon_text='{"error":"unauthorized"}')):
            proof = run_auto_proof(finding())
        self.assertEqual(proof["verdict"], "failed")

    def test_xss_reflection_confirms(self) -> None:
        payload = "<script>alert(1)</script>"
        body = f"<html><body>{payload}</body></html>"
        with patch.object(auto_proof, "_send", side_effect=self._fake_send(authorized_text=body)):
            proof = run_auto_proof(finding(
                vuln_type="reflected_xss", title="反射型XSS",
                raw_response="HTTP/1.1 200 OK\nContent-Type: text/html\n\n" + body,
                poc=f"curl 'https://target.test/search?q={payload}'",
            ))
        self.assertEqual(proof["verdict"], "confirmed")
        check = next(c for c in proof["checks"] if c["name"] == "reflection")
        self.assertTrue(check["in_live"])

    def test_sqlmap_vulnerable_confirms(self) -> None:
        with patch.object(auto_proof, "_send", side_effect=self._fake_send()), \
             patch.object(auto_proof, "_run_sqlmap", return_value={"ok": True, "vulnerable": True, "output": "is vulnerable"}):
            proof = run_auto_proof(finding(vuln_type="sql_injection", title="SQL注入"))
        self.assertEqual(proof["verdict"], "confirmed")
        self.assertTrue(any(c["name"] == "sqlmap" and c.get("vulnerable") for c in proof["checks"]))

    def test_ssrf_oob_hit_confirms(self) -> None:
        with patch.object(auto_proof, "_send", side_effect=self._fake_send()), \
             patch.object(auto_proof, "_oob_check", return_value={"ok": True, "hit": True, "domain": "x.oob", "hits": 1}):
            proof = run_auto_proof(finding(vuln_type="ssrf", title="SSRF", raw_request=(
                "GET /fetch?url=http://example.com/ HTTP/1.1\nHost: target.test\n\n"
            )))
        self.assertEqual(proof["verdict"], "confirmed")
        self.assertTrue(any(c["name"] == "ssrf_oob" and c.get("hit") for c in proof["checks"]))

    def test_no_raw_request_skipped(self) -> None:
        proof = run_auto_proof(finding(raw_request="", target_url=""))
        self.assertEqual(proof["verdict"], "skipped")
        self.assertIn("error", proof)

    def test_write_finding_skipped(self) -> None:
        proof = run_auto_proof(finding(
            vuln_type="unauthorized_delete",
            title="未授权删除用户",
            poc="curl -X DELETE 'https://target.test/api/user/1'",
        ))
        self.assertEqual(proof["verdict"], "skipped")
        self.assertIn("不自动重放", proof["error"])


class BriefTests(unittest.TestCase):
    def test_brief(self) -> None:
        proof = {"verdict": "confirmed", "category": "auth", "checks": [
            {"name": "replay", "ok": True, "detail": "重放 200，提交记录 200；状态一致"},
            {"name": "auth_diff", "ok": True, "detail": "匿名访问 200，与带凭证响应相似度 100%；匿名拿到同样内容"},
        ]}
        text = proof_brief(proof)
        self.assertIn("已机械确认", text)
        self.assertIn("auth_diff", text)


if __name__ == "__main__":
    unittest.main()
