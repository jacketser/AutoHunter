"""JS 分析抓取错误归因（2026-12-12）。

目标返回 403 时不能再报成「网络不可达」，否则模型会误判成容器出网问题。
"""
from __future__ import annotations

import io
import unittest
from email.message import Message
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from app.tools.js_analyzer import collect_js_bundle


def _http_error(url: str, status: int, body: bytes) -> HTTPError:
    headers = Message()
    headers["content-type"] = "text/html; charset=utf-8"
    return HTTPError(url, status, "Forbidden", headers, io.BytesIO(body))


class FetchErrorTests(unittest.TestCase):
    def test_403_with_body_is_analyzed_not_network_claim(self) -> None:
        body = b"<html><script>var api='/api/admin/list';</script></html>" + b" " * 300
        err = _http_error("http://x.test/", 403, body)
        with patch("app.tools.js_analyzer._fetch_text", side_effect=err):
            bundle = collect_js_bundle("http://x.test/", max_depth=0, max_assets=1)
        joined = " ".join(str(e.get("error")) for e in bundle["errors"])
        self.assertIn("403", joined)
        self.assertIn("不是网络不可达", joined)
        self.assertIn("/api/admin/list", bundle["text"])

    def test_403_empty_body_reports_status(self) -> None:
        err = _http_error("http://x.test/", 403, b"")
        with patch("app.tools.js_analyzer._fetch_text", side_effect=err):
            bundle = collect_js_bundle("http://x.test/", max_depth=0, max_assets=1)
        self.assertEqual(bundle["errors"][0]["status"], 403)
        self.assertIn("http_request", bundle["errors"][0]["error"])

    def test_network_error_is_labeled(self) -> None:
        err = URLError("Name or service not known")
        with patch("app.tools.js_analyzer._fetch_text", side_effect=err):
            bundle = collect_js_bundle("http://x.test/", max_depth=0, max_assets=1)
        self.assertIn("网络不可达", bundle["errors"][0]["error"])


if __name__ == "__main__":
    unittest.main()
