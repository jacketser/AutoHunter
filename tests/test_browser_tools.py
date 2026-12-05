"""无头浏览器工具：schema、分发、接口入库（2026-12-05 P1-3）。"""
from __future__ import annotations

import unittest

from app.agents.worker import Worker
from app.tools.browser import _is_api_request
from app.tools.schemas import BROWSER_TOOL_SCHEMAS


class BrowserSchemaTests(unittest.TestCase):
    def test_expected_tools_exist(self) -> None:
        names = {item["function"]["name"] for item in BROWSER_TOOL_SCHEMAS}
        self.assertEqual(
            names,
            {
                "browser_open",
                "browser_click",
                "browser_fill",
                "browser_eval",
                "browser_network",
                "browser_close",
            },
        )

    def test_api_request_classification(self) -> None:
        self.assertTrue(_is_api_request("POST", "https://a.test/login", "fetch"))
        self.assertTrue(_is_api_request("GET", "https://a.test/api/user/1", "document"))
        self.assertTrue(_is_api_request("GET", "https://a.test/rest/info", "other"))
        self.assertFalse(_is_api_request("GET", "https://a.test/static/app.js", "script"))
        self.assertFalse(_is_api_request("GET", "https://a.test/", "document"))


class FakeBrowser:
    def __init__(self, api=None) -> None:
        self.closed = False
        self.calls: list[tuple] = []
        self._api = api or [
            {"method": "GET", "path": "/api/user", "status": 200, "type": "xhr"},
        ]

    def open(self, url, wait_ms=1200, timeout_ms=30000):
        self.calls.append(("open", url))
        return {"ok": True, "url": url, "title": "t", "text": "x",
                "new_api": list(self._api), "request_count": 3}

    def click(self, selector, wait_ms=1200):
        self.calls.append(("click", selector))
        return {"ok": True, "url": "https://a.test/next", "title": "n", "text": "y",
                "new_api": [], "request_count": 4}

    def fill(self, selector, value, submit=False):
        self.calls.append(("fill", selector, value, submit))
        return {"ok": True, "url": "https://a.test/", "title": "t", "text": "z",
                "new_api": [], "request_count": 5}

    def eval(self, script):
        self.calls.append(("eval", script))
        return {"ok": True, "result": "1"}

    def network(self, clear=False):
        self.calls.append(("network", clear))
        return {"ok": True, "api": [], "requests": [], "count": 0}

    def close(self):
        self.closed = True


def make_worker(api=None) -> Worker:
    worker = Worker.__new__(Worker)
    worker.target = "https://a.test"
    worker._browser = FakeBrowser(api)
    worker._browser_api = []
    worker._browser_cov_sig = ""
    worker._reported_coverage = []
    worker._tool_counts = {}
    worker._emit = lambda *args, **kwargs: None
    return worker


class BrowserDispatchTests(unittest.TestCase):
    def test_open_records_api_into_coverage(self) -> None:
        worker = make_worker()
        result = worker._dispatch("browser_open", {"url": "https://a.test/"}, 1)
        self.assertTrue(result["ok"])
        self.assertIn("guidance", result)
        self.assertEqual(len(worker._reported_coverage), 1)
        record = worker._reported_coverage[0]
        self.assertEqual(record["route"], "browser")
        self.assertEqual(record["endpoints"][0]["path"], "/api/user")
        self.assertIn("前端接口", record["summary"])

    def test_duplicate_api_does_not_duplicate_coverage(self) -> None:
        worker = make_worker()
        worker._dispatch("browser_open", {"url": "https://a.test/"}, 1)
        before = len(worker._reported_coverage)
        worker._dispatch("browser_open", {"url": "https://a.test/again"}, 2)
        self.assertEqual(len(worker._reported_coverage), before)

    def test_manual_coverage_deduped_against_browser(self) -> None:
        worker = make_worker()
        worker._dispatch("browser_open", {"url": "https://a.test/"}, 1)
        result = worker._report_coverage({
            "route": "manual",
            "summary": "同一批接口",
            "endpoints": [{"method": "GET", "path": "/api/user"}],
        })
        self.assertEqual(len(worker._reported_coverage), 1)
        self.assertIn("已记录过", result.get("message", ""))

    def test_manual_coverage_with_new_endpoints_appended(self) -> None:
        worker = make_worker()
        worker._dispatch("browser_open", {"url": "https://a.test/"}, 1)
        worker._report_coverage({
            "route": "manual",
            "summary": "另一批接口",
            "endpoints": [{"method": "POST", "path": "/api/orders"}],
        })
        self.assertEqual(len(worker._reported_coverage), 2)

    def test_new_api_appends_new_coverage(self) -> None:
        worker = make_worker(api=[{"method": "GET", "path": "/api/a", "status": 200}])
        worker._dispatch("browser_open", {"url": "https://a.test/"}, 1)
        worker._browser._api = [{"method": "POST", "path": "/api/b", "status": 201}]
        worker._dispatch("browser_open", {"url": "https://a.test/b"}, 2)
        self.assertEqual(len(worker._reported_coverage), 2)
        paths = {e["path"] for e in worker._reported_coverage[-1]["endpoints"]}
        self.assertEqual(paths, {"/api/a", "/api/b"})

    def test_close_releases_browser(self) -> None:
        worker = make_worker()
        fake = worker._browser
        worker._dispatch("browser_close", {}, 1)
        self.assertTrue(fake.closed)
        self.assertIsNone(worker._browser)

    def test_arg_errors(self) -> None:
        worker = make_worker()
        self.assertFalse(worker._dispatch("browser_open", {}, 1)["ok"])
        self.assertFalse(worker._dispatch("browser_click", {}, 1)["ok"])
        self.assertFalse(worker._dispatch("browser_fill", {"value": "x"}, 1)["ok"])
        self.assertFalse(worker._dispatch("browser_eval", {}, 1)["ok"])


if __name__ == "__main__":
    unittest.main()
