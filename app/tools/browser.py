"""无头浏览器会话：JS 渲染、交互、网络抓包、页面上下文执行 JS。

为什么需要它：教育行业大量统一认证/门户是 SPA 或 JS 跳转（CAS、OAuth、前端签名），
纯 HTTP 只能看到一半流程——真实接口在 XHR 里，签名逻辑在页面 JS 里。
这个模块让 worker 打开真实页面、点/填/执行 JS，并把 XHR/fetch 接口抓出来。

设计约束：
- 每个 worker 一个浏览器实例，懒启动、结束即关（避免常驻吃内存）；
- 只做「看」和「点」，不做批量爬取；每次调用都有超时；
- 抓包只保留方法/URL/状态/类型，不存响应体（响应体走 http_request 取证）。
"""
from __future__ import annotations

import json
import os
import threading
from typing import Any
from urllib.parse import urlsplit

_LAUNCH_ARGS = [
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--ignore-certificate-errors",
    "--disable-blink-features=AutomationControlled",
]
_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
_API_HINTS = ("/api/", "/rest/", "/graphql", "/ajax", "/rpc/")
_MAX_REQUESTS = 200
_MAX_TEXT = 2400


def _candidate_executables() -> list[str]:
    paths: list[str] = []
    env = (os.environ.get("AH_BROWSER_EXECUTABLE") or "").strip()
    if env:
        paths.append(env)
    for path in (
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
    ):
        if os.path.exists(path) and path not in paths:
            paths.append(path)
    return paths


def _is_api_request(method: str, url: str, resource_type: str) -> bool:
    if resource_type in ("xhr", "fetch"):
        return True
    path = urlsplit(url).path.lower()
    return any(hint in path for hint in _API_HINTS)


def _truncate(value: Any, limit: int) -> str:
    if isinstance(value, (dict, list)):
        try:
            text = json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            text = str(value)
    else:
        text = str(value or "")
    return text[:limit]


class BrowserSession:
    """一个 worker 一个会话；所有方法都返回 dict（ok/error），不抛异常给工具层。"""

    def __init__(self) -> None:
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._requests: list[dict[str, Any]] = []
        self._seen: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    # ---------- 生命周期 ----------

    def available(self) -> tuple[bool, str]:
        try:
            import playwright  # noqa: F401
        except Exception as exc:  # pragma: no cover - 镜像未装时才会走到
            return False, f"未安装 playwright：{exc}"
        return True, ""

    def ensure(self) -> None:
        if self._browser is not None:
            return
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        last_error: Exception | None = None
        candidates: list[str | None] = list(_candidate_executables()) or [None]
        for exe in candidates:
            try:
                kwargs: dict[str, Any] = {"headless": True, "args": _LAUNCH_ARGS}
                if exe:
                    kwargs["executable_path"] = exe
                self._browser = self._pw.chromium.launch(**kwargs)
                break
            except Exception as exc:  # pragma: no cover - 依赖真实浏览器
                last_error = exc
        if self._browser is None:
            self.close()
            raise RuntimeError(f"浏览器启动失败：{last_error}")
        self._context = self._browser.new_context(
            ignore_https_errors=True,
            user_agent=_DEFAULT_UA,
            viewport={"width": 1366, "height": 900},
        )
        self._page = self._context.new_page()
        self._page.on("request", self._on_request)
        self._page.on("response", self._on_response)

    def close(self) -> None:
        for closer in (self._context, self._browser):
            try:
                if closer is not None:
                    closer.close()
            except Exception:
                pass
        try:
            if self._pw is not None:
                self._pw.stop()
        except Exception:
            pass
        self._pw = self._browser = self._context = self._page = None
        with self._lock:
            self._requests.clear()
            self._seen.clear()

    # ---------- 抓包 ----------

    def _on_request(self, request: Any) -> None:
        try:
            method = (request.method or "GET").upper()
            url = request.url or ""
            if not url.startswith(("http://", "https://")):
                return
            key = (method, url)
            with self._lock:
                if key in self._seen:
                    return
                self._seen.add(key)
                self._requests.append({
                    "method": method,
                    "url": url,
                    "resource_type": getattr(request, "resource_type", "") or "",
                    "status": 0,
                    "content_type": "",
                })
                if len(self._requests) > _MAX_REQUESTS:
                    drop = len(self._requests) - _MAX_REQUESTS
                    self._requests = self._requests[drop:]
                    self._seen = {(r["method"], r["url"]) for r in self._requests}
        except Exception:
            pass

    def _on_response(self, response: Any) -> None:
        try:
            request = response.request
            key = ((request.method or "GET").upper(), response.url or "")
            content_type = ""
            try:
                content_type = (response.headers or {}).get("content-type", "") or ""
            except Exception:
                pass
            with self._lock:
                for item in reversed(self._requests[-20:]):
                    if (item["method"], item["url"]) == key:
                        item["status"] = int(getattr(response, "status", 0) or 0)
                        item["content_type"] = str(content_type)[:80]
                        break
        except Exception:
            pass

    def _api_requests(self, since: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._requests[since:])
        out: list[dict[str, Any]] = []
        for item in items:
            if not _is_api_request(item["method"], item["url"], item.get("resource_type", "")):
                continue
            path = urlsplit(item["url"]).path or "/"
            out.append({
                "method": item["method"],
                "path": path[:220],
                "url": item["url"][:400],
                "status": item.get("status", 0),
                "type": item.get("resource_type", ""),
            })
        return out[:40]

    # ---------- 操作 ----------

    def _page_state(self, since: int) -> dict[str, Any]:
        page = self._page
        title = ""
        text = ""
        url = ""
        try:
            url = page.url
            title = page.title()[:200]
            text = _truncate(page.inner_text("body"), _MAX_TEXT)
        except Exception:
            pass
        return {
            "ok": True,
            "url": url[:400],
            "title": title,
            "text": text,
            "new_api": self._api_requests(since),
            "request_count": len(self._requests),
        }

    def open(self, url: str, wait_ms: int = 1200, timeout_ms: int = 30000) -> dict[str, Any]:
        ok, why = self.available()
        if not ok:
            return {"ok": False, "error": why}
        try:
            self.ensure()
            with self._lock:
                since = len(self._requests)
            response = self._page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            self._page.wait_for_timeout(max(0, min(int(wait_ms), 10000)))
            state = self._page_state(since)
            state["status"] = int(getattr(response, "status", 0) or 0) if response else 0
            return state
        except Exception as exc:
            return {"ok": False, "error": f"打开页面失败：{type(exc).__name__}: {exc}"[:400]}

    def click(self, selector: str, wait_ms: int = 1200, timeout_ms: int = 15000) -> dict[str, Any]:
        if not self._page:
            return {"ok": False, "error": "还没有打开页面，先 browser_open。"}
        try:
            with self._lock:
                since = len(self._requests)
            self._page.click(selector, timeout=timeout_ms)
            self._page.wait_for_timeout(max(0, min(int(wait_ms), 10000)))
            return self._page_state(since)
        except Exception as exc:
            return {"ok": False, "error": f"点击失败：{type(exc).__name__}: {exc}"[:400]}

    def fill(self, selector: str, value: str, submit: bool = False) -> dict[str, Any]:
        if not self._page:
            return {"ok": False, "error": "还没有打开页面，先 browser_open。"}
        try:
            with self._lock:
                since = len(self._requests)
            self._page.fill(selector, value, timeout=15000)
            if submit:
                self._page.press(selector, "Enter")
                self._page.wait_for_timeout(1200)
            return self._page_state(since)
        except Exception as exc:
            return {"ok": False, "error": f"填写失败：{type(exc).__name__}: {exc}"[:400]}

    def eval(self, script: str, timeout_ms: int = 15000) -> dict[str, Any]:
        if not self._page:
            return {"ok": False, "error": "还没有打开页面，先 browser_open。"}
        try:
            self._page.set_default_timeout(timeout_ms)
            value = self._page.evaluate(script)
            return {"ok": True, "result": _truncate(value, 1600)}
        except Exception as exc:
            return {"ok": False, "error": f"执行 JS 失败：{type(exc).__name__}: {exc}"[:400]}

    def network(self, clear: bool = False) -> dict[str, Any]:
        try:
            with self._lock:
                items = list(self._requests)
                if clear:
                    self._requests.clear()
                    self._seen.clear()
            api = self._api_requests_from(items)
            all_items = [
                {"method": i["method"], "url": i["url"][:400], "status": i.get("status", 0),
                 "type": i.get("resource_type", "")}
                for i in items[-60:]
            ]
            return {"ok": True, "api": api, "requests": all_items, "count": len(items)}
        except Exception as exc:
            return {"ok": False, "error": f"读取网络记录失败：{exc}"[:300]}

    def _api_requests_from(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in items:
            if not _is_api_request(item["method"], item["url"], item.get("resource_type", "")):
                continue
            out.append({
                "method": item["method"],
                "path": (urlsplit(item["url"]).path or "/")[:220],
                "url": item["url"][:400],
                "status": item.get("status", 0),
                "type": item.get("resource_type", ""),
            })
        return out[:40]


def browser_available() -> tuple[bool, str]:
    return BrowserSession().available()
