"""带外验证（OOB）客户端：接公共 dnslog 服务，给盲打场景提供回连证据。

背景：审查策略里明确接受「DNS/HTTP 带外回连」作为盲打证据（SSRF、盲命令执行、
XXE、盲注、反序列化），但 worker 之前只能自己 curl dnslog.cn 抓 HTML 自己解析，
既不稳定也容易把轮次浪费在解析上。实测库里这几类洞大量卡在「拿不出证据」：
SQL 注入 15 条只采纳 4 条、反序列化 4 条全部 deepen、SSRF 3 条全部 deepen。

这里用 dnslog.cn 的公开接口（无需注册）：
- GET {base}/getdomain.php   → 返回一个与会话绑定的唯一子域（靠 PHPSESSID cookie）
- GET {base}/getrecords.php  → 返回 JSON: [[host, ip, time], ...]

每个 worker 各自持有一个会话（各自的唯一子域），互不干扰。
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import httpx

DEFAULT_BASE = os.environ.get("OOB_BASE_URL", "http://www.dnslog.cn")
_DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", re.I)
# 单次查询最多返回多少条，避免把一整屏塞给模型
_MAX_HITS = 40


class OobSession:
    """一个 dnslog 会话：唯一子域 + cookie + 已返回过的记录（去重）。"""

    def __init__(self, base_url: str = DEFAULT_BASE, timeout: float = 12.0):
        self.base_url = str(base_url or DEFAULT_BASE).rstrip("/")
        self.timeout = timeout
        self.domain = ""
        self.created_at = 0.0
        self._seen: set[str] = set()
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; AutoHunter-OOB/1.0)"},
        )

    # ---- 建会话 ----
    def create(self) -> str:
        """申请一个唯一子域。失败抛 OobError。"""
        try:
            resp = self._client.get(f"{self.base_url}/getdomain.php", params={"t": int(time.time() * 1000)})
            resp.raise_for_status()
            domain = (resp.text or "").strip()
        except Exception as exc:
            raise OobError(f"申请 dnslog 子域失败: {type(exc).__name__}: {exc}") from exc
        if not _DOMAIN_RE.match(domain):
            raise OobError(f"dnslog 返回的子域不可用: {domain[:80]!r}")
        self.domain = domain
        self.created_at = time.time()
        self._seen = {domain}
        return domain

    # ---- 取回连 ----
    def poll(self) -> list[dict[str, Any]]:
        """返回自上次调用以来新增的回连记录。"""
        if not self.domain:
            raise OobError("尚未申请子域，请先调用 oob_new")
        try:
            resp = self._client.get(f"{self.base_url}/getrecords.php", params={"t": int(time.time() * 1000)})
            resp.raise_for_status()
            raw = (resp.text or "").strip()
        except Exception as exc:
            raise OobError(f"查询 dnslog 记录失败: {type(exc).__name__}: {exc}") from exc
        if not raw:
            return []
        try:
            rows = json.loads(raw)
        except ValueError:
            return []
        if not isinstance(rows, list):
            return []

        hits: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, (list, tuple)) or not row:
                continue
            host = str(row[0] or "").strip()
            if not host or host in self._seen:
                continue
            # 只认自己这个子域的回连，别把会话噪声算进来
            if not host.endswith(self.domain):
                continue
            self._seen.add(host)
            hits.append({
                "host": host,
                "ip": str(row[1]) if len(row) > 1 else "",
                "time": str(row[2]) if len(row) > 2 else "",
            })
            if len(hits) >= _MAX_HITS:
                break
        return hits

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass


class OobError(RuntimeError):
    """OOB 服务不可用/调用失败。"""
