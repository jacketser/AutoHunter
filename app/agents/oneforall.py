"""OneForAll sidecar 客户端与结果导入。

OneForAll 跑在独立 sidecar（Python 3.8 + massdns），主程序只通过内网 HTTP 调它：
- `collect()` 发一次收集请求，拿回 CSV 行；
- `classify()` 过滤泛解析/错误页/范围外/重复；
- `ingest()` 写入 targets 表（source=oneforall）。

这样 AutoHunter 不需要背 3.8 依赖和 massdns，也能在任务里一键收集子域。
"""
from __future__ import annotations

import os
from collections import Counter
from typing import Any
from urllib.parse import urlparse

import httpx

from app.urlnorm import normalize_host

SIDECAR_URL = (os.environ.get("ONEFORALL_URL") or "").rstrip("/")
SIDECAR_TOKEN = os.environ.get("ONEFORALL_TOKEN") or ""

# 同 IP 上 403 占比超过这个值，判定为泛解析空壳组
_WILDCARD_MIN_GROUP = 5
_WILDCARD_403_RATIO = 0.8

_ERROR_TITLE_MARKERS = (
    "403 forbidden", "404 not found", "301 moved", "302 found", "502 bad gateway",
    "503 service", "forbidden", "not found", "bad gateway", "access denied",
    "访问被拒绝", "禁止访问", "页面不存在", "系统维护", "网站维护", "请稍等",
)


def available() -> bool:
    if not SIDECAR_URL:
        return False
    try:
        with httpx.Client(timeout=5) as client:
            return client.get(f"{SIDECAR_URL}/health").json().get("ok") is True
    except Exception:
        return False


def collect(domain: str, *, brute: bool = True, port: str = "small",
            timeout: int = 900) -> dict[str, Any]:
    """调 sidecar 跑一次 OneForAll，返回 {ok, rows, duration, error...}。"""
    if not SIDECAR_URL:
        return {"ok": False, "error": "未配置 ONEFORALL_URL（sidecar 未启用）"}
    payload = {"domain": domain, "brute": bool(brute), "port": port, "timeout": int(timeout)}
    headers = {"X-OneForAll-Token": SIDECAR_TOKEN} if SIDECAR_TOKEN else {}
    try:
        with httpx.Client(timeout=timeout + 30) as client:
            resp = client.post(f"{SIDECAR_URL}/run", json=payload, headers=headers)
        data = resp.json()
    except Exception as exc:
        return {"ok": False, "error": f"sidecar 请求失败：{exc}"}
    if not isinstance(data, dict):
        return {"ok": False, "error": "sidecar 返回格式异常"}
    return data


def _truthy(value: Any) -> bool:
    """CSV 里 alive/public 可能是多 IP 逗号拼接（如 '1,1'），任一为真即真。"""
    tokens = str(value or "").replace(";", ",").split(",")
    return any(tok.strip().lower() in ("1", "true", "yes", "y") for tok in tokens)


def is_error_title(title: str) -> bool:
    text = (title or "").strip().lower()
    return bool(text) and any(marker in text for marker in _ERROR_TITLE_MARKERS)


def classify(rows: list[dict], *, root: str, known_hosts: set[str]) -> dict[str, Any]:
    """把 OneForAll 的 CSV 行分成：可入队 / 泛解析 / 错误页 / 死链 / 范围外 / 重复。"""
    root = (root or "").strip().lower().lstrip(".")
    accepted: list[dict[str, str]] = []
    wildcard: list[dict[str, str]] = []
    dead: list[dict[str, str]] = []
    out_of_scope: list[dict[str, str]] = []
    duplicates: list[dict[str, str]] = []
    seen: set[str] = set()

    # 先按 IP 分组，识别「同 IP 大量 403」的泛解析组
    by_ip: dict[str, list[dict]] = {}
    for row in rows:
        for ip in str(row.get("ip") or "").split(","):
            ip = ip.strip()
            if ip:
                by_ip.setdefault(ip, []).append(row)
    wildcard_rows: set[int] = set()
    for ip, group in by_ip.items():
        if len(group) < _WILDCARD_MIN_GROUP:
            continue
        statuses = Counter(str(row.get("status") or "") for row in group)
        bad = sum(n for s, n in statuses.items() if s.startswith("4") or s.startswith("5"))
        if bad / max(1, len(group)) >= _WILDCARD_403_RATIO:
            for row in group:
                wildcard_rows.add(id(row))

    for row in rows:
        host = normalize_host(str(row.get("subdomain") or ""))
        if not host:
            dead.append(row)
            continue
        if root and host != root and not host.endswith("." + root):
            out_of_scope.append(row)
            continue
        if id(row) in wildcard_rows:
            wildcard.append(row)
            continue
        if not _truthy(row.get("alive")) or not _truthy(row.get("public")):
            dead.append(row)
            continue
        status = str(row.get("status") or "").strip()
        if status.startswith("5") or status in ("404", "410"):
            dead.append(row)
            continue
        if is_error_title(str(row.get("title") or "")) and status.startswith("4"):
            dead.append(row)
            continue
        if host in seen:
            duplicates.append(row)
            continue
        seen.add(host)
        if host in known_hosts:
            duplicates.append(row)
            continue
        accepted.append(row)

    return {
        "accepted": accepted,
        "wildcard": wildcard,
        "dead": dead,
        "out_of_scope": out_of_scope,
        "duplicates": duplicates,
    }


def ingest(session, task, rows: list[dict], *, root: str, known_hosts: set[str]) -> dict[str, Any]:
    """把可入队的行写成 Target（source=oneforall），返回统计。"""
    from app.db.models import Target

    result = classify(rows, root=root, known_hosts=known_hosts)
    added = 0
    for row in result["accepted"]:
        host = normalize_host(str(row.get("subdomain") or ""))
        url = str(row.get("url") or "").strip() or f"https://{host}/"
        session.add(Target(
            task_id=task.id, url=url, host=host,
            source="oneforall", status="queued",
            priority_score=0.0,
            priority_reason="[OneForAll] 子域枚举",
            is_edu=host.endswith(".edu.cn"),
        ))
        added += 1
    return {
        "added": added,
        "wildcard": len(result["wildcard"]),
        "dead": len(result["dead"]),
        "out_of_scope": len(result["out_of_scope"]),
        "duplicates": len(result["duplicates"]),
        "rows": len(rows),
    }
