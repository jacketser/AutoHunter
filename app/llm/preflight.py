"""LLM 端点预检：启动任务前先确认端点真的能干活。

背景（2026-12-02 实测）：4550 个目标里 2728 个（59%）撞上 llm_provider_failed，
其中 2073 次是聚合网关返回 404 "no marketplace sellers"（该模型当前无货）、
还有一批 403 "No permission to access group"（Key 的分组没有该模型权限）。
这些都属于「端点根本不可用」，但以前要等 worker 一个个撞墙才发现，
几千个目标被白白判成 error。

这里在任务启动前探一次，硬失败（无权限 / 模型不存在 / 无货 / Key 无效）直接挡下来，
把原因连同上游原始报错一起回到前端，而不是让人对着「请求参数不被接受」猜。
"""
from __future__ import annotations

import os
import time
from typing import Any

import httpx

from app.llm.health import provider_ref
from app.settings_service import normalize_llm_protocol, resolve_llm_providers

# 这些失败重试无意义，属于配置/账号问题，必须人工介入（换 Key、分组或模型）。
_HARD_FAIL_KINDS = {"permission", "auth", "model_not_found"}
# 上游无货属于暂时性，但当前这一次确实干不了活；启动时也应当提示。
_SOFT_FAIL_KINDS = {"upstream", "rate_limit", "quota", "timeout", "network", "blocked"}

_PROBE_TOOL = {
    "type": "function",
    "function": {
        "name": "report_ready",
        "description": "Report readiness.",
        "parameters": {"type": "object", "properties": {"status": {"type": "string"}}},
    },
}


def _classify(status_code: int, body: str) -> tuple[str, str]:
    """把预检响应归类成 (kind, 人话说明)。只用于「能不能开工」的判断，不改运行时策略。"""
    low = (body or "").lower()
    if status_code < 400:
        return "ok", "可用"
    if any(k in low for k in ("no marketplace sellers", "estimated discount")):
        return "upstream", "上游市场无货：该模型当前没有可供货卖家"
    if any(k in low for k in ("no permission to access group", "permission denied for group", "group permission")):
        return "permission", "Key 无权访问该模型/分组"
    if status_code in (401, 403) and any(k in low for k in ("unauthorized", "invalid api key", "incorrect api key", "无权限")):
        return "auth", "API Key 无效或无权限"
    if status_code == 404 or any(k in low for k in ("model not found", "does not exist", "no such model")):
        return "model_not_found", "该端点不存在此模型"
    if status_code == 429 or "rate limit" in low:
        return "rate_limit", "被限流"
    if "quota" in low or "insufficient" in low or "余额" in low:
        return "quota", "额度不足"
    if status_code >= 500:
        return "upstream", "上游服务异常"
    return "unknown", f"HTTP {status_code}"


async def probe_provider(base_url: str, api_key: str, model: str, protocol: str = "auto",
                         timeout: float = 25.0) -> dict[str, Any]:
    """对单个端点发一次最小工具调用请求，判断它现在能不能干活。"""
    proto = normalize_llm_protocol(protocol)
    base = str(base_url or "").rstrip("/")
    result: dict[str, Any] = {
        "base_url": base,
        "model": str(model or ""),
        "protocol": proto,
        "provider_ref": provider_ref(base, model, api_key, proto),
        "ok": False,
        "kind": "unknown",
        "reason": "",
        "detail": "",
        "status": None,
    }
    if not base or not model or not api_key:
        result.update(kind="auth", reason="端点配置不完整（缺 base_url / model / api_key）")
        return result

    if proto == "anthropic_messages":
        url = base + "/messages"
        headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
        payload = {
            "model": model,
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "say ok"}],
        }
    else:
        url = base + "/chat/completions"
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        payload = {
            "model": model,
            "max_tokens": 16,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": "You must use the provided tool."},
                {"role": "user", "content": "Call report_ready with status=ok."},
            ],
            "tools": [_PROBE_TOOL],
            "tool_choice": "auto",
        }

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, headers=headers, json=payload)
            body = resp.text or ""
            if resp.status_code == 400 and "max_tokens" in body.lower():
                # 个别端点不接受 max_tokens，再试一次不带它
                payload.pop("max_tokens", None)
                resp = await client.post(url, headers=headers, json=payload)
                body = resp.text or ""
    except Exception as exc:  # 网络/超时
        result.update(kind="network", reason="端点连接失败或超时", detail=str(exc)[:300])
        return result

    kind, reason = _classify(resp.status_code, body)
    result.update(
        ok=(kind == "ok"),
        kind=kind,
        reason=reason,
        status=resp.status_code,
        # 上游原始报错要带上，否则定位不了（例如 "No permission to access group vip"）
        detail=" ".join((body or "").split())[:400],
    )
    return result


# 预检结果短时缓存：前端点「启动」时会先探一次用于展示，
# 紧接着的 POST /start 没必要再探一遍（每次探测都是一次真实 LLM 调用）。
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CACHE_TTL = float(os.environ.get("LLM_PREFLIGHT_CACHE_SECONDS", "60"))


def _cache_key(task) -> str:
    return str(getattr(task, "id", "") or "")


async def preflight_task(task, *, timeout: float = 25.0, refresh: bool = False) -> dict[str, Any]:
    """预检任务实际会用到的那组端点。返回是否可开工 + 每个端点的结论。

    refresh=False 时优先用 TTL 内的缓存结果，避免「展示 + 启动」触发两次探测。
    """
    key = _cache_key(task)
    now = time.time()
    if not refresh and key:
        hit = _CACHE.get(key)
        if hit and now - hit[0] < _CACHE_TTL:
            return hit[1]

    result = await _preflight_uncached(task, timeout=timeout)
    if key:
        _CACHE[key] = (now, result)
        # 顺带清掉过期项，避免任务多了之后无限增长
        for stale in [k for k, (ts, _v) in _CACHE.items() if now - ts >= _CACHE_TTL]:
            _CACHE.pop(stale, None)
    return result


async def _preflight_uncached(task, *, timeout: float = 25.0) -> dict[str, Any]:
    providers = resolve_llm_providers(task)
    items: list[dict[str, Any]] = []
    for cfg in providers:
        items.append(await probe_provider(cfg.base_url, cfg.api_key, cfg.model, cfg.protocol, timeout))

    usable = [i for i in items if i.get("ok")]
    hard = [i for i in items if not i.get("ok") and i.get("kind") in _HARD_FAIL_KINDS]
    soft = [i for i in items if not i.get("ok") and i.get("kind") in _SOFT_FAIL_KINDS]

    if not items:
        return {"ok": False, "blocking": True, "reason": "任务没有任何可用 LLM 端点配置", "items": []}
    if usable:
        return {"ok": True, "blocking": False, "reason": f"{len(usable)}/{len(items)} 个端点可用", "items": items}
    if hard:
        first = hard[0]
        return {
            "ok": False,
            "blocking": True,
            "reason": f"所有端点均不可用：{first.get('reason')}（{first.get('model')} @ {first.get('base_url')}）",
            "items": items,
        }
    # 全是暂时性失败：不硬挡，但要把话说清楚
    first = (soft or items)[0]
    return {
        "ok": False,
        "blocking": False,
        "reason": f"端点暂时不可用：{first.get('reason')}（{first.get('model')} @ {first.get('base_url')}）",
        "items": items,
    }
