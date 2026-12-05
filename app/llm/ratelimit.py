"""端点级请求节流：令牌桶 + 在途上限。

背景（2026-12-05 首尔实测）：5 个 worker 并发时请求成簇打到网关，触发 429；
health 层把 429 当传输失败，连续 5 次就把端点冷却 300 秒，worker 只能中断——
近 24h `worker_end` 里 35% 是 `llm_interrupt`，其中九成发生在第 1 轮。

这里把突发摊平，减少 429 本身；配合 health 的「429 短冷却」（默认 20 秒），
避免「限流 → 长冷却 → 全部 worker 饿死」的连锁反应。

配置（环境变量，0 表示关闭）：
- ``LLM_RATE_PER_SECOND``：每端点每秒令牌数，默认 3；
- ``LLM_RATE_BURST``：令牌桶容量（允许的瞬时突发），默认 3；
- ``LLM_MAX_INFLIGHT``：每端点同时在途请求上限，默认 8；
- ``LLM_RATE_PER_MINUTE``：按分钟限速（>0 时优先于 per-second），默认 0。

限速状态是进程级、按端点 ref 隔离的；生产是单 Uvicorn worker，无需跨进程共享。
"""
from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from typing import Iterator

_LOCK = threading.Lock()
_COND = threading.Condition(_LOCK)
_BUCKETS: dict[str, tuple[float, float]] = {}
_INFLIGHT: dict[str, int] = {}


def _env_float(name: str, default: float) -> float:
    try:
        raw = os.environ.get(name, "")
        return float(raw) if str(raw).strip() else default
    except (TypeError, ValueError):
        return default


def _rate_per_second() -> float:
    rpm = _env_float("LLM_RATE_PER_MINUTE", 0.0)
    if rpm > 0:
        return rpm / 60.0
    return max(0.0, _env_float("LLM_RATE_PER_SECOND", 3.0))


def _burst() -> float:
    return max(1.0, _env_float("LLM_RATE_BURST", 3.0))


def _max_inflight() -> int:
    return max(0, int(_env_float("LLM_MAX_INFLIGHT", 8)))


def _take_token(ref: str, rate: float) -> float:
    """取一个令牌；返回 0 表示立刻通过，否则返回建议等待秒数。"""
    now = time.monotonic()
    burst = _burst()
    tokens, last = _BUCKETS.get(ref, (burst, now))
    tokens = min(burst, tokens + (now - last) * rate)
    if tokens >= 1.0:
        _BUCKETS[ref] = (tokens - 1.0, now)
        return 0.0
    _BUCKETS[ref] = (tokens, now)
    return (1.0 - tokens) / rate


@contextmanager
def request_slot(ref: str) -> Iterator[None]:
    """发请求前占用端点槽位（限速 + 在途上限）；退出时释放。

    限速与在途上限都关闭时开销只有两次加锁，可以直接内联进热路径。
    """
    rate = _rate_per_second()
    cap = _max_inflight()
    while True:
        with _LOCK:
            if cap > 0 and _INFLIGHT.get(ref, 0) >= cap:
                _COND.wait(timeout=0.5)
                continue
            wait = _take_token(ref, rate) if rate > 0 else 0.0
            if wait <= 0:
                _INFLIGHT[ref] = _INFLIGHT.get(ref, 0) + 1
                break
        time.sleep(min(wait, 1.0))
    try:
        yield
    finally:
        with _LOCK:
            _INFLIGHT[ref] = max(0, _INFLIGHT.get(ref, 1) - 1)
            _COND.notify_all()


def reset() -> None:
    """清空限速状态（测试用）。"""
    with _LOCK:
        _BUCKETS.clear()
        _INFLIGHT.clear()
