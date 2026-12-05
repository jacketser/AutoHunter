"""端点级请求节流：令牌桶 + 在途上限 + 429 自适应降速。

不同网关卡的东西不一样：

- **并发型**（如周卡 6 路）：限制同时在途的请求数 → 配 ``max_inflight``；
- **次数型**（如 15/30 次每分钟）：限制单位时间请求数 → 配 ``rate_per_minute``。

所以限制是**按端点**算的：``LLMConfig.max_inflight / rate_per_minute /
rate_per_second`` 填了就用，没填（0）继承全局环境变量。这样一张卡一套参数，
同时挂两种网关也互不干扰。

自适应（AIMD）：拿不到网关规则时也不用猜——命中 429 就把该端点的有效并发与
速率乘 0.5（下限 0.2），之后连续成功再逐步加回（每 N 次 +0.1，上限 1.0）。

环境变量（0 表示关闭）：
- ``LLM_RATE_PER_SECOND``：全局每秒令牌数，默认 3；
- ``LLM_RATE_PER_MINUTE``：全局每分钟令牌数（>0 时优先于 per-second），默认 0；
- ``LLM_RATE_BURST``：令牌桶容量，默认 3；
- ``LLM_MAX_INFLIGHT``：全局每端点同时在途上限，默认 8；
- ``LLM_ADAPT_MIN_FACTOR``：自适应下调下限，默认 0.2；
- ``LLM_ADAPT_STEP_UP_SUCCESSES``：连续成功多少次上调一档，默认 8。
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
# 每个端点的自适应状态：{"factor": 0.2~1.0, "successes": n}
_ADAPT: dict[str, dict[str, float]] = {}


def _env_float(name: str, default: float) -> float:
    try:
        raw = os.environ.get(name, "")
        return float(raw) if str(raw).strip() else default
    except (TypeError, ValueError):
        return default


def _global_rate_per_second() -> float:
    rpm = _env_float("LLM_RATE_PER_MINUTE", 0.0)
    if rpm > 0:
        return rpm / 60.0
    return max(0.0, _env_float("LLM_RATE_PER_SECOND", 3.0))


def _global_max_inflight() -> int:
    return max(0, int(_env_float("LLM_MAX_INFLIGHT", 8)))


def _burst_for(rate: float) -> float:
    """突发容量：正常不超过 LLM_RATE_BURST，但低速率端点最多一次放一个。"""
    base = max(1.0, _env_float("LLM_RATE_BURST", 3.0))
    if rate <= 0:
        return base
    return min(base, max(1.0, rate * 2.0))


def _factor_unlocked(ref: str) -> float:
    state = _ADAPT.get(ref)
    if not state:
        return 1.0
    return min(1.0, max(0.0, float(state.get("factor") or 1.0)))


def _effective_unlocked(
    ref: str,
    max_inflight: int = 0,
    rate_per_second: float = 0.0,
    rate_per_minute: float = 0.0,
) -> tuple[int, float]:
    base_inflight = int(max_inflight) if max_inflight and max_inflight > 0 else _global_max_inflight()
    if rate_per_minute and rate_per_minute > 0:
        base_rate = float(rate_per_minute) / 60.0
    elif rate_per_second and rate_per_second > 0:
        base_rate = float(rate_per_second)
    else:
        base_rate = _global_rate_per_second()
    factor = _factor_unlocked(ref)
    inflight = max(1, int(round(base_inflight * factor))) if base_inflight > 0 else 0
    rate = base_rate * factor if base_rate > 0 else 0.0
    return inflight, rate


def effective_limits(
    ref: str,
    max_inflight: int = 0,
    rate_per_second: float = 0.0,
    rate_per_minute: float = 0.0,
) -> tuple[int, float]:
    """返回该端点当前生效的 ``(在途上限, 每秒速率)``；0 表示不限制。"""
    with _LOCK:
        return _effective_unlocked(ref, max_inflight, rate_per_second, rate_per_minute)


def _take_token(ref: str, rate: float) -> float:
    """取一个令牌；返回 0 表示立刻通过，否则返回建议等待秒数。"""
    now = time.monotonic()
    burst = _burst_for(rate)
    tokens, last = _BUCKETS.get(ref, (burst, now))
    tokens = min(burst, tokens + (now - last) * rate)
    if tokens >= 1.0:
        _BUCKETS[ref] = (tokens - 1.0, now)
        return 0.0
    _BUCKETS[ref] = (tokens, now)
    return (1.0 - tokens) / rate


@contextmanager
def request_slot(
    ref: str,
    max_inflight: int = 0,
    rate_per_second: float = 0.0,
    rate_per_minute: float = 0.0,
) -> Iterator[None]:
    """发请求前占用端点槽位（限速 + 在途上限）；退出时释放。

    限速与在途上限都为 0 时开销只有两次加锁，可以直接内联进热路径。
    """
    while True:
        with _LOCK:
            cap, rate = _effective_unlocked(ref, max_inflight, rate_per_second, rate_per_minute)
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


def note_rate_limited(ref: str) -> None:
    """命中 429：把该端点的有效并发/速率减半（有下限）。"""
    with _LOCK:
        state = _ADAPT.setdefault(ref, {"factor": 1.0, "successes": 0})
        state["factor"] = max(
            max(0.05, _env_float("LLM_ADAPT_MIN_FACTOR", 0.2)),
            float(state.get("factor") or 1.0) * 0.5,
        )
        state["successes"] = 0


def note_success(ref: str) -> None:
    """调用成功：连续成功到阈值后把自适应系数加回一档（上限 1.0）。"""
    with _LOCK:
        state = _ADAPT.setdefault(ref, {"factor": 1.0, "successes": 0})
        if float(state.get("factor") or 1.0) >= 1.0:
            state["successes"] = 0
            return
        state["successes"] = int(state.get("successes") or 0) + 1
        step_up = max(1, int(_env_float("LLM_ADAPT_STEP_UP_SUCCESSES", 8)))
        if state["successes"] >= step_up:
            state["factor"] = min(1.0, float(state["factor"]) + 0.1)
            state["successes"] = 0


def adaptive_factor(ref: str) -> float:
    with _LOCK:
        return _factor_unlocked(ref)


def reset() -> None:
    """清空限速状态（测试用）。"""
    with _LOCK:
        _BUCKETS.clear()
        _INFLIGHT.clear()
        _ADAPT.clear()
