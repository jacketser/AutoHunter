"""工具参数解析容错。

模型给的 function arguments 偶尔会带 ```json 围栏、前后说明文字、尾逗号，
或把 JSON 再编码成字符串。这些都能确定性修掉，不必让 worker 浪费一轮
（实测近 3 天 `tool_arg` 类失败 21 次，占 LLM 失败的五分之一）。
"""
from __future__ import annotations

import json
import re

_FENCE_RE = re.compile(r"```(?:json|JSON)?\s*(.*?)```", re.S)
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _first_json_object(text: str) -> str | None:
    """从一段文本里截出第一个括号配平的 JSON 对象（跳过字符串里的花括号）。"""
    start = text.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for index in range(start, len(text)):
            ch = text[index]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:index + 1]
        start = text.find("{", start + 1)
    return None


def _load_object(candidate: str) -> dict | None:
    for attempt in (candidate, _TRAILING_COMMA_RE.sub(r"\1", candidate)):
        try:
            value = json.loads(attempt)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(value, dict):
            return value
        if isinstance(value, str):
            try:
                nested = json.loads(value)
            except (json.JSONDecodeError, TypeError):
                continue
            if isinstance(nested, dict):
                return nested
    return None


def parse_tool_arguments(raw: str) -> tuple[dict, str]:
    """解析工具参数，返回 ``(args, error)``；error 为空表示解析成功。"""
    text = (raw or "").strip()
    if not text:
        return {}, ""
    candidates: list[str] = []
    fence = _FENCE_RE.search(text)
    if fence:
        candidates.append(fence.group(1).strip())
    candidates.append(text)
    embedded = _first_json_object(text)
    if embedded and embedded not in candidates:
        candidates.append(embedded)
    for candidate in candidates:
        if not candidate:
            continue
        value = _load_object(candidate)
        if value is not None:
            return value, ""
    return {}, "工具参数不是合法 JSON 对象"
