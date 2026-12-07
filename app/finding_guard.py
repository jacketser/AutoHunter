"""占位漏洞提交识别：模型没洞时有时会 submit_finding 一个「无漏洞/占位」标题。

这类记录会进复审、被 judge 判 ignored，最后污染「AI 未采纳」列表，所以入库前直接丢弃。
"""
from __future__ import annotations

import re

_PUNCT_RE = re.compile(r"[\s\-_—–.,，。:：;；!！?？()（）\[\]【】<>《》\"'“”‘’/\\|]+")
_PLACEHOLDER_MARKERS = (
    "无漏洞", "no_vuln", "novuln", "placeholder", "占位",
    "不提交", "not_submitted", "notsubmitted", "n/a", "na（无漏洞",
)
# 真报告常见词：标题里带这些就不当占位（避免误伤「非占位值」这类正文）
_REAL_MARKERS = (
    "注入", "越权", "泄露", "未授权", "rce", "上传", "弱口令", "重置",
    "遍历", "ssrf", "xss", "csrf", "接管", "篡改", "读取", "执行",
)


def _squash(text: str) -> str:
    return _PUNCT_RE.sub("", (text or "").strip().lower())


def is_placeholder_finding(title: str, description: str = "") -> bool:
    """标题/正文是「无漏洞/占位/placeholder/N/A 不提交」这类，判为占位提交。"""
    t = _squash(title)
    if not t:
        return False
    if any(m in t for m in _REAL_MARKERS):
        return False
    # 短标题且命中占位词；长标题只有在几乎全由占位词组成时才算
    if len(t) <= 30 and any(m in t for m in _PLACEHOLDER_MARKERS):
        return True
    if len(t) <= 40 and t in {"无", "none", "null", "n/a", "na", "无漏洞不提交"}:
        return True
    d = _squash(description)
    if len(t) <= 12 and d and any(m in d for m in ("无漏洞", "placeholder", "占位")):
        return True
    return False


def filter_placeholders(findings) -> tuple[list, int]:
    """返回 (保留的 findings, 丢弃的占位条数)。"""
    kept: list = []
    dropped = 0
    for f in findings or []:
        item = f if isinstance(f, dict) else {}
        if is_placeholder_finding(
            str(item.get("title") or ""), str(item.get("description") or "")
        ):
            dropped += 1
            continue
        kept.append(f)
    return kept, dropped
