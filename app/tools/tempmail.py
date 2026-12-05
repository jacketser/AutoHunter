"""临时邮箱：给需要邮箱验证的注册流程提供一次性地址。

默认用 mail.tm 的免费 API（无需 key），可通过 ``AH_TEMPMAIL_BASE_URL`` 换成兼容
（new-api 风格 / 自建）的服务。只用标准库 + httpx，不引入额外依赖。

约定：邮箱只是「收验证码」的管道，不等于身份——注册成功后会话仍由 register_account
写入身份槽位与台账。
"""
from __future__ import annotations

import os
import random
import re
import string
import time
from typing import Any

_API_TIMEOUT = 15.0
_DEFAULT_BASE = "https://api.mail.tm"
_CODE_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")
_LINK_RE = re.compile(r"https?://[^\s\"'<>]+")


class TempMailError(Exception):
    pass


def _base_url() -> str:
    return (os.environ.get("AH_TEMPMAIL_BASE_URL") or _DEFAULT_BASE).rstrip("/")


def _request(method: str, path: str, *, token: str = "", json_body: Any = None) -> Any:
    import httpx

    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with httpx.Client(timeout=_API_TIMEOUT, verify=True) as client:
            resp = client.request(method, f"{_base_url()}{path}", headers=headers, json=json_body)
    except Exception as exc:
        raise TempMailError(f"临时邮箱服务不可达：{type(exc).__name__}: {exc}") from exc
    if resp.status_code >= 400:
        raise TempMailError(f"临时邮箱返回 {resp.status_code}：{resp.text[:200]}")
    if not resp.content:
        return {}
    try:
        return resp.json()
    except ValueError as exc:
        raise TempMailError(f"临时邮箱返回非 JSON：{resp.text[:120]}") from exc


def _random_suffix(length: int = 6) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def _items(payload: Any) -> list[Any]:
    """兼容 hydra（mail.tm）/ items / data / 裸数组 几种返回形态。"""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("hydra:member", "items", "data", "results"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
    return []


class TempMailbox:
    """一个邮箱会话：create() 之后可反复 poll。"""

    def __init__(self) -> None:
        self.address = ""
        self.password = ""
        self.token = ""
        self.account_id = ""

    def create(self, prefix: str = "SRC_TEST") -> dict[str, Any]:
        domains = _request("GET", "/domains")
        items = _items(domains)
        if not items:
            raise TempMailError("临时邮箱服务没有可用域名")
        domain = str(items[0].get("domain") or "").strip()
        if not domain:
            raise TempMailError("临时邮箱域名格式异常")
        self.address = f"{prefix.lower()}{int(time.time())}{_random_suffix()}@{domain}"
        self.password = _random_suffix(16)
        account = _request("POST", "/accounts",
                           json_body={"address": self.address, "password": self.password})
        # 有的服务会对地址做规范化（如去掉点），以服务端返回的为准，否则换 token 会 401。
        self.address = str((account or {}).get("address") or self.address)
        token_resp = _request("POST", "/token", json_body={"address": self.address, "password": self.password})
        self.token = str(token_resp.get("token") or "")
        if not self.token:
            raise TempMailError("临时邮箱拿到地址但没拿到访问 token")
        self.account_id = str(token_resp.get("id") or "")
        return {"address": self.address, "password": self.password, "token": self.token}

    def messages(self, limit: int = 10) -> list[dict[str, Any]]:
        data = _request("GET", "/messages", token=self.token)
        items = _items(data)
        out: list[dict[str, Any]] = []
        for item in items[:limit]:
            sender = item.get("from") or {}
            if isinstance(sender, dict):
                sender = sender.get("address") or sender.get("name") or ""
            out.append({
                "id": str(item.get("id") or ""),
                "subject": str(item.get("subject") or "")[:200],
                "from": str(sender)[:200],
                "intro": str(item.get("intro") or "")[:300],
            })
        return out

    def message_text(self, message_id: str) -> str:
        data = _request("GET", f"/messages/{message_id}", token=self.token)
        parts = [str(data.get("text") or ""), str(data.get("html") or "")]
        return "\n".join(p for p in parts if p)[:8000]


def extract_codes(text: str) -> dict[str, Any]:
    """从邮件正文提取验证码与链接（模型拿到后直接可用）。"""
    body = text or ""
    codes: list[str] = []
    for candidate in _CODE_RE.findall(body):
        # 4 位纯年份（1900–2100）一般是版权/日期，不当验证码
        if len(candidate) == 4 and 1900 <= int(candidate) <= 2100:
            continue
        if candidate not in codes:
            codes.append(candidate)
    links = list(dict.fromkeys(_LINK_RE.findall(body)))[:6]
    return {"codes": codes[:6], "links": [u[:400] for u in links]}
