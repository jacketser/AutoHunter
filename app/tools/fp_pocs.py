"""指纹 → POC 直连：命中已知系统时，只跑与该系统匹配的 nuclei 模板。

不是泛扫：模板由代码里的固定映射决定（模型不能指定任意 -t），每个系统只跑自己的
模板目录，速率与超时都有上限。nuclei 命中只当「线索」，还要 http_request 复现才算洞。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any, Iterable
from urllib.parse import urlsplit

TEMPLATE_ROOT = os.environ.get("AH_NUCLEI_TEMPLATES", "/root/nuclei-templates")

# 匹配关键字覆盖：HTML 正文 + 标题 + 响应头 + URL。关键字命中即认为该系统。
# 模板路径相对 TEMPLATE_ROOT；不存在会被跳过并记进 skipped_templates。
from app.agents.fingerprints import detect as _detect_rules, template_rules

# 只保留有模板的规则；规则本体在 app/agents/fingerprints.py，与情报侧同源。
FINGERPRINT_RULES: list[dict[str, Any]] = template_rules()

_MAX_FINDINGS = 30
_MAX_RULES = 3


def match_fingerprints(blob: str, limit: int = _MAX_RULES) -> list[dict[str, Any]]:
    """从页面内容里匹配已知系统，只返回有模板的规则（最多 limit 条）。"""
    text = (blob or "").lower()
    if not text:
        return []
    matched: list[dict[str, Any]] = []
    for rule in _detect_rules(text):
        if not rule.get("templates"):
            continue
        matched.append(rule)
        if len(matched) >= limit:
            break
    return matched


def _existing_templates(rule: dict[str, Any]) -> tuple[list[str], list[str]]:
    found: list[str] = []
    missing: list[str] = []
    for rel in rule.get("templates") or ():
        path = rel if os.path.isabs(rel) else os.path.join(TEMPLATE_ROOT, rel)
        if os.path.exists(path):
            found.append(path)
        else:
            missing.append(rel)
    return found, missing


def parse_nuclei_jsonl(output: str, limit: int = _MAX_FINDINGS) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in (output or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        findings.append({
            "template_id": str(item.get("template-id") or "")[:120],
            "name": str(info.get("name") or "")[:160],
            "severity": str(info.get("severity") or "")[:20],
            "matched_at": str(item.get("matched-at") or item.get("host") or "")[:400],
            "extracted": item.get("extracted-results") or [],
            "matcher": str(item.get("matcher-name") or "")[:80],
        })
        if len(findings) >= limit:
            break
    return findings


def _nuclei_cmd(url: str, templates: Iterable[str]) -> list[str]:
    cmd = [
        "nuclei", "-u", url, "-jsonl", "-silent", "-no-color",
        "-timeout", "8", "-retries", "1", "-rate-limit", "25",
        "-disable-update-check",
    ]
    for path in templates:
        cmd.extend(["-t", path])
    return cmd


def run_fp_pocs(
    url: str,
    *,
    fetch: Any = None,
    runner: Any = None,
    timeout: int = 150,
) -> dict[str, Any]:
    """抓页面 → 匹配指纹 → 只跑匹配模板 → 返回命中线索。"""
    target = (url or "").strip()
    if not target.startswith(("http://", "https://")):
        return {"ok": False, "error": "url 必须是完整的 http/https 地址"}
    if fetch is None:
        import httpx

        def fetch(u: str) -> str:  # noqa: D401
            try:
                with httpx.Client(timeout=12, verify=False, follow_redirects=True) as client:
                    resp = client.get(u, headers={"User-Agent": "Mozilla/5.0 Chrome/120"})
                return f"{resp.text[:200000]}\n{resp.headers}"
            except Exception:
                return ""

    blob = f"{target}\n{fetch(target) or ''}"
    matched = match_fingerprints(blob)
    if not matched:
        return {"ok": True, "url": target, "matched": [], "findings": [], "ran": []}

    templates: list[str] = []
    skipped: list[str] = []
    for rule in matched:
        found, missing = _existing_templates(rule)
        for path in found:
            if path not in templates:
                templates.append(path)
        skipped.extend(missing)

    if not templates:
        return {
            "ok": True, "url": target,
            "matched": [{"name": r["name"], "note": r.get("note", "")} for r in matched],
            "findings": [], "ran": [], "skipped_templates": skipped,
            "guidance": "命中了系统指纹，但镜像里没有对应模板；按常规 HTTP 验证继续挖。",
        }

    if runner is None:
        def runner(cmd: list[str]) -> tuple[int, str]:  # noqa: D401
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
                return proc.returncode, (proc.stdout or "") + "\n" + (proc.stderr or "")
            except FileNotFoundError:
                return 127, "nuclei not found"
            except subprocess.TimeoutExpired:
                return 124, "nuclei timeout"

    code, output = runner(_nuclei_cmd(target, templates))
    findings = parse_nuclei_jsonl(output)
    return {
        "ok": code in (0, 124),
        "url": target,
        "matched": [{"name": r["name"], "note": r.get("note", "")} for r in matched],
        "ran": [os.path.relpath(path, TEMPLATE_ROOT) for path in templates],
        "findings": findings,
        "skipped_templates": skipped,
        "exit_code": code,
        "guidance": (
            "nuclei 命中只是线索，必须用 http_request 复现并取证后再 submit_finding。"
            if findings else
            "模板没命中，不代表没有洞；继续按指纹对应的已知打法手工验证。"
        ),
    }
