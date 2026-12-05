"""自动取证：finding 落库后、AI 复审前，按漏洞类型跑确定性验证。

目的：不再依赖 worker「自觉」或复审 LLM 的一次口头判断。能机械验证的先用机械验证，
结果作为证据喂给复审；拿不到实锤的自动降可信度，避免半成品进人工队列。

只做安全、可复现、无破坏的动作：
- replay：按 raw_request 原样重放，记录状态/长度/是否与提交时一致；
- auth_diff：去掉 Cookie/Authorization 再放一次，判断匿名是否同样可达（未授权/越权）；
- reflection：XSS 类看 payload 是否原样反射（提交响应 + 现场重放）；
- sqli：sql_injection 类用 sqlmap 单请求验证（--batch，不 dump、不 shell）；
- ssrf：把参数里的 URL 换成新的带外域名，看是否回连。

所有检查都有超时与异常兜底；任何一步失败不影响其它检查。
"""
from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit

_HTTP_TIMEOUT = 15.0
_SQLMAP_TIMEOUT = 150
_OOB_POLL_ROUNDS = 3
_OOB_POLL_INTERVAL = 3.0

_AUTH_TYPES = (
    "unauthorized", "unauth", "idor", "越权", "未授权", "未鉴权", "权限", "sensitive",
    "info_leak", "信息泄露", "敏感信息", "data_exposure",
)
_XSS_TYPES = ("xss", "跨站", "脚本")
_SQL_TYPES = ("sql", "注入", "injection")
_SSRF_TYPES = ("ssrf", "服务端请求伪造", "url请求")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def classify_vuln(vuln_type: str, title: str = "") -> str:
    text = f"{vuln_type or ''} {title or ''}".lower()
    if any(k in text for k in _XSS_TYPES):
        return "xss"
    if any(k in text for k in _SQL_TYPES):
        return "sqli"
    if any(k in text for k in _SSRF_TYPES):
        return "ssrf"
    if any(k in text for k in _AUTH_TYPES):
        return "auth"
    return "generic"


def parse_raw_request(text: str) -> dict[str, Any] | None:
    """把 worker 提交的原始请求文本拆成 method/target/headers/body。"""
    raw = (text or "").replace("\r\n", "\n").strip("\n")
    if not raw:
        return None
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    if not lines:
        return None
    match = re.match(r"^([A-Z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?$", lines[0].strip())
    if not match:
        return None
    method, target = match.group(1).upper(), match.group(2)
    headers: dict[str, str] = {}
    for line in lines[1:]:
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()
    return {"method": method, "target": target, "headers": headers, "body": body}


def _claimed_status(raw_response: str) -> int:
    match = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", raw_response or "")
    return int(match.group(1)) if match else 0


def _claimed_body(raw_response: str) -> str:
    text = (raw_response or "").replace("\r\n", "\n")
    _, _, body = text.partition("\n\n")
    return body


def _build_request(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    parsed = parse_raw_request(str(finding.get("raw_request") or ""))
    target_url = str(finding.get("target_url") or "").strip()
    if parsed:
        target = parsed["target"]
        if target.startswith(("http://", "https://")):
            url = target
        else:
            host = parsed["headers"].get("Host") or parsed["headers"].get("host") or ""
            if not host and target_url:
                host = urlsplit(target_url).netloc
            if not host:
                return None
            scheme = "https"
            if target_url.lower().startswith("http://"):
                scheme = "http"
            url = f"{scheme}://{host}{target}"
        headers = dict(parsed["headers"])
        headers.pop("Content-Length", None)
        headers.pop("content-length", None)
        return {"method": parsed["method"], "url": url, "headers": headers,
                "body": parsed["body"], "source": "raw_request"}

    if target_url.startswith(("http://", "https://")):
        return {"method": "GET", "url": target_url, "headers": {}, "body": "", "source": "target_url"}
    return None


def _send(req: Mapping[str, Any], headers: dict[str, str] | None = None,
          timeout: float = _HTTP_TIMEOUT) -> dict[str, Any]:
    import httpx

    try:
        with httpx.Client(verify=False, follow_redirects=False, timeout=timeout) as client:
            resp = client.request(
                str(req["method"]), str(req["url"]),
                headers=headers if headers is not None else dict(req["headers"]),
                content=(str(req["body"]) or None),
            )
        text = resp.text[:6000]
        return {"ok": True, "status": resp.status_code, "len": len(resp.content),
                "content_type": (resp.headers.get("content-type") or "")[:100], "text": text}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}


def _similar(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a[:1200], b[:1200]).quick_ratio()


def _strip_auth(headers: Mapping[str, str]) -> dict[str, str]:
    drop = {"cookie", "authorization", "x-token", "x-auth-token", "x-api-key", "token"}
    return {k: v for k, v in headers.items() if k.lower() not in drop}


def _payload_of(finding: Mapping[str, Any]) -> str:
    texts = [str(finding.get("poc") or ""), str(finding.get("raw_request") or ""),
             str(finding.get("description") or "")]
    for text in texts:
        match = re.search(r"<script[^>]*>.*?</script>", text, re.I | re.S)
        if match:
            return match.group(0)[:300]
    for text in texts:
        match = re.search(r"(\"\s*>\s*<svg[^>]*>)", text, re.I)
        if match:
            return match.group(1)[:300]
    return ""


def _find_url_param(req: Mapping[str, Any]) -> tuple[str, str] | None:
    """找 query / form / JSON 里值像 URL 的参数，返回 (参数名, 原值)。"""
    target = str(req.get("target") or "")
    query = urlsplit(str(req.get("url") or "")).query
    body = str(req.get("body") or "")
    for blob in (query, body):
        for key, value in re.findall(r"(?:^|[?&;])([\w.-]+)=([^&;\n]+)", blob):
            if "://" in value or value.startswith("//"):
                return key, value
    for key, value in re.findall(r'"([\w.-]+)"\s*:\s*"(https?://[^"]+)"', body):
        return key, value
    return None


def _inject_url(req: Mapping[str, Any], param: str, old: str, new: str) -> dict[str, Any]:
    cloned = dict(req)
    url = str(req.get("url") or "")
    body = str(req.get("body") or "")
    cloned["url"] = url.replace(f"{param}={old}", f"{param}={new}")
    cloned["body"] = body.replace(f"{param}={old}", f"{param}={new}")
    cloned["body"] = cloned["body"].replace(f'"{old}"', f'"{new}"')
    return cloned


def _run_sqlmap(req: Mapping[str, Any], workdir: str) -> dict[str, Any]:
    """对原始请求跑一次 sqlmap；只验证注入存在，不 dump。"""
    if not req.get("body") and req["method"] == "GET" and "?" not in req["url"]:
        return {"ok": False, "skipped": "没有可注入参数"}
    headers = dict(req["headers"])
    headers.pop("Content-Length", None)
    headers.pop("content-length", None)
    host = urlsplit(str(req["url"])).netloc
    if not any(k.lower() == "host" for k in headers):
        headers["Host"] = host
    target = urlsplit(str(req["url"]))
    path = target.path or "/"
    if target.query:
        path += "?" + target.query
    request_text = f"{req['method']} {path} HTTP/1.1\n"
    request_text += "".join(f"{k}: {v}\n" for k, v in headers.items())
    request_text += "\n" + str(req.get("body") or "")
    req_path = os.path.join(workdir, "request.txt")
    with open(req_path, "w", encoding="utf-8", errors="replace") as handle:
        handle.write(request_text)
    cmd = [
        "sqlmap", "-r", req_path, "--batch", "--level=1", "--risk=1",
        "--technique=BE", "--timeout=15", "--retries=1", "--flush-session",
        "--output-dir", os.path.join(workdir, "sqlmap"),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=_SQLMAP_TIMEOUT,
                              cwd=workdir)
    except FileNotFoundError:
        return {"ok": False, "skipped": "镜像没有 sqlmap"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"sqlmap 超过 {_SQLMAP_TIMEOUT}s 未完成"}
    output = ((proc.stdout or "") + "\n" + (proc.stderr or ""))[-3000:]
    lowered = output.lower()
    vulnerable = "is vulnerable" in lowered or (
        "parameter:" in lowered and "type:" in lowered and "payload:" in lowered
    )
    return {"ok": True, "vulnerable": vulnerable, "output": output[-1200:]}


def _oob_check(req: Mapping[str, Any]) -> dict[str, Any]:
    try:
        from app.tools.oob import OobError, OobSession

        param = _find_url_param(req)
        if not param:
            return {"ok": False, "skipped": "请求里没有 URL 型参数"}
        session = OobSession()
        try:
            domain = session.create()
        except OobError as exc:
            return {"ok": False, "skipped": f"带外服务不可用：{exc}"}
        key, old = param
        marker = f"ssrf.{domain}"
        cloned = _inject_url(req, key, old, f"http://{marker}/")
        _send(cloned)
        hits: list[Any] = []
        for _ in range(_OOB_POLL_ROUNDS):
            time.sleep(_OOB_POLL_INTERVAL)
            try:
                hits = session.poll() or []
            except OobError:
                hits = []
            if hits:
                break
        return {"ok": True, "hit": bool(hits), "domain": domain, "hits": len(hits)}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:200]}


def _unsafe_to_replay(finding: Mapping[str, Any]) -> tuple[bool, str]:
    """写/删类请求不自动重放：既可能重复副作用，也没有必要（害处 > 收益）。"""
    try:
        from types import SimpleNamespace

        from app.agents.write_proof import should_skip_live_replay

        obj = SimpleNamespace(
            vuln_type=finding.get("vuln_type", ""),
            title=finding.get("title", ""),
            target_url=finding.get("target_url", ""),
            description=finding.get("description", ""),
            poc=finding.get("poc", ""),
            raw_request=finding.get("raw_request", ""),
            raw_response=finding.get("raw_response", ""),
            evidence=finding.get("evidence") or {},
            self_check=finding.get("self_check") or {},
        )
        return should_skip_live_replay(obj, str(finding.get("poc") or ""))
    except Exception:
        return False, ""


def run_auto_proof(finding: Mapping[str, Any], *, timeout: float = 120.0) -> dict[str, Any]:
    started = time.monotonic()
    vuln_type = str(finding.get("vuln_type") or "")
    title = str(finding.get("title") or "")
    category = classify_vuln(vuln_type, title)
    proof: dict[str, Any] = {
        "version": 1,
        "vuln_type": vuln_type[:80],
        "category": category,
        "verdict": "skipped",
        "checks": [],
        "started_at": _now(),
    }

    req = _build_request(finding)
    if not req:
        proof["verdict"] = "skipped"
        proof["error"] = "没有可重放的原始请求（raw_request 为空或无法解析）"
        proof["duration_ms"] = int((time.monotonic() - started) * 1000)
        return proof

    skip_replay, skip_why = _unsafe_to_replay(finding)
    if skip_replay:
        proof["verdict"] = "skipped"
        proof["error"] = f"写/删类请求不自动重放（{skip_why}）"
        proof["checks"].append({"name": "replay", "ok": False, "skipped": skip_why})
        proof["duration_ms"] = int((time.monotonic() - started) * 1000)
        return proof

    checks: list[dict[str, Any]] = proof["checks"]

    # 1) 原样重放
    claimed_status = _claimed_status(str(finding.get("raw_response") or ""))
    claimed_body = _claimed_body(str(finding.get("raw_response") or ""))
    replay = _send(req, timeout=min(_HTTP_TIMEOUT, timeout))
    if replay.get("ok"):
        same_status = claimed_status == 0 or replay["status"] == claimed_status
        checks.append({
            "name": "replay", "ok": True, "status": replay["status"],
            "claimed_status": claimed_status, "len": replay["len"],
            "content_type": replay.get("content_type", ""),
            "detail": f"重放 {replay['status']}，提交记录 {claimed_status or '未知'}"
                      + ("；状态一致" if same_status else "；状态不一致"),
            "consistent": same_status,
            # 存一小段响应，复审在 likely 时可以据此复用判断，不必再发一次包
            "body_head": str(replay.get("text") or "")[:600],
        })
    else:
        checks.append({"name": "replay", "ok": False, "error": replay.get("error", "")})

    # 2) 匿名可达（未授权/越权）
    anonymous_same = False
    anonymous_denied = False
    if replay.get("ok"):
        anon_headers = _strip_auth(req["headers"])
        if len(anon_headers) != len(req["headers"]):
            anon = _send(req, headers=anon_headers,
                         timeout=min(_HTTP_TIMEOUT, max(5.0, timeout / 4)))
            if anon.get("ok"):
                sim = _similar(anon.get("text", ""), replay.get("text", ""))
                anonymous_same = anon["status"] < 300 and sim >= 0.9
                anonymous_denied = anon["status"] in (401, 403) or (
                    anon["status"] in (301, 302) and "login" in (anon.get("text", "").lower())
                )
                checks.append({
                    "name": "auth_diff", "ok": True,
                    "anon_status": anon["status"], "anon_similarity": round(sim, 3),
                    "same_content": anonymous_same, "denied": anonymous_denied,
                    "detail": (
                        f"匿名访问 {anon['status']}，与带凭证响应相似度 {sim:.0%}"
                        + ("；匿名拿到同样内容" if anonymous_same else
                           "；匿名被拒" if anonymous_denied else "")
                    ),
                })

    # 3) XSS 反射
    reflected_live = False
    if category == "xss":
        payload = _payload_of(finding)
        if payload:
            in_claim = payload.lower() in claimed_body.lower()
            in_live = payload.lower() in (replay.get("text", "") or "").lower()
            reflected_live = in_live
            checks.append({
                "name": "reflection", "ok": True,
                "payload": payload[:120], "in_claimed": in_claim, "in_live": in_live,
                "detail": f"payload {'原样出现在提交响应中' if in_claim else '未出现在提交响应中'}；"
                          f"{'重放响应中原样反射' if in_live else '重放响应未原样反射'}",
            })
        else:
            checks.append({"name": "reflection", "ok": False, "skipped": "poc/请求里没找到 XSS payload"})

    # 4) SSRF 带外
    oob_hit = False
    if category == "ssrf":
        oob = _oob_check(req)
        if oob.get("ok"):
            oob_hit = bool(oob.get("hit"))
            checks.append({
                "name": "ssrf_oob", "ok": True, "hit": oob_hit,
                "domain": oob.get("domain", ""), "hits": oob.get("hits", 0),
                "detail": "带外域名收到回连" if oob_hit else "等待期内没有回连",
            })
        else:
            checks.append({"name": "ssrf_oob", "ok": False,
                           "skipped": oob.get("skipped", ""), "error": oob.get("error", "")})

    # 5) SQLi（sqlmap 单请求）
    sql_vulnerable = False
    if category == "sqli":
        with tempfile.TemporaryDirectory(prefix="ah-proof-") as workdir:
            sql = _run_sqlmap(req, workdir)
        if sql.get("ok"):
            sql_vulnerable = bool(sql.get("vulnerable"))
            checks.append({
                "name": "sqlmap", "ok": True, "vulnerable": sql_vulnerable,
                "detail": "sqlmap 判定可注入" if sql_vulnerable else "sqlmap 未确认注入",
                "output": sql.get("output", "")[-600:],
            })
        else:
            checks.append({"name": "sqlmap", "ok": False,
                           "skipped": sql.get("skipped", ""), "error": sql.get("error", "")})

    # 结论
    strong = [anonymous_same, reflected_live, oob_hit, sql_vulnerable]
    replay_ok = bool(replay.get("ok")) and bool(checks and checks[0].get("ok"))
    if any(strong):
        proof["verdict"] = "confirmed"
    elif replay_ok and claimed_body:
        proof["verdict"] = "likely"
    elif replay.get("ok") is False:
        proof["verdict"] = "failed"
    else:
        proof["verdict"] = "skipped"
    if anonymous_denied and not anonymous_same:
        proof["verdict"] = "failed" if proof["verdict"] == "likely" else proof["verdict"]

    proof["duration_ms"] = int((time.monotonic() - started) * 1000)
    return proof


def proof_brief(proof: Mapping[str, Any], limit: int = 800) -> str:
    """给复审 LLM 看的一行式摘要。"""
    if not proof:
        return ""
    verdict = str(proof.get("verdict") or "skipped")
    label = {"confirmed": "已机械确认", "likely": "疑似可复现",
             "failed": "现场未能复现", "skipped": "跳过"}.get(verdict, verdict)
    lines = [f"自动取证：{label}（{proof.get('category', '')}）"]
    for check in (proof.get("checks") or [])[:6]:
        if not isinstance(check, dict):
            continue
        if check.get("ok") and check.get("detail"):
            lines.append(f"- {check.get('name')}: {check['detail']}")
        elif check.get("error"):
            lines.append(f"- {check.get('name')}: 失败 {str(check['error'])[:120]}")
        elif check.get("skipped"):
            lines.append(f"- {check.get('name')}: 跳过 {str(check['skipped'])[:120]}")
    return "\n".join(lines)[:limit]


def proof_summary_json(proof: Mapping[str, Any]) -> str:
    try:
        return json.dumps(proof, ensure_ascii=False)[:4000]
    except (TypeError, ValueError):
        return "{}"
