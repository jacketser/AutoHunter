"""工具执行器：worker 真实挖洞的底层能力。

提供给 LLM 通过 function calling 调用：
- run_shell: 受控执行任意命令（带超时、输出截断、自毁防护、工作目录隔离）
- http_request: 发原始 HTTP 请求，返回完整请求包+响应包（取证用）
"""
from __future__ import annotations

import hashlib
import os
import selectors
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl, urlparse

import httpx

from app.agents.prefilter import capped_resolution
from app.config import worker_config
from app.http_defaults import BROWSER_UA
from app.memory import drop_file_cache, drop_tree_cache, trim_process_memory
from app.tools.decoder import decode_transform as _decode_transform
from app.tools.guard import CommandBlocked, NeedsConfirm, check_command, check_http_request
from app.tools.js_analyzer import analyze_javascript as analyze_js_text
from app.tools.js_analyzer import analyze_url as analyze_js_url
from app.tools.waf_advisor import is_waf_blocked as _is_waf_blocked
from app.tools.waf_advisor import suggest_waf_bypass as _suggest_waf_bypass

_SAFE_PROXY_REPLAY = {"GET", "HEAD", "OPTIONS"}
_PROXY_TRANSPORT_ERRORS = (httpx.ProxyError, httpx.ConnectError, httpx.ConnectTimeout)

# 只读测绘查询硬上限：worker 用它确认归属/探攻击面，不是全量测绘，给小额度即可。
_FOFA_LOOKUP_MAX_SIZE = 30
# 企业 session cookie jar 上限，防异常站点塞爆内存。
_SESSION_MAX_COOKIES = 50
_SESSION_MAX_HEADERS = 30

# 单目标工作目录落地日志体积上限（字节）。24x7 防撞盘：超限后停止写新日志文件，
# 仍把截断输出回传给 LLM，不影响挖掘，只是不再落地完整证据。
_WORKDIR_MAX_BYTES = int(os.environ.get("WORKER_WORKDIR_MAX_BYTES", str(50 * 1024 * 1024)))
# 每写这么多次日志做一次真实全目录体积校准（捕获 shell 子进程 curl -o/wget/重定向直落的顶层文件；
# _dir_size 用非递归 glob，只数顶层文件，git clone 落的子目录树不在统计内）。
_WORKDIR_RESCAN_EVERY = 32
_SHELL_CAPTURE_MAX_BYTES = int(os.environ.get("WORKER_SHELL_CAPTURE_MAX_BYTES", str(512 * 1024)))
_HTTP_MAX_BYTES = int(os.environ.get("WORKER_HTTP_MAX_BYTES", str(1024 * 1024)))
_REFLECT_GUIDANCE = (
    "本次未执行。请先反思：会不会删库、清缓存、覆盖已有文件导致改不回？"
    "能改成 SRC_TEST_ 哨兵、ROLLBACK、或只证明接口存在就不要做破坏。"
    "若确认是无害验证，再次调用并设 confirm_destructive=true，confirm_reason 写明原因。"
)


def _confirm_pause(exc: NeedsConfirm) -> dict[str, Any]:
    return {
        "ok": False,
        "needs_confirm": True,
        "error": f"疑似不可逆操作，先停一下：{exc.reason}",
        "guidance": _REFLECT_GUIDANCE,
    }


def _truncate(text: str, limit: Optional[int] = None) -> str:
    if limit is None:
        limit = worker_config.output_truncate
        if worker_config.llm_tool_output_truncate > 0:
            limit = min(limit, worker_config.llm_tool_output_truncate)
    else:
        limit = int(limit)
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-limit // 4 :]
    return f"{head}\n\n...[输出过长已截断，完整内容已写入工作目录文件]...\n\n{tail}"


def _normalize_headers(headers: Any) -> dict[str, str]:
    """把 LLM 可能乱传的 headers 统一成 {str: str}，容错非 dict 形态，绝不抛异常。

    支持：
      - dict            → 原样（值转字符串）
      - list["K: V"]    → 逐行按第一个冒号切分
      - "K: V\\nK2: V2"  → 按行切分
      - None / 其它      → {}
    """
    if not headers:
        return {}
    if isinstance(headers, dict):
        return {str(k): str(v) for k, v in headers.items()}
    lines: list[str] = []
    if isinstance(headers, str):
        lines = headers.splitlines()
    elif isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, dict):
                # list[{"name":..,"value":..}] 或 list[{"K":"V"}]
                if "name" in item and "value" in item:
                    lines.append(f"{item['name']}: {item['value']}")
                else:
                    lines.extend(f"{k}: {v}" for k, v in item.items())
            else:
                lines.append(str(item))
    else:
        return {}
    out: dict[str, str] = {}
    for line in lines:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


def _host_from_url(url: str) -> str:
    raw = url or ""
    if "://" not in raw:
        raw = "http://" + raw
    try:
        return (urlparse(raw).hostname or "").lower()
    except Exception:
        return ""


def _cookie_host_ok(domain: str, host: str) -> bool:
    d = (domain or "").lstrip(".").lower()
    h = (host or "").lower()
    if not h:
        return False
    if not d:
        return True
    return h == d or h.endswith("." + d)


def _parse_cookie_header(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        k, v = k.strip(), v.strip()
        if k:
            out[k] = v
    return out


def _pop_header(headers: dict[str, str], name: str) -> str:
    for k in list(headers.keys()):
        if k.lower() == name.lower():
            return str(headers.pop(k) or "")
    return ""


def _normalize_files(files: Any, work_dir: Path) -> dict[str, Any] | None:
    if not files or not isinstance(files, dict):
        return None
    root = work_dir.resolve()
    out: dict[str, Any] = {}
    for field, spec in files.items():
        name = str(field)
        if isinstance(spec, (bytes, bytearray)):
            out[name] = (name, bytes(spec))
            continue
        if isinstance(spec, str):
            if spec.startswith("@") or spec.startswith("file:"):
                rel = spec[1:] if spec.startswith("@") else spec[5:]
                data = _read_work_file(rel, root)
                if data is None:
                    continue
                out[name] = (Path(rel).name or name, data)
            else:
                out[name] = (name, spec.encode("utf-8"))
            continue
        if isinstance(spec, dict):
            filename = str(spec.get("filename") or spec.get("name") or name)
            ctype = str(spec.get("content_type") or spec.get("contentType") or "application/octet-stream")
            path = spec.get("path") or spec.get("file")
            content = spec.get("content")
            if content is None:
                content = spec.get("data")
            if content is None:
                content = spec.get("value")
            if path:
                data = _read_work_file(str(path), root)
                if data is None:
                    continue
                filename = str(spec.get("filename") or Path(str(path)).name or filename)
                out[name] = (filename, data, ctype)
            elif isinstance(content, (bytes, bytearray)):
                out[name] = (filename, bytes(content), ctype)
            elif content is not None:
                out[name] = (filename, str(content).encode("utf-8"), ctype)
            continue
        if isinstance(spec, (list, tuple)) and spec:
            filename = str(spec[0] or name)
            raw = spec[1] if len(spec) > 1 else ""
            ctype = str(spec[2]) if len(spec) > 2 else "application/octet-stream"
            if isinstance(raw, (bytes, bytearray)):
                out[name] = (filename, bytes(raw), ctype)
            else:
                out[name] = (filename, str(raw).encode("utf-8"), ctype)
    return out or None


def _read_work_file(path: str, root: Path) -> bytes | None:
    p = Path(path)
    if not p.is_absolute():
        p = root / path
    try:
        resolved = p.resolve()
        resolved.relative_to(root)
    except Exception:
        return None
    if not resolved.is_file():
        return None
    try:
        return resolved.read_bytes()[: 2 * 1024 * 1024]
    except Exception:
        return None


class ToolExecutor:
    def __init__(
        self,
        target: str,
        work_dir: Optional[str] = None,
        cancel_event: Optional[threading.Event] = None,
        enterprise: bool = False,
        fofa_key: str = "",
        fofa_base_url: str = "",
        engine: str = "fofa",
        task_id: str = "",
    ):
        self.target = target
        self.task_id = task_id or ""
        self.cancel_event = cancel_event or threading.Event()
        # 企业模式：对目标生产环境的破坏性命令做额外硬拦截。
        self.enterprise = enterprise
        # 资产测绘引擎：fofa_lookup 走任务选定的引擎（FOFA / Quake / Hunter / …），
        # key/base_url 由编排层按 resolve_engine_config 注入；base_url 空则用引擎默认端点。
        self.engine = engine or "fofa"
        self.fofa_key = fofa_key or ""
        self.fofa_base_url = (fofa_base_url or "").rstrip("/")
        # 每个目标独立工作目录
        safe_name = "".join(c if c.isalnum() else "_" for c in target)[:60]
        self.work_dir = Path(work_dir or worker_config.work_root) / safe_name
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._log_seq = 0
        self._active_procs: set[subprocess.Popen] = set()
        # 会话态：worker 登录/拿到 token 后自动携带到后续 http_request，
        # 解决"明明登进去了，深挖请求却忘带凭证导致越权失败"的断链问题。
        # 每个 target 独立 executor 实例、session jar 相互隔离，不会串号。
        # 全模式启用（edu 用泄露凭证/用户凭证登录后同样必须带登录态深入）。
        self._session_cookies: dict[str, str] = {}
        self._cookie_jar: list[dict[str, str]] = []
        self._session_headers: dict[str, str] = {}
        # 工作笔记：worker 用 update_notes 工具维护，每轮注入回 messages，
        # 解决"历史压缩后忘了自己发现过什么"的连续性断裂问题。
        self._worker_notes: str = ""
        # HTTP 会话复用：持久 httpx.Client（惰性创建），避免同 host 大量请求每次重做 TCP+TLS 握手。
        self._client: Optional[httpx.Client] = None
        # 代理池：当前出口 + 本目标已用废的代理。池关闭时保持空，请求仍直连。
        self._proxy_id: str = ""
        self._proxy_url: str = ""
        self._client_proxy_url: str = ""
        self._used_proxy_ids: set[str] = set()
        # 工作目录体积：增量估算 + 周期性全目录校准（见 _write_log），避免每次写日志都全目录扫描。
        self._workdir_bytes: int = self._dir_size()
        self._writes_since_scan: int = 0
        self._over_cap: bool = False   # 一旦确认超上限即置位：work_dir 只增不删，此后直接短路不再全扫
        self._cookie_hub: Any = None
        self._relogin_retrying = False
        # 多身份：越权/IDOR 必须用 A、B 两个登录态对同一接口做对比才证得出来。
        # _identities 存每个身份的 cookie jar + 鉴权头快照，_active_identity 是当前生效的那个。
        # 空串表示沿用旧的单会话语义（session_set 直接写 _session_cookies）。
        self._identities: dict[str, dict[str, Any]] = {}
        self._active_identity: str = ""

    def cancel_running(self) -> None:
        """协作取消：置取消信号 + 杀子进程。仅用于控制面真取消（pause/stop/超时）。

        注意：会 set cancel_event，worker 据此判定"被取消、结果丢弃"。所以
        【正常完成后的清理】绝不能调这个（否则正常结果会被误判成取消而丢弃，
        历史事故根因：每个 worker 完成都被丢弃、findings/done 永远为 0）。
        正常完成清理请用 kill_processes()。
        """
        self.cancel_event.set()
        self.kill_processes()

    def kill_processes(self) -> None:
        """只杀掉当前 executor 启动的所有子进程组，不触碰 cancel_event。

        用于 worker 正常完成后的资源清理（杀残留子进程），不污染取消信号。
        """
        for proc in list(self._active_procs):
            self._kill_process_group(proc)
        self.close_http_client()
        drop_tree_cache(self.work_dir, cap=80)
        trim_process_memory()

    # ---- run_shell ----
    def run_shell(
        self,
        command: str,
        timeout: Optional[int] = None,
        confirm_destructive: Any = False,
        confirm_reason: str = "",
    ) -> dict[str, Any]:
        try:
            timeout = int(timeout) if timeout else worker_config.shell_timeout
        except (TypeError, ValueError):
            timeout = worker_config.shell_timeout
        # 硬上限 + 下限：防 LLM 传超大/非法 timeout 长期占用 worker 槽位（DoS）。
        timeout = max(1, min(timeout, worker_config.shell_timeout_max))
        try:
            check_command(
                command,
                enterprise=self.enterprise,
                confirm_destructive=confirm_destructive,
                confirm_reason=confirm_reason,
            )
        except NeedsConfirm as e:
            return _confirm_pause(e)
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e)}

        start = time.time()
        proc: subprocess.Popen | None = None
        timed_out = False
        cancelled = False
        omitted_bytes = 0
        chunks: list[bytes] = []
        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                cwd=str(self.work_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,  # 独立进程组，便于超时整组 kill
                env=self._shell_proxy_env(),
            )
            self._active_procs.add(proc)
            deadline = start + timeout
            if proc.stdout is None:
                rc = proc.wait(timeout=timeout)
            else:
                selector = selectors.DefaultSelector()
                selector.register(proc.stdout, selectors.EVENT_READ)
                try:
                    while True:
                        if self.cancel_event.is_set():
                            cancelled = True
                            self._kill_process_group(proc)
                        elif time.time() >= deadline:
                            timed_out = True
                            self._kill_process_group(proc)

                        for key, _ in selector.select(timeout=0.2):
                            data = key.fileobj.read1(8192)
                            if not data:
                                continue
                            room = max(0, _SHELL_CAPTURE_MAX_BYTES - sum(len(c) for c in chunks))
                            if room:
                                chunks.append(data[:room])
                            if len(data) > room:
                                omitted_bytes += len(data) - room

                        rc = proc.poll()
                        if rc is not None:
                            # 进程退出后再 drain 一次，保证 wait/reap 前尽量拿到尾部输出。
                            while True:
                                data = proc.stdout.read1(8192)
                                if not data:
                                    break
                                room = max(0, _SHELL_CAPTURE_MAX_BYTES - sum(len(c) for c in chunks))
                                if room:
                                    chunks.append(data[:room])
                                if len(data) > room:
                                    omitted_bytes += len(data) - room
                            break
                    rc = proc.wait(timeout=3)
                finally:
                    selector.close()
            cancelled = cancelled or self.cancel_event.is_set()
        except Exception as e:
            return {"ok": False, "error": f"命令执行异常: {e}"}
        finally:
            if proc is not None:
                self._active_procs.discard(proc)
                if proc.poll() is None:
                    self._kill_process_group(proc)
                    try:
                        proc.wait(timeout=3)
                    except Exception:
                        pass

        elapsed = round(time.time() - start, 2)
        full_out = b"".join(chunks).decode("utf-8", "replace")
        if omitted_bytes:
            full_out += f"\n\n...[输出超过 {_SHELL_CAPTURE_MAX_BYTES} 字节，已丢弃约 {omitted_bytes} 字节以保护内存]..."
        # 完整输出落地，避免截断丢证据（带体积上限，防 24x7 撞盘）
        log_file = self._write_log(f"$ {command}\n\n{full_out}")

        return {
            "ok": rc == 0 and not timed_out and not cancelled,
            "return_code": rc,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "elapsed_sec": elapsed,
            "output": _truncate(full_out),
            "output_file": str(log_file) if log_file else "",
        }

    @staticmethod
    def _kill_process_group(proc: subprocess.Popen) -> None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _dir_size(self) -> int:
        try:
            return sum(f.stat().st_size for f in self.work_dir.glob("*") if f.is_file())
        except Exception:
            return 0

    def _write_log(self, content: str) -> Optional[Path]:
        """落地日志文件；工作目录超体积上限则跳过（返回 None），不再写盘。

        体积用增量计数 self._workdir_bytes 估算，避免每次写日志都全目录扫描（聚合 O(files²)）；
        每 _WORKDIR_RESCAN_EVERY 次写入做一次真实全目录扫描校准——因为 run_shell 的子进程
        （curl -o / wget / 输出重定向等直落顶层文件）会绕过本函数，纯计数器会漏统计、弱化
        _WORKDIR_MAX_BYTES 的防撞盘保护。估算值一旦达上限即置 _over_cap 终态、停止写盘且不再全扫。
        """
        # 超上限是终态（work_dir 只增不删）：直接短路，绝不再触发全目录扫描。
        if self._over_cap:
            return None
        data = content.encode("utf-8")
        # 仅按“写入次数”周期性校准，不再因“已达上限”而每次全扫（否则撞盘后退化成每写必扫）。
        if self._writes_since_scan >= _WORKDIR_RESCAN_EVERY:
            self._workdir_bytes = self._dir_size()
            self._writes_since_scan = 0
        if self._workdir_bytes >= _WORKDIR_MAX_BYTES:
            self._over_cap = True
            return None
        self._log_seq += 1
        log_file = self.work_dir / f"shell_{self._log_seq}.log"
        try:
            log_file.write_bytes(data)  # 与 write_text(encoding="utf-8") 字节数一致，便于精确计数
            drop_file_cache(log_file)
        except Exception:
            return None
        self._workdir_bytes += len(data)
        self._writes_since_scan += 1
        return log_file

    def _proxy_log(self, message: str) -> None:
        self._write_log(f"[proxy] {message}\n")

    def _ensure_proxy(self) -> None:
        """池关闭或没有可用出口时保持直连。中途关掉总开关会拆掉已绑定的代理 client。"""
        try:
            from app import proxy_service
            pool_on = proxy_service.enabled()
        except Exception:
            return
        if not pool_on:
            if self._proxy_id or self._proxy_url:
                self._proxy_id = ""
                self._proxy_url = ""
                self.close_http_client()
            return
        if self._proxy_id or self._proxy_url:
            return
        try:
            got = proxy_service.acquire(exclude_ids=set(self._used_proxy_ids))
        except Exception:
            return
        if not got:
            return
        self._proxy_id = got["id"]
        self._proxy_url = got["url"]
        self._proxy_log(f"启用代理出口 {got['label']}")

    def _rotate_proxy(self, reason: str, mark_used: bool = True) -> dict[str, Any]:
        from app import proxy_service

        if mark_used and self._proxy_id:
            self._used_proxy_ids.add(self._proxy_id)
        old_label = self._proxy_url or "direct"
        got = None
        try:
            got = proxy_service.acquire(
                exclude_ids=set(self._used_proxy_ids),
                randomize=True,
            )
        except Exception:
            got = None
        self.close_http_client()
        self._proxy_id = ""
        self._proxy_url = ""
        if got:
            self._proxy_id = got["id"]
            self._proxy_url = got["url"]
            label = got["label"]
        else:
            label = "direct（无可用代理，已回直连）"
        remaining = -1
        try:
            remaining = proxy_service.available_count(exclude_ids=set(self._used_proxy_ids))
        except Exception:
            pass
        self._proxy_log(f"切换出口 IP：{old_label} → {label}（原因：{reason}）")
        return {
            "ok": True,
            "proxy": self._proxy_url or "direct",
            "proxy_label": label,
            "reason": reason,
            "remaining": remaining,
            "guidance": (
                f"出口已切换为 {label}。用 http_request 重发被拦的请求验证新 IP 是否可用；"
                "若仍被封，继续 rotate_proxy。会话 cookie 已保留，无需重新登录。"
                if got
                else "代理池已无可用出口（全部冷却/用尽/未启用），已回直连。"
                "若目标仍封当前 IP，说明需要等冷却或补充代理，先换路径/攻击面继续。"
            ),
        }

    def rotate_proxy_tool(self, reason: str = "") -> dict[str, Any]:
        safe_reason = (reason or "WAF 封禁当前出口").strip()[:200]
        if self._proxy_id:
            self._used_proxy_ids.add(self._proxy_id)
        return self._rotate_proxy(safe_reason, mark_used=False)

    @staticmethod
    def _is_proxy_transport_error(exc: Exception) -> bool:
        """只有连不上代理才算代理故障。读超时、证书错误不算，避免误杀好出口。"""
        if isinstance(exc, _PROXY_TRANSPORT_ERRORS):
            return True
        text = str(exc).lower()
        return "socksio" in text or "socks proxy" in text

    def _maybe_rotate_on_waf(
        self,
        result: dict[str, Any],
        *,
        url: str,
        method: str,
        raw_headers: Any,
        data: Optional[str],
        json_body: Any,
        files: Any,
        follow_redirects: bool,
        timeout: int,
        confirm_destructive: Any,
        confirm_reason: str,
        proxy_retried: bool,
    ) -> dict[str, Any] | None:
        """明确 WAF 才换出口。GET/HEAD/OPTIONS 自动重放一次；写请求只换出口，不重放。"""
        if proxy_retried or not _is_waf_blocked(
            result.get("status_code"), result.get("response_headers"), result.get("body") or "",
        ):
            return None
        result["waf_blocked"] = True
        old_proxy = self._proxy_url
        rotation = self._rotate_proxy("自动识别到 WAF 封禁响应", mark_used=True)
        new_proxy = self._proxy_url
        method_u = (method or "GET").upper()
        switched = bool(new_proxy and new_proxy != old_proxy)
        if switched and method_u in _SAFE_PROXY_REPLAY:
            retried = self.http_request(
                url, method=method, headers=raw_headers, data=data,
                json_body=json_body, files=files,
                follow_redirects=follow_redirects, timeout=timeout,
                confirm_destructive=confirm_destructive,
                confirm_reason=confirm_reason,
                _proxy_retried=True,
            )
            if isinstance(retried, dict):
                retried["proxy_rotated"] = True
                retried["proxy_rotation_reason"] = rotation.get("reason") or ""
            return retried
        result["proxy_rotation"] = rotation
        result["proxy_replayed"] = False
        if method_u not in _SAFE_PROXY_REPLAY:
            result["guidance"] = (
                "识别到 WAF 拦截。POST/PUT/PATCH/DELETE 不会自动重放。"
                "出口已切换，请自行用 http_request 重发这一次。"
                if switched or rotation.get("proxy") == "direct"
                else "识别到 WAF 拦截，但没有可切换的出口。"
            )
        return None

    def _get_http_client(self) -> httpx.Client:
        """惰性复用的持久 HTTP client（连接池），避免同 host 大量请求重复 TCP+TLS 握手。

        per-request 的 timeout/follow_redirects 在 build_request/send 时逐次覆盖；cookie 每次
        请求前清空再从 self._session_cookies 重灌，保证会话态唯一真值来源、jar 不跨 host 累积。
        代理池关闭时不传 proxy，client 构造与直连完全一致。
        """
        self._ensure_proxy()
        want = self._proxy_url or ""
        if self._client is not None and not self._client.is_closed and self._client_proxy_url != want:
            self.close_http_client()
        if self._client is None or self._client.is_closed:
            kwargs: dict[str, Any] = {
                "verify": False,
                "timeout": 20,
                "follow_redirects": False,
                "headers": {"User-Agent": BROWSER_UA},
                "limits": httpx.Limits(
                    max_keepalive_connections=8, max_connections=32, keepalive_expiry=30.0
                ),
            }
            if want:
                kwargs["proxy"] = want
            self._client = httpx.Client(**kwargs)
            self._client_proxy_url = want
        return self._client

    def _shell_proxy_env(self) -> dict[str, str]:
        """未启用代理时只继承当前环境，不注入 HTTP_PROXY。"""
        env = os.environ.copy()
        self._ensure_proxy()
        if not self._proxy_url:
            return env
        env["HTTP_PROXY"] = self._proxy_url
        env["HTTPS_PROXY"] = self._proxy_url
        env["ALL_PROXY"] = self._proxy_url
        env["NO_PROXY"] = "127.0.0.1,localhost"
        return env

    def close_http_client(self) -> None:
        # 经 kill_processes 调用。正常完成时无 in-flight 请求；取消路径（cancel_running →
        # kill_processes）下 worker 线程可能正在 send/iter，此时 close 会让该请求抛异常并被
        # http_request 的 except 兜成 {ok:false}——这正是取消语义（放弃在途请求），有意为之。
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
            self._client_proxy_url = ""

    # ---- http_request ----
    def http_request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[dict[str, str]] = None,
        data: Optional[str] = None,
        json_body: Optional[Any] = None,
        files: Optional[Any] = None,
        follow_redirects: bool = False,
        timeout: int = 20,
        confirm_destructive: Any = False,
        confirm_reason: str = "",
        _proxy_retried: bool = False,
        identity: str = "",
    ) -> dict[str, Any]:
        # LLM 可能把 headers 传成非 dict 形态（list["K: V"] / "K: V\nK2: V2" / None），
        # 直接喂给 dict()/httpx 会抛 "dictionary update sequence element..." 崩掉整个 agent。
        # 这里统一规范化成 dict，容错所有 agent 的 http_request 调用。
        # 代理重试必须回传原始 headers：下面会把 Cookie 从头里挪走。
        raw_headers = headers
        headers = _normalize_headers(headers)
        # 指定身份则先切过去（切换时会把上一位的会话态存回它自己的槽位）
        if identity and identity != self._active_identity:
            if identity not in self._identities:
                return {
                    "ok": False,
                    "error": f"身份 {identity} 未登记",
                    "identities": sorted(self._identities.keys()),
                    "guidance": "先用 identity_set 登记该账号的 cookie/鉴权头，再用 identity=... 指定。",
                }
            self._identity_save_current()
            if not self._identity_load(identity):
                return {"ok": False, "error": f"身份 {identity} 加载失败"}
        incoming_cookie = _pop_header(headers, "Cookie")
        overlay = _parse_cookie_header(incoming_cookie)
        files_norm = _normalize_files(files, self.work_dir)
        hub = self._cookie_hub
        # 多身份场景下不能拉全局 hub：那会把本目标的公共登录态盖到当前身份上，串号。
        if hub is not None and not self._relogin_retrying and not self._active_identity:
            try:
                hub.pull(self)
            except Exception:
                pass
        try:
            check_http_request(
                method, url, data=data, json_body=json_body, files=files_norm,
                confirm_destructive=confirm_destructive,
                confirm_reason=confirm_reason,
            )
        except NeedsConfirm as e:
            return {**_confirm_pause(e), "url": url}
        except CommandBlocked as e:
            return {"ok": False, "blocked": True, "error": str(e), "url": url}
        merged_headers, session_applied = self._apply_session(headers, url, overlay)

        req: httpx.Request | None = None
        try:
            self._ensure_proxy()
            client = self._get_http_client()
            host = _host_from_url(url) or self._target_host()
            try:
                client.cookies.clear()
            except Exception:
                pass
            self._fill_client_cookies(client, host, overlay)
            send_kwargs: dict[str, Any] = {"headers": merged_headers, "timeout": timeout}
            if files_norm:
                form_data = None
                if isinstance(data, str) and data and "=" in data:
                    form_data = dict(parse_qsl(data, keep_blank_values=True))
                send_kwargs["data"] = form_data
                send_kwargs["files"] = files_norm
            elif json_body is not None:
                send_kwargs["json"] = json_body
            else:
                send_kwargs["content"] = data
            req = client.build_request(method.upper(), url, **send_kwargs)
            with capped_resolution():
                resp = client.send(req, stream=True, follow_redirects=follow_redirects)
            from app.tools.netguard import LOOPBACK_BLOCK_ERROR, is_loopback_target
            final_url = str(getattr(resp, "url", "") or url)
            if is_loopback_target(final_url):
                try:
                    resp.close()
                except Exception:
                    pass
                return {
                    "ok": False,
                    "blocked": True,
                    "error": LOOPBACK_BLOCK_ERROR,
                    "url": url,
                }
            body, truncated = self._read_limited_response(resp)
            # 吸收整条重定向链（resp.history 里每个中间 302 + 最终响应）的 Set-Cookie，
            # 而不是只读最终 resp.cookies；再兜底吸收 client.cookies jar 里的全部。
            session_updated = self._absorb_redirect_chain(resp, client)
        except Exception as e:
            if (
                not _proxy_retried
                and self._proxy_id
                and self._is_proxy_transport_error(e)
            ):
                try:
                    from app import proxy_service
                    proxy_service.report_failure(self._proxy_id)
                except Exception:
                    pass
                self._used_proxy_ids.add(self._proxy_id)
                self._proxy_log(f"代理连接失败（{type(e).__name__}），自动切换出口重试")
                self._rotate_proxy(f"连接失败: {type(e).__name__}", mark_used=False)
                return self.http_request(
                    url, method=method, headers=raw_headers, data=data,
                    json_body=json_body, files=files,
                    follow_redirects=follow_redirects, timeout=timeout,
                    confirm_destructive=confirm_destructive,
                    confirm_reason=confirm_reason,
                    _proxy_retried=True,
                )
            return {"ok": False, "error": f"HTTP 请求异常: {e}", "url": url}
        if self._proxy_id:
            try:
                from app import proxy_service
                proxy_service.report_success(self._proxy_id)
            except Exception:
                pass

        # 原始请求行（取证/格式参考）。响应报文不再单独回传：状态码 + response_headers +
        # body 已结构化提供，raw_response 会与它们 100% 重复，是当轮就纯冗余的双份大文本。
        # 模型 submit_finding 时按 prompt 规范从 body 自行裁剪取证，不依赖这份 raw_response。
        raw_req = self._raw_request(req, data, json_body)

        result = {
            "ok": True,
            "status_code": resp.status_code,
            "url": str(resp.url),
            "response_headers": dict(resp.headers),
            "body": _truncate(body),
            "body_len": len(body),
            "body_truncated": truncated,
            "raw_request": _truncate(raw_req, 1536),
        }
        # 跟随重定向时给出跳转链摘要，方便 agent 看清 CAS/SSO 登录流程走到哪、最终落在哪。
        try:
            hist = list(getattr(resp, "history", []) or [])
            if hist:
                chain = [f"{h.status_code} {h.request.method} {str(h.url)}" for h in hist]
                chain.append(f"{resp.status_code} {resp.request.method} {str(resp.url)}")
                result["redirect_chain"] = chain[:12]
                result["final_url"] = str(resp.url)
        except Exception:
            pass
        if session_applied:
            result["session_applied"] = session_applied
        if self._active_identity:
            result["identity"] = self._active_identity
        if session_updated:
            result["session_cookies_updated"] = session_updated
        replayed = self._maybe_rotate_on_waf(
            result,
            url=url,
            method=method,
            raw_headers=raw_headers,
            data=data,
            json_body=json_body,
            files=files,
            follow_redirects=follow_redirects,
            timeout=timeout,
            confirm_destructive=confirm_destructive,
            confirm_reason=confirm_reason,
            proxy_retried=_proxy_retried,
        )
        if replayed is not None:
            return replayed
        if hub is not None:
            try:
                hub.push(self)
            except Exception:
                pass
            if not self._relogin_retrying:
                try:
                    if hub.maybe_relogin(self, result):
                        self._relogin_retrying = True
                        try:
                            return self.http_request(
                                url, method=method, headers=headers, data=data,
                                json_body=json_body, files=files,
                                follow_redirects=follow_redirects, timeout=timeout,
                                confirm_destructive=confirm_destructive,
                                confirm_reason=confirm_reason,
                            )
                        finally:
                            self._relogin_retrying = False
                except Exception:
                    self._relogin_retrying = False
        return result

    # ---- 会话状态管理（全模式）----
    def _target_host(self) -> str:
        return _host_from_url(self.target)

    def _rebuild_cookie_map(self) -> None:
        mapped: dict[str, str] = {}
        for e in self._cookie_jar:
            mapped[e["name"]] = e["value"]
        self._session_cookies = mapped

    def _put_cookie_entry(
        self,
        name: str,
        value: str,
        domain: str = "",
        path: str = "/",
        updated: Optional[list[str]] = None,
    ) -> None:
        name = str(name or "").strip()
        if not name:
            return
        value = str(value)[:4096]
        domain = (domain or "").lstrip(".").lower()
        path = path or "/"
        for e in self._cookie_jar:
            if e["name"] == name and (e.get("domain") or "") == domain:
                e["value"] = value
                e["path"] = path
                if updated is not None and name not in updated:
                    updated.append(name)
                self._rebuild_cookie_map()
                return
        if len(self._cookie_jar) >= _SESSION_MAX_COOKIES:
            self._rebuild_cookie_map()
            return
        self._cookie_jar.append({"name": name, "value": value, "domain": domain, "path": path})
        if updated is not None and name not in updated:
            updated.append(name)
        self._rebuild_cookie_map()

    def _cookies_for_host(self, host: str, overlay: Optional[dict[str, str]] = None) -> dict[str, str]:
        picked: dict[str, tuple[int, str]] = {}
        for e in self._cookie_jar:
            if not _cookie_host_ok(e.get("domain") or "", host):
                continue
            spec = len(e.get("domain") or "")
            prev = picked.get(e["name"])
            if prev is None or spec >= prev[0]:
                picked[e["name"]] = (spec, e["value"])
        out = {k: v[1] for k, v in picked.items()}
        if overlay:
            out.update(overlay)
        return out

    def _fill_client_cookies(
        self,
        client: httpx.Client,
        host: str,
        overlay: Optional[dict[str, str]] = None,
    ) -> None:
        for e in self._cookie_jar:
            d = e.get("domain") or host
            try:
                client.cookies.set(
                    e["name"], e["value"],
                    domain=d,
                    path=e.get("path") or "/",
                )
            except Exception:
                pass
        if overlay:
            for k, v in overlay.items():
                try:
                    client.cookies.set(k, v, domain=host, path="/")
                except Exception:
                    pass

    def _apply_session(
        self,
        headers: Optional[dict[str, str]],
        url: str = "",
        overlay: Optional[dict[str, str]] = None,
    ) -> tuple[dict[str, str], list[str]]:
        try:
            merged: dict[str, str] = {}
            applied: list[str] = []
            for k, v in self._session_headers.items():
                merged[k] = v
            if headers:
                for k, v in headers.items():
                    if k.lower() == "cookie":
                        continue
                    merged[k] = v
            host = _host_from_url(url) or self._target_host()
            jar_cookies = self._cookies_for_host(host, overlay)
            if jar_cookies:
                merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar_cookies.items())
                applied.append(f"Cookie({len(jar_cookies)})")
            if self._session_headers:
                applied.append(f"headers({len(self._session_headers)})")
            if not any(k.lower() == "user-agent" for k in merged):
                merged["User-Agent"] = BROWSER_UA
            return merged, applied
        except Exception:
            fallback = dict(headers) if headers else {}
            if not any(k.lower() == "user-agent" for k in fallback):
                fallback["User-Agent"] = BROWSER_UA
            return fallback, []

    def _absorb_cookie_obj(self, ck: Any, fallback_host: str, updated: list[str]) -> None:
        name = getattr(ck, "name", "") or ""
        value = getattr(ck, "value", "") or ""
        if not name:
            return
        domain = (getattr(ck, "domain", None) or fallback_host or "").lstrip(".")
        path = getattr(ck, "path", None) or "/"
        self._put_cookie_entry(name, value, domain=domain, path=path, updated=updated)

    def _absorb_redirect_chain(self, resp: httpx.Response, client: "httpx.Client") -> list[str]:
        updated: list[str] = []
        try:
            for hist in list(getattr(resp, "history", []) or []):
                host = _host_from_url(str(getattr(hist, "url", "") or ""))
                try:
                    for ck in hist.cookies.jar:
                        self._absorb_cookie_obj(ck, host, updated)
                except Exception:
                    try:
                        for name, value in hist.cookies.items():
                            self._put_cookie_entry(name, value, domain=host, path="/", updated=updated)
                    except Exception:
                        pass
            host = _host_from_url(str(getattr(resp, "url", "") or ""))
            try:
                for ck in resp.cookies.jar:
                    self._absorb_cookie_obj(ck, host, updated)
            except Exception:
                try:
                    for name, value in resp.cookies.items():
                        self._put_cookie_entry(name, value, domain=host, path="/", updated=updated)
                except Exception:
                    pass
            try:
                for ck in client.cookies.jar:
                    fb = (getattr(ck, "domain", None) or host or "").lstrip(".")
                    self._absorb_cookie_obj(ck, fb, updated)
            except Exception:
                pass
        except Exception:
            pass
        return updated

    # ---- 多身份（越权/IDOR 取证）----
    def _identity_snapshot(self) -> dict[str, Any]:
        return {
            "jar": [dict(e) for e in self._cookie_jar],
            "headers": dict(self._session_headers),
            "at": time.time(),
        }

    def _identity_save_current(self) -> None:
        """把当前生效的会话态写回它所属的身份槽。"""
        if self._active_identity:
            self._identities[self._active_identity] = self._identity_snapshot()

    def _identity_load(self, name: str) -> bool:
        snap = self._identities.get(name)
        if snap is None:
            return False
        self._cookie_jar = [dict(e) for e in (snap.get("jar") or [])]
        self._session_headers = dict(snap.get("headers") or {})
        self._rebuild_cookie_map()
        self._active_identity = name
        return True

    def _identity_write_material(
        self,
        cookies: Optional[dict[str, str]] = None,
        headers: Optional[dict[str, str]] = None,
        clear: bool = False,
    ) -> None:
        """把 cookie/头写进当前（临时切换出来的）jar 槽位。"""
        host = self._target_host()
        if clear:
            self._cookie_jar = []
            self._session_headers = {}
            self._rebuild_cookie_map()
        if isinstance(cookies, dict):
            for k, v in cookies.items():
                if isinstance(k, str):
                    self._put_cookie_entry(k, str(v)[:4096], domain=host, path="/")
        if isinstance(headers, dict):
            for k, v in headers.items():
                if not isinstance(k, str):
                    continue
                if k.lower() == "cookie":
                    for ck, cv in _parse_cookie_header(str(v)).items():
                        self._put_cookie_entry(ck, cv, domain=host, path="/")
                    continue
                if k in self._session_headers or len(self._session_headers) < _SESSION_MAX_HEADERS:
                    self._session_headers[k] = str(v)[:4096]

    def identity_set(
        self,
        name: str,
        cookies: Optional[dict[str, str]] = None,
        headers: Optional[dict[str, str]] = None,
        activate: bool = True,
    ) -> dict[str, Any]:
        """登记一个命名身份（如 a/b/admin），用于越权对比。"""
        try:
            label = str(name or "").strip()[:32]
            if not label:
                return {"ok": False, "error": "name 不能为空，建议用 a / b / admin / user1 这类短名"}
            self._identity_save_current()
            snap = self._identities.get(label) or {"jar": [], "headers": {}}
            saved_jar, saved_headers = self._cookie_jar, self._session_headers
            saved_active = self._active_identity
            try:
                self._cookie_jar = [dict(e) for e in (snap.get("jar") or [])]
                self._session_headers = dict(snap.get("headers") or {})
                self._active_identity = label
                self._rebuild_cookie_map()
                self._identity_write_material(cookies, headers)
                self._identities[label] = self._identity_snapshot()
            finally:
                self._cookie_jar, self._session_headers = saved_jar, saved_headers
                self._active_identity = saved_active
                self._rebuild_cookie_map()
            if activate:
                self._identity_load(label)
            return {
                "ok": True,
                "name": label,
                "active": self._active_identity or "",
                "identities": sorted(self._identities.keys()),
                "cookies": sorted({
                    e["name"] for e in (self._identities.get(label) or {}).get("jar") or []
                }),
                "guidance": (
                    "身份已登记。越权验证要点：用 compare_as 让同一 URL 分别以各身份发一次，"
                    "若 A 身份拿到的是 B 的数据，才算越权实锤。"
                ),
            }
        except Exception as e:
            return {"ok": False, "error": f"identity_set 异常: {type(e).__name__}: {e}"}

    def identity_use(self, name: str) -> dict[str, Any]:
        """切换当前默认身份（之后不带 identity 的 http_request 都用它）。"""
        label = str(name or "").strip()
        if not label:
            return {"ok": False, "error": "name 不能为空"}
        if label == "" or label not in self._identities:
            return {
                "ok": False,
                "error": f"身份 {label} 未登记",
                "identities": sorted(self._identities.keys()),
            }
        self._identity_save_current()
        if not self._identity_load(label):
            return {"ok": False, "error": f"身份 {label} 加载失败"}
        return {
            "ok": True,
            "active": label,
            "identities": sorted(self._identities.keys()),
            "guidance": "已切换；后续 http_request 自动携带该身份，讲清你现在以谁的身份在测。",
        }

    def register_account(
        self,
        identity: str,
        url: str,
        method: str = "POST",
        data: Optional[str] = None,
        json_body: Optional[Any] = None,
        headers: Optional[dict[str, str]] = None,
        follow_redirects: bool = True,
        account_name: str = "",
        contact: str = "",
        usage: str = "",
        privilege: str = "user",
        allow_duplicate: bool = False,
    ) -> dict[str, Any]:
        """注册一个测试账号，并把拿到的会话直接登记成命名身份。

        privilege：这个账号在目标站上的权限（user/admin/superadmin），
        注册出来的账号通常是 user；越权测试要靠 A、B 的权限差异说话。
        

        关键点是「隔离」：注册必须用一个干净的会话槽位，不能把主账号的 cookie 带过去，
        否则新账号会顶着旧登录态、拿回来的会话也不可信。注册成功后自动 identity_set，
        之后就能直接 compare_as 做越权对比，不用手工复制 cookie。
        """
        label = str(identity or "").strip()[:32]
        if not label:
            return {"ok": False, "error": "identity 不能为空，建议用 b / c 这类短名"}
        target = str(url or "").strip()
        if not target:
            return {"ok": False, "error": "url 不能为空：填注册接口的完整地址"}

        # 注册前先查台账：同站点已有可用账号就复用，别重复注册（目标方最容易告警的行为）
        from app import accounts_ledger
        from app.urlnorm import safe_urlparse

        try:
            host = (safe_urlparse(target).hostname or "").lower()
        except Exception:
            host = ""
        existing = accounts_ledger.find_active(host) if (host and not allow_duplicate) else None
        if existing:
            return {
                "ok": False,
                "reused": True,
                "existing_account": existing.get("account_name") or "",
                "identity": existing.get("identity_slot") or "",
                "account_id": existing.get("id") or "",
                "error": (
                    f"该站点（{host}）已登记过测试账号 {existing.get('account_name') or ''}，"
                    "请直接复用，不要重复注册"
                ),
                "guidance": (
                    "用 identity_set 把台账里那个账号的 cookie/token 登记成身份再对比；"
                    "确实需要新账号时，先说明理由（如账号已被封）再注册。"
                ),
            }

        # 保存现场：当前身份状态、jar、活动身份、全局 cookie hub
        self._identity_save_current()
        saved_jar = self._cookie_jar
        saved_headers = self._session_headers
        saved_active = self._active_identity
        saved_hub = self._cookie_hub
        try:
            self._cookie_jar = []
            self._session_headers = {}
            self._active_identity = ""
            self._cookie_hub = None      # 注册期不拉公共登录态，保证是真正的新会话
            self._rebuild_cookie_map()
            resp = self.http_request(
                target, method=method, headers=headers, data=data,
                json_body=json_body, follow_redirects=follow_redirects,
            )
            cookies = {e["name"]: e["value"] for e in self._cookie_jar}
            sess_headers = dict(self._session_headers)
        finally:
            self._cookie_jar = saved_jar
            self._session_headers = saved_headers
            self._active_identity = saved_active
            self._cookie_hub = saved_hub
            self._rebuild_cookie_map()

        if not resp.get("ok"):
            return {
                "ok": False,
                "error": f"注册请求失败：{str(resp.get('error') or '')[:200]}",
                "guidance": "确认注册接口、方法、字段名；需要验证码/短信的先解决验证码再重试。",
            }
        if not cookies and not sess_headers:
            return {
                "ok": False,
                "status": resp.get("status_code"),
                "body_head": str(resp.get("body") or "")[:300],
                "error": "注册请求有响应，但没拿到任何会话（无 Set-Cookie、也无鉴权头）",
                "guidance": (
                    "可能注册成功但需要再走一步登录，或会话放在 JSON body 里（如 token 字段）。"
                    "把 token 用 identity_set 的 headers 手工登记成身份。"
                ),
            }

        reg = self.identity_set(label, cookies=cookies, headers=sess_headers, activate=False)

        # 落台账：凭证明文存（报告要附给审核复现），但只进台账、不进事件流
        cookie_text = "; ".join(f"{k}={v}" for k, v in cookies.items())
        token_text = str(sess_headers.get("Authorization") or "")
        pwd = ""
        uname = ""
        if isinstance(data, str) and data:
            try:
                pairs = dict(parse_qsl(data, keep_blank_values=True))
                pwd = str(pairs.get("password") or pairs.get("passwd") or pairs.get("pwd") or "")
                uname = str(pairs.get("username") or pairs.get("user") or pairs.get("account") or "")
            except Exception:
                pass
        if isinstance(json_body, dict):
            pwd = pwd or str(json_body.get("password") or json_body.get("pwd") or "")
            uname = uname or str(json_body.get("username") or json_body.get("user") or "")
        account_name = (account_name or uname or f"SRC_TEST_{label}")[:120]
        entry = accounts_ledger.record(
            task_id=getattr(self, "task_id", "") or "",
            host=host,
            register_url=target,
            account_name=account_name,
            contact=str(contact or "")[:200],
            password=pwd,
            token=token_text,
            cookie=cookie_text,
            identity_slot=label,
            usage=str(usage or "")[:300],
            privilege=str(privilege or "user").strip().lower() or "user",
            source="registered",
        )

        return {
            "ok": bool(reg.get("ok")),
            "identity": label,
            "status": resp.get("status_code"),
            "cookies": sorted(cookies.keys()),
            "headers": sorted(sess_headers.keys()),
            "body_head": str(resp.get("body") or "")[:200],
            "identities": sorted(self._identities.keys()),
            "account_id": (entry or {}).get("id", ""),
            "guidance": (
                f"测试账号已注册并登记为身份 {label}。现在可以用 "
                f"compare_as(url, [\"a\",\"{label}\"]) 对比同一接口，"
                "用主账号读新账号的对象来验证越权；新账号名里带 SRC_TEST_ 便于识别和清理。"
            ),
        }

    def record_account(
        self,
        host: str = "",
        account_name: str = "",
        username: str = "",
        password: str = "",
        token: str = "",
        cookie: str = "",
        privilege: str = "unknown",
        source: str = "leaked",
        contact: str = "",
        identity_slot: str = "",
        usage: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        """把「不是自己注册」的账号也记进台账（泄露凭证、用户提供、手工登记）。

        越权测试真正要看的是「手上这几个账号各自什么权限」：一个来自泄露库的
        管理员账号和一个自己注册的普通账号，对比出来的才是垂直越权。
        """
        from app import accounts_ledger
        from app.urlnorm import safe_urlparse

        host = (host or "").strip().lower()
        if not host:
            try:
                host = (safe_urlparse(self.target).hostname or "").lower()
            except Exception:
                host = ""
        if not host:
            return {"ok": False, "error": "缺少站点：传 host 或确保当前目标可解析"}

        entry = accounts_ledger.record(
            task_id=getattr(self, "task_id", "") or "",
            host=host,
            account_name=(account_name or username or "")[:120],
            contact=str(contact or "")[:200],
            password=str(password or ""),
            token=str(token or ""),
            cookie=str(cookie or ""),
            identity_slot=str(identity_slot or "")[:32],
            privilege=str(privilege or "unknown").strip().lower(),
            source=str(source or "leaked").strip().lower(),
            usage=str(usage or "")[:300],
            note=str(note or "")[:500],
        )
        if entry is None:
            return {"ok": False, "error": "写入台账失败（数据库不可写？）"}
        return {
            "ok": True,
            "account_id": entry.get("id", ""),
            "host": host,
            "account_name": entry.get("account_name", ""),
            "privilege": entry.get("privilege", ""),
            "source": entry.get("source", ""),
            "guidance": (
                "已记入测试账号台账。如果这个账号还没登记成身份，"
                "用 identity_set 把它的 cookie/token 挂成 a/b，再 compare_as 做权限对比。"
            ),
        }

    def identity_list(self) -> dict[str, Any]:
        self._identity_save_current()
        return {
            "ok": True,
            "active": self._active_identity or "",
            "identities": [
                {
                    "name": name,
                    "cookies": sorted({e["name"] for e in (snap.get("jar") or [])}),
                    "headers": sorted((snap.get("headers") or {}).keys()),
                }
                for name, snap in sorted(self._identities.items())
            ],
        }

    def compare_as(
        self,
        url: str,
        identities: Optional[list[str]] = None,
        method: str = "GET",
        headers: Optional[dict[str, str]] = None,
        data: Optional[str] = None,
        json_body: Optional[Any] = None,
        follow_redirects: bool = False,
    ) -> dict[str, Any]:
        """用多个身份依次请求同一 URL，返回差异对比。

        越权/IDOR 的核心证明：同一接口，A 和 B 拿到的数据不一样，且 A 拿到了 B 的东西。
        一次调用完成多次请求，省得模型自己切身份、自己比对两坨响应。
        """
        names = [str(n).strip() for n in (identities or []) if str(n).strip()][:3]
        if len(names) < 2:
            return {
                "ok": False,
                "error": "至少需要两个身份，例如 identities=[\"a\",\"b\"]",
                "identities": sorted(self._identities.keys()),
            }
        missing = [n for n in names if n not in self._identities]
        if missing:
            return {
                "ok": False,
                "error": f"未登记的身份: {missing}",
                "identities": sorted(self._identities.keys()),
                "guidance": "先用 identity_set 登记每个账号的 cookie/鉴权头。",
            }

        per: dict[str, Any] = {}
        for name in names:
            resp = self.http_request(
                url, method=method, headers=headers, data=data,
                json_body=json_body, follow_redirects=follow_redirects,
                identity=name,
            )
            if not resp.get("ok"):
                per[name] = {
                    "ok": False,
                    "status": resp.get("status_code"),
                    "error": str(resp.get("error") or "")[:200],
                }
                continue
            body = str(resp.get("body") or "")
            per[name] = {
                "ok": True,
                "status": resp.get("status_code"),
                "len": int(resp.get("body_len") or len(body)),
                "hash": hashlib.sha1(body.encode("utf-8", "ignore")).hexdigest()[:12],
                "sample": body[:240],
            }

        states = [v.get("status") for v in per.values() if v.get("ok")]
        hashes = {v.get("hash") for v in per.values() if v.get("ok")}
        identical = len(states) == len(per) and len(hashes) == 1
        status_list = [int(s) for s in states if isinstance(s, int)]
        denied = [s for s in status_list if s in (401, 403)]
        allowed = [s for s in status_list if s < 400]
        if not per or not any(v.get("ok") for v in per.values()):
            verdict = "全部身份请求失败：先确认 cookie/鉴权头有效、目标可达"
        elif denied and allowed:
            verdict = (
                "状态码不一致：无权限身份被拒（401/403）、有权限身份放行。"
                "继续确认放行的身份拿到的确实是受限/他人数据，这才是越权证据。"
            )
        elif identical and not denied:
            verdict = (
                "各身份都拿到完全相同的响应。注意：这不等于安全——"
                "如果这个对象本应只属于某个用户/租户/管理员，那么低权身份也能拿到它，"
                "正是访问控制缺失（水平/垂直越权）。核对对象归属；若确属公共资源才不是洞。"
            )
        elif len(set(states)) > 1:
            verdict = "状态码不同：存在鉴权/权限差异，确认高权限身份拿到的是不是受限/他人数据"
        else:
            verdict = "同一状态码但响应体不同：可能按身份返回不同数据，核对低权身份是否读到了他人/受限内容"

        return {
            "ok": True,
            "url": url,
            "method": method.upper(),
            "identities": names,
            "per_identity": per,
            # identical 只表示「各身份响应一模一样」，既可能是公共资源，也可能是访问控制缺失，
            # 必须结合对象归属判断；不要把它当安全结论。
            "identical": identical,
            "verdict": verdict,
            "guidance": (
                "只有「用 A 身份拿到 B 的数据」或「低权拿到管理功能」才算越权实锤；"
                "响应一致就不是洞，别提交。取证时把两个身份的请求响应都贴进 submit_finding。"
            ),
        }

    def session_set(
        self,
        cookies: Optional[dict[str, str]] = None,
        headers: Optional[dict[str, str]] = None,
        clear: bool = False,
    ) -> dict[str, Any]:
        try:
            if clear:
                self._session_cookies.clear()
                self._cookie_jar.clear()
                self._session_headers.clear()
            host = self._target_host()
            if isinstance(cookies, dict):
                for k, v in cookies.items():
                    if not isinstance(k, str):
                        continue
                    self._put_cookie_entry(k, str(v)[:4096], domain=host, path="/")
            if isinstance(headers, dict):
                for k, v in headers.items():
                    if not isinstance(k, str):
                        continue
                    if k.lower() == "cookie":
                        parsed = _parse_cookie_header(str(v))
                        for ck, cv in parsed.items():
                            self._put_cookie_entry(ck, cv, domain=host, path="/")
                        continue
                    if k in self._session_headers or len(self._session_headers) < _SESSION_MAX_HEADERS:
                        self._session_headers[k] = str(v)[:4096]
            out = {
                "ok": True,
                "active_cookies": sorted(self._session_cookies.keys()),
                "active_headers": sorted(self._session_headers.keys()),
                "guidance": "已更新会话态，后续 http_request 会自动携带；继续以此据点深挖受限接口。",
            }
            hub = self._cookie_hub
            if hub is not None and not clear and (self._session_cookies or self._session_headers):
                try:
                    hub.push(self)
                except Exception:
                    pass
            return out
        except Exception as e:
            return {"ok": False, "error": f"session_set 异常: {type(e).__name__}: {e}"}

    # ---- 工作笔记（跨轮持久记忆）----
    def update_notes(self, notes: str = "") -> dict[str, Any]:
        """worker 更新工作笔记。笔记每轮注入回 messages，不受历史压缩影响。"""
        self._worker_notes = (notes or "").strip()[:4000]
        return {"ok": True, "notes_len": len(self._worker_notes)}

    def session_status_block(self) -> str:
        """生成当前会话态 + 工作笔记的摘要块，供 worker 每轮注入 messages。

        这是连续性的核心：即使历史被压缩成摘要、即使过了 30 轮，worker 仍能
        '看到'自己当前持有哪些 cookie/header（登录态不断）、以及自己记录的关键
        进度（端点/凭据/已试方向/下一步计划），不会重复扫同一条路。
        """
        lines = ["# 当前状态（跨轮持久，每轮自动注入）"]
        # 会话态
        cookies = sorted(self._session_cookies.keys()) if self._session_cookies else []
        headers = sorted(self._session_headers.keys()) if self._session_headers else []
        if cookies or headers:
            lines.append(f"- 会话态：持有 cookie {cookies}，鉴权头 {headers}（http_request 自动携带）")
        else:
            lines.append("- 会话态：暂无登录态（拿到凭证后用 session_set 登记）")
        if self._identities:
            self._identity_save_current()
            labels = []
            for name in sorted(self._identities):
                mark = "（当前）" if name == self._active_identity else ""
                labels.append(f"{name}{mark}")
            lines.append(
                "- 已登记身份：" + "、".join(labels)
                + "。越权对比用 compare_as(url, [\"a\",\"b\"])，别只用一个身份下结论。"
            )
        # 工作笔记
        if self._worker_notes:
            lines.append("- 工作笔记：")
            lines.append(self._worker_notes)
        else:
            lines.append("- 工作笔记：（暂无。发现端点/凭据/token/突破口后用 update_notes 记录，否则跨轮会忘）")
        return "\n".join(lines) + "\n\n"

    def export_resume_state(self) -> dict[str, Any]:
        """导出可跨 worker 续挖的进度快照（笔记 + 会话态）。"""
        self._identity_save_current()
        return {
            "worker_notes": self._worker_notes or "",
            "session_cookies": dict(self._session_cookies or {}),
            "session_cookie_jar": [dict(e) for e in self._cookie_jar],
            "session_headers": dict(self._session_headers or {}),
            # 多个身份要一起续上，否则断点续挖后越权对比就没 B 账号了
            "identities": {
                name: {"jar": [dict(e) for e in (snap.get("jar") or [])],
                       "headers": dict(snap.get("headers") or {})}
                for name, snap in self._identities.items()
            },
            "active_identity": self._active_identity or "",
        }

    def restore_resume_state(
        self,
        *,
        worker_notes: str = "",
        session_cookies: dict | None = None,
        session_headers: dict | None = None,
        session_cookie_jar: list | None = None,
    ) -> None:
        if worker_notes:
            self._worker_notes = str(worker_notes).strip()[:4000]
        if isinstance(session_cookie_jar, list) and session_cookie_jar:
            self._cookie_jar = []
            for raw in session_cookie_jar:
                if not isinstance(raw, dict) or not raw.get("name"):
                    continue
                self._put_cookie_entry(
                    str(raw.get("name")),
                    str(raw.get("value") or "")[:4096],
                    domain=str(raw.get("domain") or ""),
                    path=str(raw.get("path") or "/"),
                )
            self._rebuild_cookie_map()
        cookies = session_cookies if isinstance(session_cookies, dict) else {}
        headers = session_headers if isinstance(session_headers, dict) else {}
        if cookies or headers:
            if not (isinstance(session_cookie_jar, list) and session_cookie_jar):
                self.session_set(cookies=cookies or None, headers=headers or None)
            elif headers:
                self.session_set(headers=headers)

    # ---- decode_transform ----
    def decode_transform(self, value: str = "", mode: str = "auto") -> dict[str, Any]:
        """编码/解码/哈希分析（纯内存，无外部副作用）。详见 tools/decoder.py。"""
        return _decode_transform(value, mode)

    # ---- OOB 带外验证（盲打场景取证）----
    def oob_new(self) -> dict[str, Any]:
        """申请一个唯一带外子域，用于证明盲 SSRF / 盲命令执行 / XXE / 盲注。"""
        from app.tools.oob import OobError, OobSession

        session = getattr(self, "_oob", None)
        if session is None:
            session = OobSession()
            self._oob = session
        try:
            domain = session.create()
        except OobError as e:
            return {
                "ok": False,
                "error": str(e)[:300],
                "guidance": "带外服务暂不可用。改用稳定时间盲或落地文件回读取证；都不行就写 deepen_lead 交棒。",
            }
        return {
            "ok": True,
            "domain": domain,
            "usage": (
                f"把 <任意标记>.{domain} 填进可疑参数/请求头/文件名/DNS 查询里。"
                "例如 http://<标记>.{d}/、Host: <标记>.{d}、filename=<标记>.{d}.txt。"
                "触发后用 oob_poll 查是否回连。"
            ).replace("{d}", domain),
            "hint": "标记用能一眼看懂目的的词，如 ssrf、xxe、cmd、oast。",
        }

    def oob_poll(self) -> dict[str, Any]:
        """查询带外回连记录；有记录即等价于服务端真实发起了请求/解析。"""
        from app.tools.oob import OobError

        session = getattr(self, "_oob", None)
        if session is None or not getattr(session, "domain", ""):
            return {
                "ok": False,
                "error": "还没有申请子域，请先调用 oob_new",
                "guidance": "先 oob_new 拿域名，再把域名塞进 payload 触发，最后回来 oob_poll。",
            }
        try:
            hits = session.poll()
        except OobError as e:
            return {
                "ok": False,
                "error": str(e)[:300],
                "guidance": "带外查询失败，可隔几秒再 poll 一次；仍失败就用时间盲/落地回读。",
            }
        return {
            "ok": True,
            "domain": session.domain,
            "count": len(hits),
            "hits": hits,
            "guidance": (
                "有 hits 说明目标服务器真实发起了 DNS/HTTP 回连，可直接作为 SSRF/盲 RCE/XXE/盲注证据提交；"
                if hits else
                "暂无回连。确认 payload 真的带上了域名（不要被编码/过滤吞掉），必要时换参数位置再试一次。"
            ),
        }

    # ---- fofa_lookup（只读资产测绘，确认归属 + 探攻击面）----
    def fofa_lookup(self, query: str = "", size: int = 10) -> dict[str, Any]:
        """对任务选定的测绘引擎发一次只读查询，返回命中规模和样本
        （host/ip/port/title/domain/org）。

        用途：① 确认目标归属（org/备案/证书）填准 owner；② 看同 IP/同域还开了
        哪些端口/服务，发现隐藏攻击面。查询统一按 FOFA 语法书写，非 FOFA 引擎
        （Quake / Hunter / …）在请求前自动翻译。只读查询，不对目标产生任何请求。
        """
        from app.engines.sync import engine_display_name, engine_search_sync, result_rows_to_dicts

        engine_name = self.engine or "fofa"
        disp = engine_display_name(engine_name)
        if not self.fofa_key:
            return {"ok": False, "error": f"未配置 {disp} key，无法查询。",
                    "guidance": "跳过测绘，直接用 http_request 验证归属（看证书/页脚/备案）。"}
        q = (query or "").strip()
        if not q:
            return {"ok": False, "kind": "arg_error", "error": "query 不能为空",
                    "guidance": f'传 {disp} 查询语法，如 ip="1.2.3.4" 或 host="example.com"。'}
        safe_size = max(1, min(int(size or 10), _FOFA_LOOKUP_MAX_SIZE))
        try:
            res = engine_search_sync(
                engine_name, self.fofa_key, q,
                page=1, page_size=safe_size, base_url=self.fofa_base_url or None,
            )
            from app.engines.meter import record_engine_search
            record_engine_search(self.task_id, "worker", q, engine_name)
        except Exception as e:
            return {"ok": False, "error": f"{disp} 调用失败: {type(e).__name__}: {e}"[:300],
                    "guidance": f"{disp} 不可用，改用 http_request 直接验证归属。"}

        sample = []
        for r in result_rows_to_dicts(res, limit=safe_size):
            sample.append({
                "host": r.get("host", ""),
                "ip": r.get("ip", ""),
                "port": r.get("port", ""),
                "title": (r.get("title", "") or "")[:120],
                "domain": r.get("domain", ""),
                "org": r.get("org", ""),
                "protocol": r.get("protocol", ""),
            })
        return {
            "ok": True,
            "query": q,
            "engine": engine_name,
            "size": res.size,
            "sample": sample,
            "guidance": "据此核实 owner 归属、发现同 IP/同域其它端口与服务；测绘只读，验证仍需 http_request 实证。",
        }

    @staticmethod
    def _read_limited_response(resp: httpx.Response) -> tuple[str, bool]:
        chunks: list[bytes] = []
        total = 0
        truncated = False
        try:
            for chunk in resp.iter_bytes():
                if not chunk:
                    continue
                if total + len(chunk) > _HTTP_MAX_BYTES:
                    room = max(0, _HTTP_MAX_BYTES - total)
                    if room:
                        chunks.append(chunk[:room])
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
        finally:
            resp.close()
        body = b"".join(chunks).decode(resp.encoding or "utf-8", "replace")
        if truncated:
            body += f"\n\n...[响应超过 {_HTTP_MAX_BYTES} 字节，已截断以保护内存]..."
        return body, truncated

    @staticmethod
    def _raw_request(req: httpx.Request, data: Optional[str], json_body: Any) -> str:
        lines = [f"{req.method} {req.url.raw_path.decode('latin-1')} HTTP/1.1"]
        lines.append(f"Host: {req.url.host}")
        for k, v in req.headers.items():
            if k.lower() == "host":
                continue
            lines.append(f"{k}: {v}")
        body = ""
        if req.content:
            try:
                body = req.content.decode("utf-8", "replace")
            except Exception:
                body = "<binary>"
        return "\n".join(lines) + "\n\n" + body

    # ---- analyze_javascript（条件开放给 worker）----
    def analyze_javascript(
        self,
        url: str = "",
        text: str = "",
        max_depth: int = 2,
        max_assets: int = 80,
    ) -> dict[str, Any]:
        """分析入口 URL 或 JS 文本，返回高价值链路和统一接口清单。"""
        try:
            safe_depth = max(0, min(int(max_depth or 2), 4))
            safe_assets = max(1, min(int(max_assets or 80), 150))
            if url:
                result = analyze_js_url(url, max_depth=safe_depth, max_assets=safe_assets)
            elif text:
                result = analyze_js_text(text[:800_000], base_url=self.target, source="worker_text")
            else:
                return {
                    "ok": False,
                    "kind": "arg_error",
                    "error": "analyze_javascript 需要 url 或 text",
                    "guidance": "传入口 URL 或已抓到的 JS 文本；不要空调用。",
                }
            return {
                "ok": True,
                "summary": result.get("summary", {}),
                "chains": result.get("chains", [])[:8],
                "endpoint_inventory": result.get("endpoint_inventory", [])[:80],
                "assets": result.get("assets", [])[:30],
                "fetch_errors": result.get("fetch_errors", [])[:20],
                "guidance": self._js_analyze_guidance(result),
            }
        except Exception as e:
            return {"ok": False, "error": f"JS 分析异常: {type(e).__name__}: {e}"}

    @staticmethod
    def _js_analyze_guidance(result: dict[str, Any]) -> str:
        chains = result.get("chains") or []
        kinds = {c.get("kind") for c in chains if isinstance(c, dict)}
        base = (
            "这些只是 JS 静态线索。优先按 chains 里的 probes 用 http_request/run_shell 做真实验证；"
            "没有实证危害不要 submit_finding。"
        )
        errs = result.get("fetch_errors") or []
        if errs:
            first = errs[0] if isinstance(errs[0], dict) else {}
            status = first.get("status")
            if status:
                base += (
                    f" 抓取失败是 HTTP {status}（目标拒绝/需鉴权），不是容器不出网："
                    "用 http_request 带 Cookie/Referer 抓到页面或 JS 后，"
                    "把内容传给 analyze_javascript(text=...) 再分析。"
                )
            else:
                base += (
                    " 抓取失败是网络层错误（DNS/连接），不是目标拒绝；"
                    "先确认主机可达，再用 http_request 抓取后传 text 分析。"
                )
        if "client_signed_encrypted_api" in kinds:
            return (
                base
                + " 已命中「客户端签名+AES 加密请求体」链路：立刻提取 ClientAppID/ClientAppSecret/AES 口令，"
                "按前端算法构造请求。用 eval_javascript 跑登录页加密函数得到密文再 POST；"
                "只发现密钥不算洞。"
            )
        if "frontend_secret_followup" in kinds:
            return base + " 发现高价值 secret：继续搜索签名/加密函数并伪造一次受限调用。"
        return base

    def eval_javascript(self, code: str = "", timeout: int = 8) -> dict[str, Any]:
        src = (code or "").strip()
        if not src:
            return {"ok": False, "kind": "arg_error", "error": "code 为空"}
        if len(src) > 120_000:
            src = src[:120_000]
        t = max(1, min(int(timeout or 8), 20))
        p = None
        for bin_name in ("node", "nodejs"):
            try:
                p = subprocess.run(
                    [bin_name, "-e", src],
                    capture_output=True,
                    timeout=t,
                    cwd=str(self.work_dir),
                    env={**os.environ, "NODE_PATH": str(self.work_dir)},
                )
                break
            except FileNotFoundError:
                continue
            except subprocess.TimeoutExpired:
                return {"ok": False, "timed_out": True, "error": "eval_javascript 超时"}
            except Exception as e:
                return {"ok": False, "error": f"eval_javascript 异常: {type(e).__name__}: {e}"}
        if p is None:
            return {
                "ok": False,
                "error": "容器内无 node。用 run_shell 把加密改写成 python 计算，或 session_set 注入已有 Cookie。",
            }
        out = (p.stdout or b"").decode("utf-8", "replace")
        err = (p.stderr or b"").decode("utf-8", "replace")
        return {
            "ok": p.returncode == 0,
            "output": _truncate(out),
            "stderr": _truncate(err, 1500),
            "return_code": p.returncode,
            "guidance": "把 stdout 的密文/签名填进 http_request 的 data/json_body；这不是浏览器，DOM/window 不可用。",
        }

    # ---- suggest_waf_bypass（纯本地，不发网络）----
    def suggest_waf_bypass(
        self,
        payload: str,
        status_code: int | None = None,
        response_headers: Optional[dict[str, Any]] = None,
        response_body: str = "",
        context: str = "generic",
    ) -> dict[str, Any]:
        try:
            return _suggest_waf_bypass(
                payload=payload,
                status_code=status_code,
                response_headers=response_headers,
                response_body=response_body,
                context=context,
            )
        except Exception as e:
            return {"ok": False, "error": f"WAF 建议生成异常: {type(e).__name__}: {e}"}
