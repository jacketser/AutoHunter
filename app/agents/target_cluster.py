"""目标同款系统聚类与冷却策略。

解决 FOFA 搜集到同一厂商/同一套系统的大量不同前缀资产时，worker 反复打同款无果、
持续烧 token 的问题。这里不落新字段，实时从 host/title/org 计算 cluster key。
"""
from __future__ import annotations

import os
import re

CLUSTER_DEAD_THRESHOLD = int(os.environ.get("TARGET_CLUSTER_DEAD_THRESHOLD", "3"))
CLUSTER_PENDING_LIMIT = int(os.environ.get("TARGET_CLUSTER_PENDING_LIMIT", "3"))
# 企业 SRC 默认关闭同款簇限流：企业目标本就集中在用户指定的少数根域名下
# （xxx.厂.com 一大片都是该打的指定资产，product_title 多为空会退化成按 root 聚类），
# 若沿用 EduSRC 的「同 root 域名簇 pending<=3」限流，会把绝大多数企业资产误判成
# 「同款刷屏」直接 skip（实测 51 个目标卡 skip_cluster_pending）。设为 0/false 即禁用。
ENTERPRISE_CLUSTER_LIMIT = os.environ.get("ENTERPRISE_CLUSTER_LIMIT", "0").lower() in ("1", "true", "yes")


def cluster_limit_enabled(src_type: str | None) -> bool:
    """该 src_type 是否启用同款簇限流。EduSRC 启用；企业 SRC 默认禁用。"""
    from app.agents.prompts import is_enterprise_src
    if is_enterprise_src(src_type):
        return ENTERPRISE_CLUSTER_LIMIT
    return True

_CN_2LD_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
}

# 错误页/WAF 页标题：这类标题不代表产品或业务系统，不能拿来聚类，
# 否则「整校几千个 403 页面」会被压成一个巨型簇，一次性全部冷却。
_ERROR_TITLE_RE = re.compile(
    r"^(?:30[12]|40[0-9]|41[0-9]|50[0-9])\b"
    r"|^(?:found|moved permanently|moved temporarily)$"
    r"|forbidden|unauthorized|not found|bad gateway|service unavailable"
    r"|access denied|访问被拒绝|禁止访问|页面不存在|系统维护|网站维护|waf|拦截",
    re.I,
)

# 通用组织名：CERNET 这类是网络出口而不是业务归属，参与聚类只会把整校归一簇。
_GENERIC_ORGS = frozenset({
    "chinaeducationandresearchnetworkcenter",
    "chinaeducationandresearchnetwork",
    "cernet",
    "中国教育和科研计算机网",
    "中国教育网",
    "教科网",
})


def is_error_page_title(title: str) -> bool:
    """标题是否只是错误页/WAF 拦截页（不代表业务系统）。"""
    text = (title or "").strip()
    if not text:
        return False
    return bool(_ERROR_TITLE_RE.search(text))


def is_deadish(status: str, verdict: str = "", reason: str = "") -> bool:
    """该目标是否算「同款簇打不穿」。

    只认真正的 dead（无洞/超时/无可利用/无果/自动收敛/打不穿/超时）；
    冷却跳过不算，否则「因冷却被跳过」会反过来加固冷却，簇永远解不开。
    """
    if status != "dead":
        return False
    if verdict in ("no_vuln", "timeout"):
        return True
    text = (reason or "").lower()
    return any(marker in text for marker in ("无可利用", "无果", "自动收敛", "打不穿", "timeout", "超时"))


def root_domain(host_or_url: str) -> str:
    host = _host_only(host_or_url)
    if not host:
        return ""
    # IP/localhost 不做域名拆分
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", host) or host == "localhost":
        return host
    # IPv6(归一化后为带括号形式 [..] / [..]:port，映射型含 '.')不能按 '.' 拆域名
    if host.startswith("["):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    suffix2 = ".".join(labels[-2:])
    suffix3 = ".".join(labels[-3:])
    if suffix2 in _CN_2LD_SUFFIXES and len(labels) >= 3:
        return suffix3
    return ".".join(labels[-2:])


def target_cluster_key(host_or_url: str, title: str = "", org: str = "") -> str:
    host = _host_only(host_or_url)
    if not host:
        return ""
    # 错误页/WAF 页：识别不出产品，按单 host 成簇，避免整校几千个页面被压成一簇。
    if is_error_page_title(title):
        return host
    root = root_domain(host)
    if not root:
        return ""
    product = product_title(title)
    # 有产品标题时用 root+产品；没有标题时用 root 兜底，专治同厂商多租户前缀刷屏。
    if product:
        return f"{root}|{product}"
    org_key = _norm(org)
    if org_key and org_key not in _GENERIC_ORGS:
        return f"{root}|org:{org_key[:40]}"
    return root


def product_title(title: str) -> str:
    text = _norm(title)
    if not text:
        return ""
    # 去掉常见学校/单位前缀，让「东南大学作业管理平台」「四川大学作业管理平台」
    # 聚成同一个产品标题。
    text = re.sub(r"^[\u4e00-\u9fff]{2,24}(?:大学|学院|学校|中学|小学|中心|研究院|职业技术学院)", "", text)
    text = re.sub(r"^(?:欢迎登录|登录|首页|智慧|数字化)", "", text)
    text = re.sub(r"(?:系统首页|首页|登录)$", "", text)
    if len(text) < 4:
        return ""
    return text[:60]


def should_cooldown_cluster(state: dict[str, int]) -> bool:
    return int(state.get("deadish", 0)) >= CLUSTER_DEAD_THRESHOLD


def cooldown_reason(state: dict[str, int], sample: str = "") -> str:
    deadish = int(state.get("deadish", 0))
    sample_part = f"，样本：{sample}" if sample else ""
    return f"同款系统簇已有 {deadish} 个目标打不穿/进入硬骨头库{sample_part}，后续同簇资产冷却跳过以节省 token"


def pending_limit_reason(state: dict[str, int], limit: int | None = None) -> str:
    pending = int(state.get("pending", 0))
    lim = limit if limit is not None else CLUSTER_PENDING_LIMIT
    return f"同款系统簇当前待派发/运行中 {pending} 个，已达上限 {lim}，后续同簇资产暂跳过以防队列刷屏"


def cluster_state_for_rows(rows) -> dict[str, dict[str, int]]:
    """按当前聚类口径统计每个簇的 deadish / pending（供派发与解冻复用）。"""
    state: dict[str, dict[str, int]] = {}
    for t in rows:
        key = target_cluster_key(
            getattr(t, "host", "") or getattr(t, "url", ""),
            getattr(t, "title", "") or "",
            getattr(t, "org", "") or "",
        )
        if not key:
            continue
        item = state.setdefault(key, {"deadish": 0, "pending": 0})
        status = (getattr(t, "status", "") or "")
        if status in ("queued", "assigned", "scanning"):
            item["pending"] += 1
        elif is_deadish(
            status,
            getattr(t, "verdict", "") or "",
            getattr(t, "dead_reason", "") or getattr(t, "last_error", "") or "",
        ):
            item["deadish"] += 1
    return state


def plan_cluster_requeue(all_rows, candidates, *, threshold: int | None = None,
                         pending_limit: int | None = None,
                         include_error_pages: bool = False):
    """从 skipped 目标里挑出可以解冻的，返回 (to_requeue, stats)。

    判定：所在簇当前 deadish < 阈值（仅 cooldown 类）且 pending < 上限；
    每挑一个就把该簇 pending +1，避免一次解冻又把簇塞爆。
    默认跳过错误页/WAF 页目标（403/404 这类，放出去只会烧 token）。
    """
    th = CLUSTER_DEAD_THRESHOLD if threshold is None else int(threshold)
    pl = CLUSTER_PENDING_LIMIT if pending_limit is None else int(pending_limit)
    state = cluster_state_for_rows(all_rows)
    picked: list = []
    blocked_dead = 0
    blocked_pending = 0
    skipped_error_page = 0
    for t in candidates:
        title = getattr(t, "title", "") or ""
        if not include_error_pages and is_error_page_title(title):
            skipped_error_page += 1
            continue
        key = target_cluster_key(
            getattr(t, "host", "") or getattr(t, "url", ""),
            title,
            getattr(t, "org", "") or "",
        )
        item = state.setdefault(key, {"deadish": 0, "pending": 0})
        verdict = (getattr(t, "verdict", "") or "")
        if verdict == "skip_cluster_cooldown" and int(item["deadish"]) >= th:
            blocked_dead += 1
            continue
        if int(item["pending"]) >= pl:
            blocked_pending += 1
            continue
        picked.append(t)
        item["pending"] += 1
    return picked, {
        "candidates": len(candidates),
        "eligible": len(picked),
        "blocked_deadish": blocked_dead,
        "blocked_pending": blocked_pending,
        "skipped_error_page": skipped_error_page,
        "threshold": th,
        "pending_limit": pl,
    }


def _host_only(host_or_url: str) -> str:
    from app.urlnorm import normalize_host as _norm
    try:
        return _norm(host_or_url)
    except Exception:
        return (host_or_url or "").strip().lower().strip("/")


def _norm(value: str) -> str:
    return "".join(
        ch.lower() for ch in (value or "")
        if ch.isalnum() or "\u4e00" <= ch <= "\u9fff"
    )
