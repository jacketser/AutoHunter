"""任务复盘：把一次挖掘的成败经验聚合成可复用情报。

背景：现有 _harvest_intel 只在**出洞时**沉淀「成过什么」（指纹/端点/画像），
失败的经验随任务结束蒸发。但数据显示失败才是大头（4550 个目标里 2728 个撞端点
故障、1937 个 no_vuln、深挖 4 轮以上出洞率 0.9%）——「什么打法打不动」最值得沉淀。

这里做两件事：
1. 聚合：死因聚类、深挖空转、LLM 失败占比、情报复用情况；
2. 沉淀：把成簇的失败模式写成 kind=avoid 的情报，派发时随 intel_block 注入，
   让 worker 知道「这类目标别这么打」，和「该这么打」配对。

全程纯 SQL 聚合 + 模板渲染，**不调用 LLM**，所以可以在任务结束时自动跑。
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Finding, Intel, Target, Task, TaskEvent, to_cst_iso

# 死因聚类阈值：同一类死因在任务内出现这么多次，才值得沉淀成负面模式
_CLUSTER_MIN_COUNT = int(__import__("os").environ.get("RETRO_AVOID_MIN_COUNT", "3"))
_MAX_CLUSTERS = 8
_MAX_SAMPLES = 3

_RE_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_RE_URL = re.compile(r"https?://\S+")
_RE_HOST = re.compile(r"\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+\b", re.I)
_RE_NUM = re.compile(r"\d+")   # 单数字也归一：「已有 3 个 / 4 个」必须聚成同一类


def normalize_reason(text: str) -> str:
    """把死因里的具体目标/数字抹掉，聚成可复用的模式文本。"""
    raw = (text or "").strip()
    if not raw:
        return ""
    s = _RE_URL.sub("<url>", raw)
    s = _RE_IP.sub("<ip>", s)
    s = _RE_HOST.sub("<host>", s)
    s = _RE_NUM.sub("<n>", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:80]


def classify_failure(reason: str) -> str:
    """粗分失败类别，便于前端分类展示与后续筛选。

    注意 prefilter 这一类：它是**派发前**的评分/跳过决定（如「评分 -5 <= -5，
    命中低成功率特征」），不是 worker 在目标上失败。这类对 worker 没有指导意义，
    页面上展示给运营看，不注入提示词。
    """
    raw = reason or ""
    if "评分" in raw or "低成功率" in raw or "自动跳过" in raw or "skip" in raw.lower():
        return "prefilter"
    r = raw.lower()
    if any(k in r for k in ("llm", "端点", "api key", "冷却", "额度", "模型")):
        return "llm"
    if any(k in r for k in ("超时", "timeout", "网络", "不可达", "连不上", "解析失败")):
        return "network"
    if any(k in r for k in ("waf", "拦截", "403", "封禁", "风控")):
        return "waf"
    if any(k in r for k in ("深挖", "收敛", "无新增")):
        return "deepen"
    if any(k in r for k in ("轮数", "max", "未主动结束")):
        return "budget"
    if any(k in r for k in ("无漏洞", "无可利用", "no_vuln", "无果")):
        return "no_vuln"
    return "other"


async def build_retro(session: AsyncSession, task_id: str) -> dict[str, Any]:
    """聚合一个任务的成败。纯查询，不改数据。"""
    targets = (await session.execute(
        select(Target).where(Target.task_id == task_id)
    )).scalars().all()
    findings = (await session.execute(
        select(Finding).where(Finding.task_id == task_id)
    )).scalars().all()

    by_status: Counter = Counter()
    by_verdict: Counter = Counter()
    clusters: dict[str, dict[str, Any]] = {}
    deepen_waste: list[dict[str, Any]] = []

    for tgt in targets:
        by_status[tgt.status or "unknown"] += 1
        if tgt.verdict:
            by_verdict[tgt.verdict] += 1
        reason = tgt.dead_reason or tgt.last_error or ""
        if tgt.status in {"dead", "skipped"} and reason:
            key = normalize_reason(reason)
            if key:
                bucket = clusters.setdefault(key, {
                    "pattern": key,
                    "category": classify_failure(reason),
                    "count": 0,
                    "samples": [],
                    "status": tgt.status,
                })
                bucket["count"] += 1
                if len(bucket["samples"]) < _MAX_SAMPLES and tgt.host:
                    bucket["samples"].append(tgt.host)
        # 深挖空转：深挖多轮但没出洞
        dc = int(tgt.deepen_count or 0)
        if dc >= 2 and (tgt.verdict or "") != "found":
            deepen_waste.append({
                "host": tgt.host or "",
                "deepen_count": dc,
                "status": tgt.status or "",
                "reason": (tgt.dead_reason or "")[:120],
            })

    cluster_list = sorted(
        clusters.values(), key=lambda x: x["count"], reverse=True
    )[:_MAX_CLUSTERS]

    # 事件层：LLM 失败次数（判断「这次是不是死在环境上」）
    ev_rows = (await session.execute(
        select(TaskEvent.kind, func.count())
        .where(TaskEvent.task_id == task_id)
        .group_by(TaskEvent.kind)
    )).all()
    events = {str(k or ""): int(c or 0) for k, c in ev_rows}

    # 本任务贡献的情报（别人会复用的）
    contributed = (await session.execute(
        select(Intel.kind, Intel.match_key, Intel.summary)
        .where(Intel.source_task_id == task_id)
        .limit(50)
    )).all()

    found = [f for f in findings if (f.status or "") != "superseded"]
    llm_fail = events.get("llm_provider_failed", 0) + events.get("llm_error", 0)

    return {
        "task_id": task_id,
        "targets": {
            "total": len(targets),
            "by_status": dict(by_status),
            "by_verdict": dict(by_verdict),
        },
        "findings": {
            "total": len(findings),
            "effective": len(found),
        },
        "failure_clusters": cluster_list,
        "deepen_waste": {
            "count": len(deepen_waste),
            "top": sorted(deepen_waste, key=lambda x: x["deepen_count"], reverse=True)[:8],
        },
        "llm_failures": llm_fail,
        "events": {k: v for k, v in sorted(events.items(), key=lambda kv: kv[1], reverse=True)[:10]},
        "contributed_intel": [
            {"kind": k, "match_key": mk, "summary": (s or "")[:120]}
            for k, mk, s in contributed
        ],
        "verdict": _verdict_text(len(targets), len(found), llm_fail, bool(cluster_list)),
    }


def _verdict_text(total: int, found: int, llm_fail: int, has_clusters: bool) -> str:
    if not total:
        return "任务还没有目标，无可复盘"
    if found:
        return f"{found} 个洞 / {total} 个目标，产出正常；看失败聚类能不能再捞一批"
    if llm_fail >= max(3, total // 10):
        return (
            f"0 个洞，但 LLM 失败事件 {llm_fail} 次——这次多半死在端点上，"
            "不是目标没洞。先修端点再回捞硬骨头，别急着下「没洞」结论"
        )
    if has_clusters:
        return "0 个洞且失败已聚类——把聚类当负面模式沉淀，下次同类目标别重复这套打法"
    return "0 个洞，失败分散无共同模式——可能是目标确实干净，或命中面太窄"


async def persist_avoid_intel(
    session: AsyncSession,
    task_id: str,
    retro: dict[str, Any],
    *,
    min_count: int | None = None,
) -> list[dict[str, Any]]:
    """把成簇的失败模式写成 kind=avoid 情报（按 root 域匹配，供下次注入）。

    只沉淀「重复出现」的模式：偶发一次的死因没有复用价值，写进库只会污染。
    """
    from app.agents import intel as intel_lib
    from app.agents.target_cluster import root_domain

    threshold = max(2, int(min_count if min_count is not None else _CLUSTER_MIN_COUNT))
    # 任务级公共 root：取任务内目标最多的根域
    host_rows = (await session.execute(
        select(Target.host).where(Target.task_id == task_id)
    )).all()
    roots = Counter(root_domain(h or "") for (h,) in host_rows if h)
    root = roots.most_common(1)[0][0] if roots else ""

    written: list[dict[str, Any]] = []
    for cluster in retro.get("failure_clusters") or []:
        if cluster.get("count", 0) < threshold:
            continue
        summary = (
            f"{cluster['pattern']}（本任务出现 {cluster['count']} 次，类别 {cluster['category']}）"
        )
        # 用该簇自身样本的根域，而不是任务的「主根域」：
        # 一个任务常跨多个学校域，全挂到同一个 root 会让其余域拿不到这条经验。
        samples = cluster.get("samples") or []
        cluster_root = ""
        if samples:
            cluster_root = root_domain(samples[0] or "")
        match_key = cluster_root or root or "global"
        try:
            await intel_lib.record_intel(
                session, "avoid", match_key,
                payload={
                    "pattern": cluster["pattern"],
                    "category": cluster["category"],
                    "count": cluster["count"],
                    "samples": cluster.get("samples") or [],
                    "task_id": task_id,
                },
                summary=summary,
                source_host=(cluster.get("samples") or [""])[0],
                source_task_id=task_id,
                confidence="likely",
            )
            written.append({"match_key": match_key, "summary": summary})
        except Exception:
            continue
    if written:
        await session.commit()
    return written


def render_avoid_block(entries: list[Any]) -> str:
    """渲染成 worker 提示词里的「负面模式」段落。"""
    if not entries:
        return ""
    lines = ["# ⛔ 负面模式（同类目标上已证明打不动，别重复）"]
    for item in entries[:4]:
        payload = getattr(item, "payload", None) or {}
        summary = getattr(item, "summary", "") or payload.get("pattern", "")
        category = payload.get("category", "")
        hits = getattr(item, "hit_count", 1) or 1
        if not summary:
            continue
        lines.append(f"- [{category or 'other'}] {summary}（命中 {hits} 次）")
    if len(lines) <= 1:
        return ""
    lines.append(
        "上面这些是在同类目标上反复出现的失败模式：不要照搬同一套打法。"
        "换入口/换认证路径/换攻击面，或直接 finish 写清卡点。"
    )
    return "\n".join(lines) + "\n\n"


# ===================== 跨任务（全局）复盘 =====================

async def build_global_retro(
    session: AsyncSession,
    *,
    days: int = 7,
    max_patterns: int = 20,
) -> dict[str, Any]:
    """跨任务聚合失败模式：找出「多个任务都撞上」的共性死因。

    单个任务的复盘只能指导同域目标；只有跨任务重复出现的模式才配当全局经验
    （例如「低代码平台目标普遍被 WAF 挡」「批量注册类接口普遍打不穿」）。
    """
    import datetime as _dt

    since = _dt.datetime.now() - _dt.timedelta(days=max(1, int(days or 7)))
    rows = (await session.execute(
        select(Target, Task.id, Task.name)
        .join(Task, Task.id == Target.task_id)
        .where(Task.updated_at >= since, Target.status.in_(["dead", "skipped"]))
    )).all()

    clusters: dict[str, dict[str, Any]] = {}
    tasks_seen: set[str] = set()
    for tgt, task_id, task_name in rows:
        tasks_seen.add(task_id)
        reason = tgt.dead_reason or tgt.last_error or ""
        if not reason:
            continue
        key = normalize_reason(reason)
        if not key:
            continue
        bucket = clusters.setdefault(key, {
            "pattern": key,
            "category": classify_failure(reason),
            "count": 0,
            "tasks": set(),
            "task_names": set(),
            "samples": [],
        })
        bucket["count"] += 1
        bucket["tasks"].add(task_id)
        if task_name:
            bucket["task_names"].add(task_name)
        if len(bucket["samples"]) < _MAX_SAMPLES and tgt.host:
            bucket["samples"].append(tgt.host)

    # 按「跨任务数」优先，其次总次数——跨任务才是全局经验的判据
    ordered = sorted(
        clusters.values(),
        key=lambda x: (len(x["tasks"]), x["count"]),
        reverse=True,
    )[:max_patterns]

    pattern_list = [
        {
            "pattern": c["pattern"],
            "category": c["category"],
            "count": c["count"],
            "task_count": len(c["tasks"]),
            "task_names": sorted(c["task_names"])[:3],
            "samples": c["samples"],
        }
        for c in ordered
    ]

    by_cat: Counter = Counter()
    for p in pattern_list:
        by_cat[p["category"]] += p["count"]

    return {
        "days": max(1, int(days or 7)),
        "tasks": len(tasks_seen),
        "targets": len(rows),
        "patterns": pattern_list,
        "by_category": dict(by_cat),
        "cross_task": [p for p in pattern_list if p["task_count"] >= 2],
    }


# 全局负面情报只收「worker 能照着改动作」的类别。
# 环境类（llm/network）和运维类（other：数据库锁、事务回滚）注入给 worker 是噪音——
# 它改变不了任何打法，只会让提示词变脏。那些问题属于运维，在页面上单独展示。
_ACTIONABLE_CATEGORIES = ("waf", "deepen", "no_vuln", "budget")


async def persist_global_avoid(
    session: AsyncSession,
    data: dict[str, Any],
    *,
    min_tasks: int = 2,
    top: int = 5,
    categories: tuple[str, ...] = _ACTIONABLE_CATEGORIES,
) -> list[dict[str, Any]]:
    """把「跨多个任务重复出现」的模式写成 match_key=global 的负面情报。

    两道门槛：
    1. 至少要跨 2 个任务（偶发死因没有普适性）；
    2. 只收可行动类别（打法类），环境/运维类不注入 worker。
    """
    from app.agents import intel as intel_lib

    written: list[dict[str, Any]] = []
    for p in (data.get("patterns") or []):
        if int(p.get("task_count") or 0) < max(2, min_tasks):
            continue
        if categories and p.get("category") not in categories:
            continue
        if len(written) >= top:
            break
        summary = (
            f"{p['pattern']}（近 {data.get('days', 7)} 天跨 {p['task_count']} 个任务、"
            f"共 {p['count']} 个目标，类别 {p['category']}）"
        )
        try:
            await intel_lib.record_intel(
                session, "avoid", "global",
                payload={
                    "pattern": p["pattern"],
                    "category": p["category"],
                    "count": p["count"],
                    "task_count": p["task_count"],
                    "scope": "global",
                },
                summary=summary,
                source_task_id="",
                confidence="likely",
            )
            written.append({"summary": summary, "category": p["category"]})
        except Exception:
            continue
    if written:
        await session.commit()
    return written
