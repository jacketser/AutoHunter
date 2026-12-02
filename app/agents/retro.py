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

from app.db.models import Finding, Intel, Target, TaskEvent, to_cst_iso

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
    """粗分失败类别，便于前端分类展示与后续筛选。"""
    r = (reason or "").lower()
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
