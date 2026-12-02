"""未打穿线索 API。

worker 突破入口但没打穿时，orchestrator 会写一条 kind=auto_deepen 的 TaskEvent
并带定向深挖指令（deepen_lead），目标随后回队再挖一轮。这些事件是 info 级，
既不进「全局运行异常」白名单，看板事件流也只保留最近 200 条，导致事后无法回看。

本接口按事件维度返回每次深挖的完整指令与发生时间，并附带该站点当前状态，
供「未打穿线索」页检索与追踪。
"""
from __future__ import annotations

import json
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dto import DeepenRequeueRequest
from app.db.models import Target, Task, TaskEvent, to_cst_iso
from app.db.session import get_session

router = APIRouter(prefix="/api/deepen-leads", tags=["deepen-leads"])

DEEPEN_KIND = "auto_deepen"
DEEPEN_PREFIX = "突破入口未打穿，自动定向深挖#"
LEAD_LIMIT = 4000

_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}"
    r"|Bearer\s+[A-Za-z0-9._-]{12,}"
    r"|(?i:api[_-]?key|token|secret|password|passwd|pwd|fofa[_-]?key)\s*[=:]\s*[^\s'\"&]{6,})"
)

_HOST_RE = re.compile(r"目标\s+(\S+?)\s+" + re.escape(DEEPEN_PREFIX) + r"(\d+)")
_LEAD_RE = re.compile(re.escape(DEEPEN_PREFIX) + r"(\d+)[：:](.*)", re.S)


def _mask_text(value: str, limit: int = LEAD_LIMIT) -> str:
    return _SECRET_RE.sub("<masked>", value or "")[:limit]


def _payload_lead(payload: Any) -> str:
    """payload 为 dict（新事件）或历史遗留的字符串。"""
    if isinstance(payload, dict):
        return _mask_text(str(payload.get("deepen_lead") or ""))
    if isinstance(payload, str) and payload.strip():
        try:
            data = json.loads(payload)
        except (ValueError, TypeError):
            return ""
        if isinstance(data, dict):
            return _mask_text(str(data.get("deepen_lead") or ""))
    return ""


def _parse_event(message: str, payload: Any) -> tuple[str, int, str]:
    """还原 (host, deepen_count, 完整线索)。

    新事件 payload 里有 host/deepen_count/deepen_lead（全文）；
    旧事件没有 payload，退回从 message 解析（线索只到 120 字）。
    """
    msg = message or ""
    host, count, lead = "", 0, ""
    m = _HOST_RE.search(msg)
    if m:
        host = m.group(1)
        count = int(m.group(2) or 0)
    if isinstance(payload, dict):
        host = str(payload.get("host") or host)
        try:
            count = int(payload.get("deepen_count") or count)
        except (TypeError, ValueError):
            pass
    lead = _payload_lead(payload)
    if not lead:
        lm = _LEAD_RE.search(msg)
        if lm:
            lead = _mask_text(lm.group(2).strip(), 1200)
    return host, count, lead


@router.get("/stats")
async def deepen_lead_stats(session: AsyncSession = Depends(get_session)):
    """总览：线索事件数、涉及站点数、涉及任务数、最近一次发生时间。"""
    rows = (await session.execute(
        select(TaskEvent.task_id, TaskEvent.message, TaskEvent.payload, TaskEvent.ts)
        .where(TaskEvent.kind == DEEPEN_KIND)
    )).all()

    hosts: set[str] = set()
    tasks: set[str] = set()
    latest = None
    for task_id, message, payload, ts in rows:
        host, _count, _lead = _parse_event(message, payload)
        if host:
            hosts.add(host)
        if task_id:
            tasks.add(task_id)
        if ts and (latest is None or ts > latest):
            latest = ts
    return {
        "events": len(rows),
        "leads": len(hosts),
        "tasks": len(tasks),
        "latest_ts": to_cst_iso(latest) if latest else "",
    }


@router.get("")
async def list_deepen_leads(
    task_id: str | None = Query(None),
    task_q: str | None = Query(None),
    host: str | None = Query(None),
    q: str | None = Query(None),
    limit: int = Query(50, ge=1),
    offset: int = Query(0, ge=0),
    session: AsyncSession = Depends(get_session),
):
    """按任务/站点/关键词检索未打穿线索，分页返回。"""
    safe_limit = max(1, min(int(limit or 50), 200))
    safe_offset = max(0, int(offset or 0))

    conds = [TaskEvent.kind == DEEPEN_KIND]
    if task_id:
        conds.append(TaskEvent.task_id == task_id)
    if task_q:
        conds.append(Task.name.like(f"%{task_q.strip()}%"))
    if q:
        needle = f"%{q.strip()}%"
        conds.append(or_(
            TaskEvent.message.like(needle),
            Task.name.like(needle),
            TaskEvent.task_id.like(needle),
        ))
    if host:
        conds.append(TaskEvent.message.like(f"%目标 {host.strip()} %"))

    total = (await session.execute(
        select(func.count())
        .select_from(TaskEvent)
        .outerjoin(Task, Task.id == TaskEvent.task_id)
        .where(and_(*conds))
    )).scalar() or 0

    rows = (await session.execute(
        select(TaskEvent, Task)
        .outerjoin(Task, Task.id == TaskEvent.task_id)
        .where(and_(*conds))
        .order_by(TaskEvent.ts.desc())
        .offset(safe_offset)
        .limit(safe_limit)
    )).all()

    # 本页涉及的站点状态一次取回，避免 N+1。
    hosts = {h for h in (_parse_event(ev.message, ev.payload)[0] for ev, _t in rows) if h}
    target_state: dict[str, dict] = {}
    if hosts:
        for t in (await session.execute(select(Target).where(Target.host.in_(hosts)))).scalars().all():
            target_state.setdefault(t.host, {
                "status": t.status or "",
                "verdict": t.verdict or "",
                "deepen_count": t.deepen_count or 0,
                "dead_reason": _mask_text(t.dead_reason or "", 300),
                "priority_reason": _mask_text(t.priority_reason or "", 300),
            })

    items = []
    for ev, task in rows:
        host, count, lead = _parse_event(ev.message, ev.payload)
        state = target_state.get(host, {})
        items.append({
            "id": ev.id,
            "task_id": ev.task_id,
            "task_name": task.name if task else "",
            "task_status": task.status if task else "",
            "host": host,
            "deepen_count": count,
            "lead": lead,
            "lead_full": bool(isinstance(ev.payload, dict) and ev.payload.get("deepen_lead")),
            "ts": to_cst_iso(ev.ts),
            "target_status": state.get("status", ""),
            "target_verdict": state.get("verdict", ""),
            "target_deepen_count": state.get("deepen_count", 0),
            "dead_reason": state.get("dead_reason", ""),
        })

    return {
        "items": items,
        "total": total,
        "limit": safe_limit,
        "offset": safe_offset,
        "has_more": safe_offset + len(items) < total,
    }


@router.post("/{event_id}/requeue")
async def requeue_deepen_lead(
    event_id: int,
    body: DeepenRequeueRequest | None = None,
    session: AsyncSession = Depends(get_session),
):
    """把一条「未打穿」线索打回深挖：站点重新入队，带该线索作为定向指令。

    这条路径不依赖 Finding（worker 自动深挖本来就没有前身 finding），
    所以直接按 target 层复位：清终态、带 directive、优先级拉高，等编排层派 worker。
    """
    ev = await session.get(TaskEvent, event_id)
    if ev is None or ev.kind != DEEPEN_KIND:
        raise HTTPException(404, "线索不存在")

    host, count, lead = _parse_event(ev.message, ev.payload)
    payload = ev.payload if isinstance(ev.payload, dict) else {}
    target_id = str(payload.get("target_id") or "")
    tgt: Target | None = None
    if target_id:
        tgt = await session.get(Target, target_id)
        if tgt is not None and tgt.task_id != ev.task_id:
            tgt = None
    if tgt is None and host:
        tgt = (await session.execute(
            select(Target).where(Target.task_id == ev.task_id, Target.host == host)
        )).scalars().first()
    if tgt is None:
        raise HTTPException(404, "找不到对应的目标，可能已被删除")

    directive = ((body.directive if body else None) or lead or "").strip()
    if not directive:
        raise HTTPException(400, "这条线索没有可用指令，请手动填写后再打回")

    task = await session.get(Task, ev.task_id)
    if task is not None and task.status == "stopped":
        raise HTTPException(400, "任务已停止，请先启动任务再打回深挖")

    # 复用台账结构：把上一轮记录进 history，保证新一轮 worker 知道已经试过什么
    prev = dict(tgt.deepen_context or {})
    history = list(prev.get("history") or [])
    if prev.get("directive"):
        history.append({
            "n": int(prev.get("round") or len(history) + 1),
            "directive": str(prev.get("directive") or "")[:600],
            "result": "未打穿",
            "coverage": int(prev.get("coverage_count") or 0),
        })

    tgt.deepen_count = int(tgt.deepen_count or 0) + 1
    tgt.deepen_context = {
        "directive": directive,
        "vuln_type": "",
        "original_title": "",
        "original_summary": (lead or directive)[:1000],
        "from_finding_id": "",
        "source": "user_lead",
        "round": tgt.deepen_count,
        "coverage_count": 0,
        "history": history[-6:],
    }
    tgt.status = "queued"
    tgt.verdict = ""
    tgt.assigned_worker = ""
    tgt.heartbeat_at = None
    tgt.retry_count = 0
    tgt.last_error = ""
    tgt.dead_reason = ""
    tgt.priority_score = float(tgt.priority_score or 0) + 100.0
    tgt.priority_reason = f"[人工打回#{tgt.deepen_count}] {directive[:80]}"

    session.add(TaskEvent(
        task_id=ev.task_id,
        agent="orchestrator",
        kind="deepen_requeued",
        level="info",
        message=f"人工打回深挖：{tgt.host}（第 {tgt.deepen_count} 轮）{directive[:80]}",
        payload={
            "target_id": tgt.id,
            "host": tgt.host,
            "deepen_count": tgt.deepen_count,
            "directive": directive[:2000],
            "from_event_id": event_id,
        },
    ))
    await session.commit()

    return {
        "ok": True,
        "target_id": tgt.id,
        "host": tgt.host,
        "deepen_count": tgt.deepen_count,
        "status": tgt.status,
    }
