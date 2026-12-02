"""全局复盘 API：跨任务聚合失败模式，沉淀成全局负面情报。

单个任务的复盘只能指导同域目标；跨任务重复出现的模式才配当全局经验。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents import retro as retro_lib
from app.db.session import get_session

router = APIRouter(prefix="/api/retro", tags=["retro"])


@router.get("/global")
async def global_retro(
    days: int = Query(7, ge=1, le=90),
    session: AsyncSession = Depends(get_session),
):
    """近 N 天跨任务的失败模式聚合（只读）。"""
    return await retro_lib.build_global_retro(session, days=days)


@router.post("/global")
async def global_retro_persist(
    days: int = Query(7, ge=1, le=90),
    apply: bool = Query(True),
    min_tasks: int = Query(2, ge=2, le=10),
    top: int = Query(5, ge=1, le=20),
    session: AsyncSession = Depends(get_session),
):
    """把跨多个任务重复出现的模式沉淀为全局负面情报（match_key=global）。"""
    data = await retro_lib.build_global_retro(session, days=days)
    data["persisted"] = (
        await retro_lib.persist_global_avoid(session, data, min_tasks=min_tasks, top=top)
        if apply else []
    )
    return data
