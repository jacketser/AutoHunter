"""测试账号台账 API。

凭证按用户要求明文落库（报告要给审核复现），因此这里**按令牌角色控制可见性**：
full 才能看到密码/token/cookie 明文；readonly / observer 只看到掩码标记。
导出同样仅限 full。
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AccountRegistration, Task, to_cst_iso
from app.db.session import get_session
from app.security import resolve_role, token_from_headers

router = APIRouter(prefix="/api/accounts", tags=["accounts"])

_STATUSES = {"active", "deleted", "abandoned"}
_PRIV_LABEL = {"user": "普通用户", "admin": "管理员", "superadmin": "超级管理员", "unknown": "未知"}


def _role(request: Request) -> str:
    try:
        return resolve_role(token_from_headers(request.headers)) or "none"
    except Exception:
        return "none"


def _to_dict(row: AccountRegistration, task: Task | None, *, full: bool) -> dict[str, Any]:
    has_cred = bool(row.password or row.token or row.cookie)
    return {
        "id": row.id,
        "task_id": row.task_id,
        "task_name": task.name if task else "",
        "target_id": row.target_id,
        "host": row.host,
        "register_url": row.register_url,
        "account_name": row.account_name,
        "contact": row.contact,
        "identity_slot": row.identity_slot,
        # 账号在目标站的权限（不是 AutoHunter 角色）
        "privilege": getattr(row, "privilege", "") or "unknown",
        "source": getattr(row, "source", "") or "registered",
        "status": row.status,
        "usage": row.usage,
        "note": row.note,
        "has_credential": has_cred,
        # full 令牌才拿明文；其余角色只拿到「有没有凭证」这个事实
        "credential_visible": bool(full and has_cred),
        "password": row.password if full else "",
        "token": row.token if full else "",
        "cookie": row.cookie if full else "",
        "created_at": to_cst_iso(row.created_at),
        "updated_at": to_cst_iso(row.updated_at),
        "deleted_at": to_cst_iso(row.deleted_at) if row.deleted_at else "",
    }


@router.get("")
async def list_accounts(
    request: Request,
    status: str = Query("all"),
    privilege: str = Query("all"),
    host: str | None = Query(None),
    task_id: str | None = Query(None),
    q: str | None = Query(None),
    limit: int = Query(200, ge=1),
    offset: int = Query(0, ge=0),
    session: AsyncSession = Depends(get_session),
):
    """测试账号台账。full 角色可见明文凭证。"""
    full = _role(request) == "full"
    safe_limit = max(1, min(int(limit or 200), 500))

    conds = []
    if status != "all":
        if status not in _STATUSES:
            raise HTTPException(400, "status 取值必须是 active/deleted/abandoned/all")
        conds.append(AccountRegistration.status == status)
    if privilege != "all":
        conds.append(AccountRegistration.privilege == privilege)
    if host:
        conds.append(AccountRegistration.host.like(f"%{host.strip()}%"))
    if task_id:
        conds.append(AccountRegistration.task_id == task_id)
    if q:
        needle = f"%{q.strip()}%"
        conds.append(or_(
            AccountRegistration.host.like(needle),
            AccountRegistration.account_name.like(needle),
            AccountRegistration.contact.like(needle),
            AccountRegistration.note.like(needle),
            AccountRegistration.usage.like(needle),
        ))

    where = and_(*conds) if conds else None
    total_stmt = select(func.count()).select_from(AccountRegistration)
    if where is not None:
        total_stmt = total_stmt.where(where)
    total = (await session.execute(total_stmt)).scalar() or 0

    stmt = select(AccountRegistration, Task).outerjoin(Task, Task.id == AccountRegistration.task_id)
    if where is not None:
        stmt = stmt.where(where)
    stmt = stmt.order_by(AccountRegistration.created_at.desc()).offset(max(0, int(offset))).limit(safe_limit)
    rows = (await session.execute(stmt)).all()

    items = [_to_dict(reg, task, full=full) for reg, task in rows]
    return {
        "items": items,
        "total": total,
        "limit": safe_limit,
        "offset": max(0, int(offset)),
        "has_more": max(0, int(offset)) + len(items) < total,
        "credential_visible": full,
    }


@router.get("/stats")
async def account_stats(
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    rows = (await session.execute(
        select(AccountRegistration.status, func.count()).group_by(AccountRegistration.status)
    )).all()
    by_status = {str(s or "unknown"): int(c or 0) for s, c in rows}
    hosts = (await session.execute(
        select(func.count(func.distinct(AccountRegistration.host)))
    )).scalar() or 0
    priv_rows = (await session.execute(
        select(AccountRegistration.privilege, func.count()).group_by(AccountRegistration.privilege)
    )).all()
    by_privilege = {str(p or "unknown"): int(c or 0) for p, c in priv_rows}
    return {
        "total": sum(by_status.values()),
        "by_status": by_status,
        "by_privilege": by_privilege,
        "hosts": int(hosts),
        "credential_visible": _role(request) == "full",
    }


@router.patch("/{account_id}")
async def update_account(
    account_id: str,
    request: Request,
    body: dict,
    session: AsyncSession = Depends(get_session),
):
    """标记已注销 / 残留，或补充备注用途。"""
    if _role(request) != "full":
        raise HTTPException(403, "需要 full 权限令牌")
    row = await session.get(AccountRegistration, account_id)
    if not row:
        raise HTTPException(404, "台账记录不存在")
    status = str(body.get("status") or "").strip()
    if status:
        if status not in _STATUSES:
            raise HTTPException(400, "status 取值必须是 active/deleted/abandoned")
        row.status = status
        row.deleted_at = None if status == "active" else __import__("datetime").datetime.now()
    if "note" in body:
        row.note = str(body.get("note") or "")[:500]
    if "usage" in body:
        row.usage = str(body.get("usage") or "")[:300]
    await session.commit()
    await session.refresh(row)
    task = await session.get(Task, row.task_id) if row.task_id else None
    return _to_dict(row, task, full=True)


@router.get("/export")
async def export_accounts(
    request: Request,
    fmt: str = Query("md", pattern="^(md|json)$"),
    status: str = Query("all"),
    host: str | None = Query(None),
    include_secrets: bool = Query(True, description="是否包含密码/token/cookie（仅 full 有效）"),
    session: AsyncSession = Depends(get_session),
):
    """导出台账。默认含明文凭证（报告要附给审核）；非 full 令牌强制脱敏。"""
    full = _role(request) == "full"
    if not full and include_secrets:
        include_secrets = False

    conds = []
    if status != "all" and status in _STATUSES:
        conds.append(AccountRegistration.status == status)
    if host:
        conds.append(AccountRegistration.host.like(f"%{host.strip()}%"))
    where = and_(*conds) if conds else None

    stmt = select(AccountRegistration, Task).outerjoin(Task, Task.id == AccountRegistration.task_id)
    if where is not None:
        stmt = stmt.where(where)
    stmt = stmt.order_by(AccountRegistration.created_at.desc()).limit(2000)
    rows = (await session.execute(stmt)).all()
    items = [_to_dict(reg, task, full=full and include_secrets) for reg, task in rows]

    if fmt == "json":
        return {"items": items, "count": len(items), "include_secrets": bool(include_secrets and full)}

    # Markdown 直接对齐 ~/work 的 测试账号.md 表格，贴进任务目录即可
    lines = [
        "# 测试账号台账（AutoHunter 导出）",
        "",
        "| 站点 | 账号 | 权限 | 密码 | Token/Cookie | 邮箱/手机 | 注册时间 | 用途 | 状态 | 处置 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for it in items:
        cred = " / ".join(x for x in (
            f"token: {it['token']}" if it.get("token") else "",
            f"cookie: {it['cookie'][:60]}" if it.get("cookie") else "",
        ) if x)
        lines.append(
            "| {host} | {acc} | {priv} | {pwd} | {cred} | {contact} | {ts} | {usage} | {status} | {note} |".format(
                host=it["host"] or "-",
                acc=it["account_name"] or "-",
                priv=_PRIV_LABEL.get(it.get("privilege") or "unknown", "未知"),
                pwd=(it["password"] or "-") if include_secrets and full else ("（已登记）" if it["has_credential"] else "-"),
                cred=(cred or "-") if include_secrets and full else "-",
                contact=it["contact"] or "-",
                ts=(it["created_at"] or "").replace("T", " ")[:19],
                usage=(it["usage"] or "-"),
                status=it["status"],
                note=(it["note"] or "-"),
            )
        )
    lines.append("")
    lines.append(f"共 {len(items)} 条。")
    return {"markdown": "\n".join(lines), "count": len(items)}
