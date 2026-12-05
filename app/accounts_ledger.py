"""测试账号台账（同步写入）。

worker 跑在独立线程里、没有 async session，所以这里用 sqlite3 直接写，
和 llm/usage.py 的按天落库是同一套做法。读接口走 API（SQLAlchemy）。

纪律：
- 凭证（密码/token/cookie）按用户要求明文落库，因为报告要附给审核复现；
- 但**绝不写进 task_events 的 payload**（事件流是宽可见的），只写账号名与站点；
- 同一 host 已有 active 账号时，注册前直接复用，避免重复注册触发目标方风控。
"""
from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime
from typing import Any

from app.db.session import DB_PATH


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _write(fn) -> None:
    """裸连接的写操作：BEGIN IMMEDIATE + 遇锁重试（见 db.session.locked_write 说明）。

    台账写入来自 worker 线程，和主循环/用量落库并发，读后写会撞锁即失败。
    """
    from app.db.session import locked_write

    return locked_write(lambda conn: fn(conn), db_path=str(DB_PATH))


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def find_active(host: str, *, include_deleted: bool = False) -> dict[str, Any] | None:
    """查该站点是否已有可用测试账号（跨任务共享，避免重复注册）。"""
    host = (host or "").strip().lower()
    if not host:
        return None
    sql = "select * from account_registrations where lower(host)=?"
    if not include_deleted:
        sql += " and status='active'"
    sql += " order by created_at desc limit 1"
    try:
        with _conn() as conn:
            return _row_to_dict(conn.execute(sql, (host,)).fetchone())
    except sqlite3.Error:
        return None


def list_active(host: str, *, limit: int = 5) -> list[dict[str, Any]]:
    """列出该站点的可用测试账号（越权差分需要两个，能复用就别重复注册）。"""
    host = (host or "").strip().lower()
    if not host:
        return []
    try:
        with _conn() as conn:
            rows = conn.execute(
                "select * from account_registrations where lower(host)=? and status='active' "
                "order by created_at desc limit ?",
                (host, max(1, min(int(limit), 20))),
            ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error:
        return []


def record(
    *,
    task_id: str = "",
    target_id: str = "",
    host: str = "",
    register_url: str = "",
    account_name: str = "",
    contact: str = "",
    password: str = "",
    token: str = "",
    cookie: str = "",
    identity_slot: str = "",
    usage: str = "",
    note: str = "",
    privilege: str = "unknown",
    source: str = "registered",
) -> dict[str, Any] | None:
    """登记账号。凭证明文存储（报告复现需要）。

    privilege 是账号在**目标站**上的权限级别，不是 AutoHunter 的角色。
    """
    entry_id = uuid.uuid4().hex[:32]
    now = _now()
    has_cred = bool(password or token or cookie)
    privilege = privilege if privilege in ("user", "admin", "superadmin", "unknown") else "unknown"
    source = source if source in ("registered", "leaked", "provided", "manual") else "manual"
    try:
        def _do(conn):
            conn.execute(
                "insert into account_registrations ("
                "id, task_id, target_id, host, register_url, account_name, contact,"
                "password, token, cookie, identity_slot, privilege, source, status,"
                "usage, note, has_credential, created_at, updated_at) "
                "values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    entry_id, task_id or "", target_id or "", (host or "").lower(),
                    register_url or "", account_name or "", contact or "",
                    password or "", token or "", cookie or "",
                    identity_slot or "", privilege, source, "active",
                    (usage or "")[:300], (note or "")[:500],
                    1 if has_cred else 0, now, now,
                ),
            )
            row = conn.execute(
                "select * from account_registrations where id=?", (entry_id,)
            ).fetchone()
            return _row_to_dict(row)

        return _write(_do)
    except sqlite3.Error:
        return None


def mark_deleted(entry_id: str, note: str = "", status: str = "deleted") -> bool:
    """标记账号已注销 / 残留（abandoned）。"""
    status = status if status in ("deleted", "abandoned", "active") else "deleted"
    now = _now()
    try:
        def _do(conn):
            cur = conn.execute(
                "update account_registrations set status=?, note=coalesce(nullif(?,''), note),"
                " deleted_at=?, updated_at=? where id=?",
                (status, (note or "")[:500], now if status != "active" else None, now, entry_id),
            )
            return cur.rowcount > 0

        return bool(_write(_do))
    except sqlite3.Error:
        return False
