"""SQLite 锁竞争重试单测。

背景：实测证明「先读后写」的锁升级 SQLite 会立刻返回 BUSY、不理会 busy_timeout
（0.00s 返回）。而「SELECT target → UPDATE 落库」正是这种形态，所以必须整段重试。
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
import sys
import tempfile
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.db.session import db_retry, is_lock_error  # noqa: E402


def _locked() -> sqlite3.OperationalError:
    return sqlite3.OperationalError("database is locked")


class IsLockErrorTests(unittest.TestCase):
    def test_markers(self):
        self.assertTrue(is_lock_error(_locked()))
        self.assertTrue(is_lock_error(sqlite3.OperationalError("database table is locked: t")))
        self.assertFalse(is_lock_error(sqlite3.OperationalError("no such table: t")))
        self.assertFalse(is_lock_error(ValueError("boom")))


class DbRetryTests(unittest.TestCase):
    def test_retries_then_succeeds(self):
        calls = {"n": 0}

        async def factory():
            calls["n"] += 1
            if calls["n"] < 3:
                raise _locked()
            return "ok"

        result = asyncio.run(db_retry(factory, attempts=4, base_delay=0.001))
        self.assertEqual(result, "ok")
        self.assertEqual(calls["n"], 3)

    def test_gives_up_after_attempts(self):
        calls = {"n": 0}

        async def factory():
            calls["n"] += 1
            raise _locked()

        with self.assertRaises(sqlite3.OperationalError):
            asyncio.run(db_retry(factory, attempts=3, base_delay=0.001))
        self.assertEqual(calls["n"], 3)

    def test_non_lock_error_is_not_retried(self):
        calls = {"n": 0}

        async def factory():
            calls["n"] += 1
            raise ValueError("schema 不匹配")

        with self.assertRaises(ValueError):
            asyncio.run(db_retry(factory, attempts=4, base_delay=0.001))
        self.assertEqual(calls["n"], 1)


class RealLockTests(unittest.TestCase):
    """真起两个连接复现「读后写升级被立刻拒绝」，验证重试能救回来。"""

    def test_upgrade_lock_is_immediate_and_retry_recovers(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        path = tmp.name
        tmp.close()
        setup = sqlite3.connect(path)
        setup.execute("create table t(id integer primary key, v text)")
        setup.execute("insert into t(v) values('seed')")
        setup.commit()
        setup.close()

        def conn():
            c = sqlite3.connect(path, timeout=0.1)
            c.execute("PRAGMA busy_timeout=5000")
            return c

        holder = conn()
        holder.execute("BEGIN IMMEDIATE")          # 占住写锁
        holder.execute("insert into t(v) values('holder')")

        # 另一个连接：先读（拿 SHARED）再写（要升级）→ 立刻 BUSY
        contender = conn()
        contender.execute("BEGIN")
        contender.execute("select * from t").fetchall()
        raised = None
        try:
            contender.execute("insert into t(v) values('x')")
        except sqlite3.OperationalError as exc:
            raised = exc
        self.assertIsNotNone(raised, "锁升级本应立即失败")
        self.assertTrue(is_lock_error(raised))
        contender.rollback()

        # 释放写锁后，重试同一单元应成功
        holder.commit()
        holder.close()

        state = {"done": False}

        async def factory():
            if not state["done"]:
                state["done"] = True
                raise _locked()      # 模拟上一次失败
            c = conn()
            try:
                c.execute("BEGIN IMMEDIATE")
                c.execute("insert into t(v) values('retried')")
                c.commit()
            finally:
                c.close()
            return "inserted"

        self.assertEqual(asyncio.run(db_retry(factory, attempts=3, base_delay=0.001)), "inserted")
        check = sqlite3.connect(path)
        rows = [r[0] for r in check.execute("select v from t order by id")]
        check.close()
        self.assertIn("retried", rows)
        contender.close()
        Path(path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
