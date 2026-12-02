"""测试账号台账单测：写入、查重复用、状态流转、角色脱敏。"""

from __future__ import annotations

import sqlite3
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import accounts_ledger  # noqa: E402


class _TempDB:
    """把台账指向临时库，避免碰真实数据。"""

    def __init__(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.path = self.tmp.name
        self.tmp.close()
        conn = sqlite3.connect(self.path)
        conn.execute(
            """create table account_registrations (
                id text primary key, task_id text, target_id text, host text,
                register_url text, account_name text, contact text, password text,
                token text, cookie text, identity_slot text,
                privilege text default 'unknown', source text default 'registered',
                status text, usage text, note text, has_credential integer,
                created_at text, updated_at text, deleted_at text)"""
        )
        conn.commit()
        conn.close()

    def __enter__(self):
        patcher = patch.object(accounts_ledger, "DB_PATH", self.path)
        patcher.start()
        self._patcher = patcher
        return self

    def __exit__(self, *exc):
        self._patcher.stop()


class LedgerTests(unittest.TestCase):
    def test_record_stores_plaintext_credentials(self):
        with _TempDB():
            entry = accounts_ledger.record(
                task_id="t1", host="a.example.com", account_name="SRC_TEST_x",
                password="P@ss1", token="Bearer tok", cookie="SID=abc",
                identity_slot="b", contact="一次性邮箱", usage="越权测试",
            )
            self.assertIsNotNone(entry)
            self.assertEqual(entry["password"], "P@ss1")
            self.assertEqual(entry["token"], "Bearer tok")
            self.assertEqual(entry["cookie"], "SID=abc")
            self.assertEqual(entry["status"], "active")
            self.assertEqual(entry["has_credential"], 1)

    def test_find_active_matches_host_case_insensitively(self):
        with _TempDB():
            accounts_ledger.record(host="A.Example.com", account_name="SRC_TEST_x")
            self.assertIsNotNone(accounts_ledger.find_active("a.example.com"))
            self.assertIsNone(accounts_ledger.find_active("other.example.com"))

    def test_deleted_account_not_returned_as_active(self):
        with _TempDB():
            entry = accounts_ledger.record(host="b.example.com", account_name="SRC_TEST_y")
            self.assertTrue(accounts_ledger.mark_deleted(entry["id"]))
            self.assertIsNone(accounts_ledger.find_active("b.example.com"))

    def test_mark_abandoned(self):
        with _TempDB():
            entry = accounts_ledger.record(host="c.example.com", account_name="SRC_TEST_z")
            self.assertTrue(accounts_ledger.mark_deleted(entry["id"], status="abandoned"))
            row = accounts_ledger.find_active("c.example.com", include_deleted=True)
            self.assertEqual(row["status"], "abandoned")

    def test_record_without_credentials_flags_false(self):
        with _TempDB():
            entry = accounts_ledger.record(host="d.example.com", account_name="SRC_TEST_n")
            self.assertEqual(entry["has_credential"], 0)


class MaskingTests(unittest.TestCase):
    """非 full 角色绝不能看到明文凭证。"""

    def _row(self):
        from types import SimpleNamespace
        return SimpleNamespace(
            id="x1", task_id="t1", target_id="", host="a.example.com",
            register_url="https://a.example.com/reg", account_name="SRC_TEST_x",
            contact="一次性邮箱", password="P@ss1", token="Bearer tok",
            cookie="SID=abc", identity_slot="b", status="active",
            usage="越权", note="", created_at=None, updated_at=None, deleted_at=None,
        )

    def test_full_role_sees_credentials(self):
        from app.api.accounts import _to_dict
        d = _to_dict(self._row(), None, full=True)
        self.assertEqual(d["password"], "P@ss1")
        self.assertTrue(d["credential_visible"])

    def test_readonly_role_gets_masked(self):
        from app.api.accounts import _to_dict
        d = _to_dict(self._row(), None, full=False)
        self.assertEqual(d["password"], "")
        self.assertEqual(d["token"], "")
        self.assertEqual(d["cookie"], "")
        self.assertFalse(d["credential_visible"])
        # 但「有没有凭证」这个事实要保留，便于判断能否复现
        self.assertTrue(d["has_credential"])


if __name__ == "__main__":
    unittest.main()


class PrivilegeTests(unittest.TestCase):
    """账号在目标站的权限必须记下来：越权结论靠「谁是什么权限」说清楚。"""

    def test_record_keeps_privilege_and_source(self):
        with _TempDB():
            entry = accounts_ledger.record(
                host="p.example.com", account_name="admin",
                password="p", privilege="admin", source="leaked",
            )
            self.assertEqual(entry["privilege"], "admin")
            self.assertEqual(entry["source"], "leaked")

    def test_invalid_privilege_falls_back_to_unknown(self):
        with _TempDB():
            entry = accounts_ledger.record(host="q.example.com", privilege="root")
            self.assertEqual(entry["privilege"], "unknown")

    def test_invalid_source_falls_back_to_manual(self):
        with _TempDB():
            entry = accounts_ledger.record(host="r.example.com", source="whatever")
            self.assertEqual(entry["source"], "manual")

    def test_default_source_is_registered(self):
        with _TempDB():
            entry = accounts_ledger.record(host="s.example.com")
            self.assertEqual(entry["source"], "registered")
            self.assertEqual(entry["privilege"], "unknown")
