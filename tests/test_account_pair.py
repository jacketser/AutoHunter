"""P2-5 双账号注册闭环：临时邮箱 + 成对注册（2026-12-05）。"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from app.agents.worker import Worker
from app.tools.tempmail import TempMailbox, extract_codes


class ExtractCodeTests(unittest.TestCase):
    def test_codes_and_links(self) -> None:
        out = extract_codes("您的验证码是 654321，或点击 https://x.test/verify?t=abc 激活")
        self.assertIn("654321", out["codes"])
        self.assertTrue(any("verify" in link for link in out["links"]))

    def test_ignores_year_like_numbers(self) -> None:
        out = extract_codes("Copyright 2026 example; code: 246810")
        self.assertIn("246810", out["codes"])
        self.assertNotIn("2026", out["codes"])


class FakeBox:
    counter = 0

    def __init__(self) -> None:
        self.address = ""

    def create(self, prefix: str = "SRC_TEST") -> dict:
        FakeBox.counter += 1
        self.address = f"{prefix.lower()}{FakeBox.counter}@mail.test"
        return {"address": self.address, "password": "pw", "token": "tok"}

    def messages(self, limit: int = 10) -> list[dict]:
        return [{"id": "m1", "subject": "Verify", "from": "noreply@target.test", "intro": "code 123456"}]

    def message_text(self, message_id: str) -> str:
        return "Your code is 123456. Open https://target.test/verify?token=abc"


class FakeExecutor:
    def __init__(self, fail_second: bool = False) -> None:
        self.calls: list[dict] = []
        self.fail_second = fail_second

    def register_account(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail_second and len(self.calls) == 2:
            return {"ok": False, "error": "验证码错误"}
        return {"ok": True, "identity": kwargs["identity"], "account_id": f"id-{kwargs['identity']}"}


def make_worker(executor) -> Worker:
    worker = Worker.__new__(Worker)
    worker.executor = executor
    worker._mailboxes = {}
    worker._last_mailbox = ""
    worker._tool_counts = {}
    worker._emit = lambda *args, **kwargs: None
    return worker


class TempMailToolTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeBox.counter = 0

    def test_new_then_poll_extracts_code(self) -> None:
        worker = make_worker(FakeExecutor())
        with patch("app.tools.tempmail.TempMailbox", FakeBox):
            created = worker._temp_email_new({})
            self.assertTrue(created["ok"])
            self.assertIn("@mail.test", created["address"])
            polled = worker._temp_email_poll({})
        self.assertTrue(polled["ok"])
        self.assertEqual(polled["messages"][0]["codes"], ["123456"])

    def test_poll_without_mailbox(self) -> None:
        worker = make_worker(FakeExecutor())
        result = worker._temp_email_poll({"address": "nobody@mail.test"})
        self.assertFalse(result["ok"])


class RegisterTwoTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeBox.counter = 0

    def test_registers_two_accounts_with_placeholders(self) -> None:
        executor = FakeExecutor()
        worker = make_worker(executor)
        with patch("app.tools.tempmail.TempMailbox", FakeBox):
            result = worker._register_two_accounts({
                "url": "https://target.test/register",
                "data": "username={username}&email={email}&password=P@ssw0rd!",
                "usage": "越权差分",
            })
        self.assertTrue(result["ok"])
        self.assertEqual(len(executor.calls), 2)
        first, second = executor.calls
        self.assertEqual(first["identity"], "b")
        self.assertEqual(second["identity"], "c")
        self.assertIn("src_test1@mail.test", first["data"])
        self.assertIn("src_test2@mail.test", second["data"])
        self.assertTrue(first["allow_duplicate"])
        self.assertEqual(first["contact"], "src_test1@mail.test")
        self.assertIn("compare_as", result["guidance"])

    def test_second_failure_returns_partial(self) -> None:
        executor = FakeExecutor(fail_second=True)
        worker = make_worker(executor)
        with patch("app.tools.tempmail.TempMailbox", FakeBox):
            result = worker._register_two_accounts({"url": "https://target.test/register"})
        self.assertFalse(result["ok"])
        self.assertEqual(len(result["accounts"]), 2)
        self.assertFalse(result["accounts"][1]["ok"])

    def test_missing_url(self) -> None:
        worker = make_worker(FakeExecutor())
        result = worker._register_two_accounts({})
        self.assertFalse(result["ok"])


class PlaceholderTests(unittest.TestCase):
    def test_nested_placeholders(self) -> None:
        filled = Worker._fill_placeholders(
            {"user": {"name": "{username}", "mail": "{email}"}, "list": ["{email}"]},
            {"{username}": "SRC_TEST_b", "{email}": "x@y.test"},
        )
        self.assertEqual(filled, {"user": {"name": "SRC_TEST_b", "mail": "x@y.test"},
                                  "list": ["x@y.test"]})


if __name__ == "__main__":
    unittest.main()
