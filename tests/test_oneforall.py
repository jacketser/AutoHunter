"""OneForAll 结果分类与导入（2026-12-05）。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.agents.oneforall import classify, ingest, is_error_title


def row(host: str, *, ip: str = "1.2.3.4", status: str = "200", title: str = "系统",
        alive: str = "1", public: str = "1") -> dict:
    return {
        "subdomain": host, "url": f"https://{host}/", "ip": ip,
        "status": status, "title": title, "alive": alive, "public": public,
    }


class ClassifyTests(unittest.TestCase):
    def test_accept_normal_host(self) -> None:
        out = classify([row("a.example.edu.cn")], root="example.edu.cn", known_hosts=set())
        self.assertEqual(len(out["accepted"]), 1)
        self.assertEqual(out["dead"], [])

    def test_out_of_scope(self) -> None:
        out = classify([row("a.other.com")], root="example.edu.cn", known_hosts=set())
        self.assertEqual(out["out_of_scope"][0]["subdomain"], "a.other.com")

    def test_dead_and_404(self) -> None:
        rows = [row("b.example.edu.cn", alive="0"),
                row("c.example.edu.cn", status="404", title="404 Not Found")]
        out = classify(rows, root="example.edu.cn", known_hosts=set())
        self.assertEqual(len(out["dead"]), 2)

    def test_wildcard_group_by_ip(self) -> None:
        rows = [row(f"h{i}.example.edu.cn", ip="9.9.9.9", status="403",
                    title="403 Forbidden") for i in range(6)]
        out = classify(rows, root="example.edu.cn", known_hosts=set())
        self.assertEqual(len(out["wildcard"]), 6)
        self.assertEqual(out["accepted"], [])

    def test_duplicate_known_host(self) -> None:
        out = classify([row("a.example.edu.cn")], root="example.edu.cn",
                       known_hosts={"a.example.edu.cn"})
        self.assertEqual(len(out["duplicates"]), 1)
        self.assertEqual(out["accepted"], [])

    def test_error_title_marker(self) -> None:
        self.assertTrue(is_error_title("403 Forbidden"))
        self.assertTrue(is_error_title("请稍等"))
        self.assertFalse(is_error_title("上海音乐学院教务系统"))

    def test_multi_ip_public_flags(self) -> None:
        rows = [row("a.example.edu.cn", public="1,1", alive="1,0")]
        out = classify(rows, root="example.edu.cn", known_hosts=set())
        self.assertEqual(len(out["accepted"]), 1)
        self.assertEqual(out["dead"], [])


class FakeSession:
    def __init__(self) -> None:
        self.added: list = []

    def add(self, obj) -> None:
        self.added.append(obj)


class IngestTests(unittest.TestCase):
    def test_ingest_adds_targets(self) -> None:
        session = FakeSession()
        task = SimpleNamespace(id="t1")
        rows = [row("a.example.edu.cn"), row("bad.other.com")]
        stats = ingest(session, task, rows, root="example.edu.cn", known_hosts=set())
        self.assertEqual(stats["added"], 1)
        self.assertEqual(len(session.added), 1)
        target = session.added[0]
        self.assertEqual(target.host, "a.example.edu.cn")
        self.assertEqual(target.source, "oneforall")
        self.assertEqual(target.status, "queued")


if __name__ == "__main__":
    unittest.main()
