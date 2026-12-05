"""复审复用自动取证结果：likely + 重放一致时不再发包（2026-12-05）。"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.agents.reviewer import Reviewer
from app.schemas import Review


class FakeLLM:
    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.calls: list[str] = []

    def chat(self, messages, **kwargs):
        self.calls.append(messages[-1]["content"])
        return SimpleNamespace(content=self.reply)


def make_reviewer(proof: dict, reply: str = "YES 响应里带出了他人数据") -> Reviewer:
    reviewer = Reviewer.__new__(Reviewer)
    reviewer._auto_proof = proof
    reviewer.llm = FakeLLM(reply)
    reviewer._emit = lambda *args, **kwargs: None
    reviewer.src_type = "edusrc"
    return reviewer


def make_review() -> Review:
    return Review(
        verdict="accepted", confidence="likely", severity_final="高危",
        score=8.0, in_scope=True,
    )


def make_finding():
    return SimpleNamespace(
        title="未授权访问用户信息", description="匿名可读用户数据",
        poc="curl https://t.test/api/user/1", raw_request="GET /api/user/1 HTTP/1.1\nHost: t.test\n\n",
        raw_response="HTTP/1.1 200 OK\n\n{}", self_check={}, evidence={},
        target_url="https://t.test/api/user/1", vuln_type="unauthorized_access",
    )


LIKELY_PROOF = {
    "verdict": "likely",
    "category": "auth",
    "checks": [
        {"name": "replay", "ok": True, "status": 200, "claimed_status": 200,
         "consistent": True, "detail": "重放 200，提交记录 200；状态一致",
         "body_head": '{"id":1,"name":"alice"}'},
    ],
}


class ReuseProofTests(unittest.TestCase):
    def test_can_reuse_when_likely_and_consistent(self) -> None:
        reviewer = make_reviewer(LIKELY_PROOF)
        self.assertTrue(reviewer._can_reuse_proof())

    def test_cannot_reuse_when_confirmed_or_failed(self) -> None:
        for verdict in ("confirmed", "failed", "skipped"):
            proof = dict(LIKELY_PROOF, verdict=verdict)
            reviewer = make_reviewer(proof)
            self.assertFalse(reviewer._can_reuse_proof(), verdict)

    def test_cannot_reuse_when_status_mismatch(self) -> None:
        proof = dict(LIKELY_PROOF)
        proof["checks"] = [dict(proof["checks"][0], consistent=False)]
        reviewer = make_reviewer(proof)
        self.assertFalse(reviewer._can_reuse_proof())

    def test_reproduce_from_proof_marks_reproduced(self) -> None:
        reviewer = make_reviewer(LIKELY_PROOF, reply="YES 响应里带出了他人数据")
        review = make_review()
        reviewer._reproduce_from_proof(make_finding(), review)
        self.assertTrue(review.reproduced)
        self.assertEqual(review.confidence.value, "confirmed")
        self.assertIn("复用重放", review.reviewer_notes)
        # 判断材料来自记录，而不是重新发包
        self.assertIn("自动取证重放结果", reviewer.llm.calls[0])
        self.assertIn("alice", reviewer.llm.calls[0])

    def test_reproduce_from_proof_no(self) -> None:
        reviewer = make_reviewer(LIKELY_PROOF, reply="NO 响应是登录页")
        review = make_review()
        reviewer._reproduce_from_proof(make_finding(), review)
        self.assertFalse(review.reproduced)
        self.assertEqual(review.confidence.value, "likely")


if __name__ == "__main__":
    unittest.main()
