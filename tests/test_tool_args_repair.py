"""工具参数容错：围栏 / 前后缀 / 尾逗号 / 字符串包裹。"""
from __future__ import annotations

import unittest

from app.agents.tool_args import parse_tool_arguments


class ParseToolArgumentsTests(unittest.TestCase):
    def test_plain_json(self) -> None:
        args, err = parse_tool_arguments('{"url": "https://a.test/x", "method": "POST"}')
        self.assertEqual(err, "")
        self.assertEqual(args["method"], "POST")

    def test_fenced_json(self) -> None:
        raw = '```json\n{"command": "curl -sk https://a.test/"}\n```'
        args, err = parse_tool_arguments(raw)
        self.assertEqual(err, "")
        self.assertIn("curl", args["command"])

    def test_prefix_and_suffix_text(self) -> None:
        raw = '我准备执行：{"url": "https://a.test/"}，请执行。'
        args, err = parse_tool_arguments(raw)
        self.assertEqual(err, "")
        self.assertEqual(args["url"], "https://a.test/")

    def test_trailing_comma(self) -> None:
        args, err = parse_tool_arguments('{"url": "https://a.test/", "headers": {"A": "1",},}')
        self.assertEqual(err, "")
        self.assertEqual(args["headers"]["A"], "1")

    def test_braces_inside_string(self) -> None:
        args, err = parse_tool_arguments('{"data": "{\\"k\\": 1}"}')
        self.assertEqual(err, "")
        self.assertEqual(args["data"], '{"k": 1}')

    def test_json_encoded_as_string(self) -> None:
        args, err = parse_tool_arguments('"{\\"url\\": \\"https://a.test/\\"}"')
        self.assertEqual(err, "")
        self.assertEqual(args["url"], "https://a.test/")

    def test_invalid_returns_error(self) -> None:
        args, err = parse_tool_arguments("not json at all")
        self.assertEqual(args, {})
        self.assertTrue(err)

    def test_array_is_not_accepted(self) -> None:
        args, err = parse_tool_arguments("[1, 2, 3]")
        self.assertEqual(args, {})
        self.assertTrue(err)


if __name__ == "__main__":
    unittest.main()
