from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sre_agent.guardrails import GuardrailEngine, GuardrailPolicy


class TestGuardrails(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = GuardrailEngine()

    def test_blocks_path_traversal_and_protected_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertTrue(self.engine.check_path_safe(root, "orders_service.py").passed)
            self.assertFalse(self.engine.check_path_safe(root, "../secret.py").passed)
            self.assertFalse(self.engine.check_path_safe(root, "/etc/passwd").passed)
            self.assertFalse(self.engine.check_path_safe(root, ".env").passed)
            self.assertFalse(self.engine.check_path_safe(root, ".git/config").passed)

    def test_blocks_dangerous_import_and_eval_call(self) -> None:
        orig = "def f(x):\n    return x + 1\n"
        bad_import = "import subprocess\ndef f(x):\n    return x + 1\n"
        verdicts = self.engine.check_patch_safety(
            target_file="app.py",
            unified_diff="+import subprocess\n",
            patched_content=bad_import,
            original_content=orig,
        )
        ast_verdict = next(v for v in verdicts if v.check_name == "ast_safety")
        self.assertFalse(ast_verdict.passed)

        bad_eval = "def f(x):\n    return eval('x + 1')\n"
        verdicts2 = self.engine.check_patch_safety(
            target_file="app.py",
            unified_diff="+    return eval('x + 1')\n",
            patched_content=bad_eval,
            original_content=orig,
        )
        self.assertFalse(next(v for v in verdicts2 if v.check_name == "ast_safety").passed)

    def test_blocks_modifying_tests_and_hardcoded_secrets(self) -> None:
        orig = "def f():\n    return 1\n"
        patched = 'def f():\n    token = "sk-1234567890abcdefghijklmnop"\n    return 2\n'
        verdicts = self.engine.check_patch_safety(
            target_file="tests/test_app.py",
            unified_diff="+token\n",
            patched_content=patched,
            original_content=orig,
        )
        self.assertFalse(next(v for v in verdicts if v.check_name == "immutable_tests").passed)
        self.assertFalse(next(v for v in verdicts if v.check_name == "secret_scan").passed)

    def test_enforces_execution_budget(self) -> None:
        engine = GuardrailEngine(GuardrailPolicy(max_tool_calls=5, max_patch_attempts=2, max_cost_usd=0.10))
        self.assertTrue(engine.check_budget(tool_calls=3, cost_usd=0.05, attempt=1).passed)
        self.assertFalse(engine.check_budget(tool_calls=6, cost_usd=0.05, attempt=1).passed)
        self.assertFalse(engine.check_budget(tool_calls=3, cost_usd=0.20, attempt=1).passed)
        self.assertFalse(engine.check_budget(tool_calls=3, cost_usd=0.05, attempt=3).passed)


if __name__ == "__main__":
    unittest.main()
