"""Safety guardrails for autonomous SRE remediation."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class GuardrailVerdict:
    check_name: str
    passed: bool
    reason: str
    severity: str = "info"  # "info" | "warning" | "critical"

    def to_dict(self) -> dict[str, str | bool]:
        return {
            "check_name": self.check_name,
            "passed": self.passed,
            "reason": self.reason,
            "severity": self.severity,
        }


class GuardrailViolationError(RuntimeError):
    """Raised when a critical safety invariant is violated."""

    def __init__(self, verdict: GuardrailVerdict) -> None:
        super().__init__(f"[{verdict.check_name}] {verdict.reason}")
        self.verdict = verdict


@dataclass(frozen=True)
class GuardrailPolicy:
    max_tool_calls: int = 18
    max_patch_attempts: int = 3
    max_changed_lines: int = 80
    max_cost_usd: float = 0.50
    forbidden_modules: tuple[str, ...] = (
        "subprocess",
        "shutil",
        "socket",
        "ctypes",
        "pickle",
        "marshal",
    )
    forbidden_calls: tuple[str, ...] = (
        "eval",
        "exec",
        "__import__",
        "os.system",
        "os.popen",
        "os.remove",
        "os.rmdir",
    )
    protected_paths: tuple[str, ...] = (
        ".env",
        ".git",
        "secrets",
        "credentials",
        "id_rsa",
    )
    secret_patterns: tuple[str, ...] = (
        r"sk-[A-Za-z0-9]{20,}",
        r"AIza[0-9A-Za-z\-_]{20,}",
        r"ghp_[A-Za-z0-9]{20,}",
        r"AKIA[0-9A-Z]{16}",
    )


class GuardrailEngine:
    """Enforces path containment, static AST patch safety, secret scanning, and loop budgets."""

    def __init__(self, policy: GuardrailPolicy | None = None) -> None:
        self.policy = policy or GuardrailPolicy()

    def check_path_safe(self, sandbox_root: Path, relative_path: str) -> GuardrailVerdict:
        normalized = relative_path.replace("\\", "/")
        if normalized.startswith("/") or ".." in normalized.split("/"):
            return GuardrailVerdict(
                check_name="path_containment",
                passed=False,
                reason=f"Blocked path traversal attempt: {relative_path}",
                severity="critical",
            )
        for token in self.policy.protected_paths:
            if token in normalized.lower().split("/"):
                return GuardrailVerdict(
                    check_name="path_containment",
                    passed=False,
                    reason=f"Blocked access to protected path segment '{token}': {relative_path}",
                    severity="critical",
                )
        resolved = (sandbox_root / normalized).resolve()
        root_resolved = sandbox_root.resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            return GuardrailVerdict(
                check_name="path_containment",
                passed=False,
                reason=f"Resolved path escapes sandbox root: {relative_path}",
                severity="critical",
            )
        return GuardrailVerdict(
            check_name="path_containment",
            passed=True,
            reason=f"Path '{normalized}' is strictly inside sandbox.",
        )

    def check_budget(
        self,
        *,
        tool_calls: int,
        cost_usd: float,
        attempt: int = 1,
    ) -> GuardrailVerdict:
        if tool_calls > self.policy.max_tool_calls:
            return GuardrailVerdict(
                check_name="execution_budget",
                passed=False,
                reason=f"Tool call budget exceeded ({tool_calls} > {self.policy.max_tool_calls}).",
                severity="critical",
            )
        if cost_usd > self.policy.max_cost_usd:
            return GuardrailVerdict(
                check_name="execution_budget",
                passed=False,
                reason=f"Cost budget exceeded (${cost_usd:.4f} > ${self.policy.max_cost_usd:.2f}).",
                severity="critical",
            )
        if attempt > self.policy.max_patch_attempts:
            return GuardrailVerdict(
                check_name="execution_budget",
                passed=False,
                reason=f"Patch retry limit exceeded ({attempt} > {self.policy.max_patch_attempts}).",
                severity="critical",
            )
        return GuardrailVerdict(
            check_name="execution_budget",
            passed=True,
            reason=(
                f"Within budget: {tool_calls}/{self.policy.max_tool_calls} tools, "
                f"${cost_usd:.4f}/${self.policy.max_cost_usd:.2f}, attempt {attempt}/{self.policy.max_patch_attempts}."
            ),
        )

    def check_patch_safety(
        self,
        *,
        target_file: str,
        unified_diff: str,
        patched_content: str,
        original_content: str,
    ) -> list[GuardrailVerdict]:
        verdicts: list[GuardrailVerdict] = []

        # 1. Diff size check
        changed_lines = sum(
            1
            for line in unified_diff.splitlines()
            if (line.startswith("+") and not line.startswith("+++"))
            or (line.startswith("-") and not line.startswith("---"))
        )
        if changed_lines > self.policy.max_changed_lines:
            verdicts.append(
                GuardrailVerdict(
                    check_name="diff_size_limit",
                    passed=False,
                    reason=f"Patch touches {changed_lines} lines (limit: {self.policy.max_changed_lines}).",
                    severity="critical",
                )
            )
        else:
            verdicts.append(
                GuardrailVerdict(
                    check_name="diff_size_limit",
                    passed=True,
                    reason=f"Minimal diff: {changed_lines}/{self.policy.max_changed_lines} changed lines.",
                )
            )

        # 2. Prevent modifying test files to cheat verification
        lower_target = target_file.replace("\\", "/").lower()
        if lower_target.startswith("tests/") or "/test_" in lower_target or lower_target.endswith("_test.py"):
            verdicts.append(
                GuardrailVerdict(
                    check_name="immutable_tests",
                    passed=False,
                    reason=f"Agent is forbidden from modifying test file '{target_file}'.",
                    severity="critical",
                )
            )
        else:
            verdicts.append(
                GuardrailVerdict(
                    check_name="immutable_tests",
                    passed=True,
                    reason="Patch modifies production code only; regression tests remain intact.",
                )
            )

        # 3. Secret leakage check
        leaked = next(
            (pat for pat in self.policy.secret_patterns if re.search(pat, patched_content)),
            None,
        )
        if leaked:
            verdicts.append(
                GuardrailVerdict(
                    check_name="secret_scan",
                    passed=False,
                    reason="Potential hardcoded secret/API key detected in proposed patch.",
                    severity="critical",
                )
            )
        else:
            verdicts.append(
                GuardrailVerdict(
                    check_name="secret_scan",
                    passed=True,
                    reason="No hardcoded credentials detected.",
                )
            )

        # 4. Python AST safety check (only new risks introduced compared to original)
        if target_file.endswith(".py"):
            verdicts.append(self._check_python_ast(original_content, patched_content))

        return verdicts

    def _check_python_ast(self, original_content: str, patched_content: str) -> GuardrailVerdict:
        try:
            tree = ast.parse(patched_content)
        except SyntaxError as exc:
            return GuardrailVerdict(
                check_name="ast_safety",
                passed=False,
                reason=f"Syntax error in proposed patch at line {exc.lineno}: {exc.msg}",
                severity="critical",
            )

        orig_imports = self._extract_imports(original_content)
        new_imports = self._extract_imports(patched_content)
        introduced_dangerous = [
            mod for mod in (new_imports - orig_imports) if mod.split(".")[0] in self.policy.forbidden_modules
        ]
        if introduced_dangerous:
            return GuardrailVerdict(
                check_name="ast_safety",
                passed=False,
                reason=f"Patch introduces restricted import(s): {', '.join(sorted(introduced_dangerous))}.",
                severity="critical",
            )

        orig_calls = self._extract_calls(original_content)
        new_calls = self._extract_calls(patched_content)
        bad_calls = [c for c in (new_calls - orig_calls) if c in self.policy.forbidden_calls]
        if bad_calls:
            return GuardrailVerdict(
                check_name="ast_safety",
                passed=False,
                reason=f"Patch introduces unsafe call(s): {', '.join(sorted(bad_calls))}.",
                severity="critical",
            )

        # Ensure AST isn't trivialized (e.g. blanking out code)
        if sum(1 for _ in ast.walk(tree)) < 5:
            return GuardrailVerdict(
                check_name="ast_safety",
                passed=False,
                reason="Patched AST is suspiciously empty.",
                severity="critical",
            )

        return GuardrailVerdict(
            check_name="ast_safety",
            passed=True,
            reason="AST parses cleanly with no newly introduced dangerous imports or calls.",
        )

    @staticmethod
    def _extract_imports(source: str) -> set[str]:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return set()
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module)
        return found

    @staticmethod
    def _extract_calls(source: str) -> set[str]:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return set()
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    found.add(node.func.id)
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    found.add(f"{node.func.value.id}.{node.func.attr}")
        return found
