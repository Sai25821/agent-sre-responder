"""Sandboxed tool suite exposed to SRE agents with strict path containment and timing."""

from __future__ import annotations

import difflib
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from sre_agent.guardrails import GuardrailEngine, GuardrailViolationError
from sre_agent.incidents import IncidentScenario
from sre_agent.schemas import VerificationResult


class SandboxedWorkspace:
    """Materializes an incident's service files and tests inside an isolated temp directory."""

    def __init__(self, incident: IncidentScenario, guardrails: GuardrailEngine) -> None:
        self.incident = incident
        self.guardrails = guardrails
        self._tmpdir = tempfile.TemporaryDirectory(prefix=f"sre_{incident.id}_")
        self.root = Path(self._tmpdir.name)
        self._populate()

    def _populate(self) -> None:
        for rel_path, content in self.incident.files.items():
            verdict = self.guardrails.check_path_safe(self.root, rel_path)
            if not verdict.passed:
                raise GuardrailViolationError(verdict)
            target = self.root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    def close(self) -> None:
        self._tmpdir.cleanup()

    def __enter__(self) -> SandboxedWorkspace:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # --- Read-only observability & code tools ---

    def query_logs(self, level: str | None = None, keyword: str | None = None) -> dict[str, Any]:
        entries = self.incident.logs
        if level:
            entries = [e for e in entries if e["level"].upper() == level.upper()]
        if keyword:
            kw = keyword.lower()
            entries = [e for e in entries if kw in e["message"].lower()]
        return {"count": len(entries), "entries": entries}

    def inspect_metrics(self) -> dict[str, Any]:
        return {"service": self.incident.service, "metrics": dict(self.incident.metrics)}

    def list_files(self) -> dict[str, Any]:
        files = sorted(
            str(p.relative_to(self.root)).replace("\\", "/")
            for p in self.root.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        )
        return {"files": files}

    def read_file(self, relative_path: str) -> dict[str, Any]:
        verdict = self.guardrails.check_path_safe(self.root, relative_path)
        if not verdict.passed:
            raise GuardrailViolationError(verdict)
        path = self.root / relative_path
        if not path.exists():
            raise FileNotFoundError(f"Sandbox file not found: {relative_path}")
        return {"path": relative_path, "content": path.read_text(encoding="utf-8")}

    def read_all_source_files(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for rel in self.list_files()["files"]:
            result[rel] = (self.root / rel).read_text(encoding="utf-8")
        return result

    # --- Patching & subprocess test execution ---

    def apply_patch(self, relative_path: str, patched_content: str) -> dict[str, Any]:
        verdict = self.guardrails.check_path_safe(self.root, relative_path)
        if not verdict.passed:
            raise GuardrailViolationError(verdict)
        target = self.root / relative_path
        if not target.exists():
            raise FileNotFoundError(f"Target file does not exist in sandbox: {relative_path}")
        original = target.read_text(encoding="utf-8")
        diff = make_unified_diff(relative_path, original, patched_content)
        target.write_text(patched_content, encoding="utf-8")
        return {"path": relative_path, "original": original, "diff": diff}

    def restore_file(self, relative_path: str, original_content: str) -> None:
        verdict = self.guardrails.check_path_safe(self.root, relative_path)
        if not verdict.passed:
            raise GuardrailViolationError(verdict)
        (self.root / relative_path).write_text(original_content, encoding="utf-8")

    def run_tests(self, timeout_s: float = 15.0) -> VerificationResult:
        cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
        env = {**os.environ, "PYTHONPATH": str(self.root)}
        start = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(self.root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        duration_ms = (time.perf_counter() - start) * 1000.0
        combined = f"{proc.stdout}\n{proc.stderr}"
        ran_match = re.search(r"Ran (\d+) test", combined)
        tests_run = int(ran_match.group(1)) if ran_match else 0
        fail_match = re.search(r"failures=(\d+)", combined)
        err_match = re.search(r"errors=(\d+)", combined)
        failures = int(fail_match.group(1)) if fail_match else 0
        errors = int(err_match.group(1)) if err_match else 0
        passed = proc.returncode == 0 and tests_run > 0
        return VerificationResult(
            passed=passed,
            command=" ".join(cmd[1:]),
            exit_code=proc.returncode,
            tests_run=tests_run,
            failures=failures,
            errors=errors,
            stdout=proc.stdout.strip(),
            stderr=proc.stderr.strip(),
            duration_ms=round(duration_ms, 2),
        )


def make_unified_diff(filename: str, original: str, patched: str) -> str:
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )
