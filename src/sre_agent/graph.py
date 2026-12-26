"""Stateful multi-agent SRE remediation graph with sandboxed verification & HITL approval."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from typing import Any

from sre_agent.guardrails import GuardrailEngine, GuardrailViolationError
from sre_agent.incidents import IncidentScenario, get_incident
from sre_agent.llm_provider import BaseLLMProvider, build_provider
from sre_agent.schemas import (
    AgentPhase,
    Decision,
    DiagnosisOutput,
    PatchProposal,
    RunState,
    TriageOutput,
    utc_now_iso,
)
from sre_agent.tools import SandboxedWorkspace
from sre_agent.tracer import TraceStore, record_span

EventCallback = Callable[[dict[str, Any]], None]


class SREAgentOrchestrator:
    """Executes the full Triage -> Diagnose -> Patch -> Verify -> Approve -> Post-Mortem pipeline."""

    def __init__(
        self,
        *,
        provider: BaseLLMProvider | None = None,
        guardrails: GuardrailEngine | None = None,
        trace_store: TraceStore | None = None,
    ) -> None:
        self.provider = provider or build_provider()
        self.guardrails = guardrails or GuardrailEngine()
        self.trace_store = trace_store or TraceStore()
        self._active_runs: dict[str, RunState] = {}

    def _emit(self, state: RunState, callback: EventCallback | None, **span_kwargs: Any) -> Any:
        span = record_span(state, **span_kwargs)
        if callback:
            callback(span.to_dict())
        return span

    def _check_budget(self, state: RunState, callback: EventCallback | None, attempt: int = 1) -> None:
        verdict = self.guardrails.check_budget(
            tool_calls=state.tool_calls_count,
            cost_usd=state.total_cost_usd,
            attempt=attempt,
        )
        state.guardrail_checks.append(verdict.to_dict())
        self._emit(
            state,
            callback,
            agent="GuardrailEngine",
            phase=state.phase.value,
            kind="guardrail",
            summary=verdict.reason,
            attributes=verdict.to_dict(),
        )
        if not verdict.passed:
            raise GuardrailViolationError(verdict)

    def run_incident(
        self,
        incident_id: str,
        *,
        auto_approve: bool = False,
        simulate_retry_once: bool = False,
        on_event: EventCallback | None = None,
    ) -> RunState:
        incident = get_incident(incident_id)
        run_id = f"run-{uuid.uuid4().hex[:10]}"
        state = RunState(
            run_id=run_id,
            incident_id=incident.id,
            incident_title=incident.title,
            provider=self.provider.name,
            phase=AgentPhase.TRIAGE,
        )
        self._active_runs[run_id] = state
        overall_start = time.perf_counter()

        try:
            with SandboxedWorkspace(incident, self.guardrails) as ws:
                # 1. Establish failing baseline before any agent edit
                baseline = ws.run_tests()
                state.tool_calls_count += 1
                self._emit(
                    state,
                    on_event,
                    agent="BaselineProbe",
                    phase=AgentPhase.TRIAGE.value,
                    kind="tool_call",
                    summary=f"Baseline tests executed: passed={baseline.passed} ({baseline.tests_run} tests, {baseline.failures + baseline.errors} failing)",
                    latency_ms=baseline.duration_ms,
                    attributes={"passed": baseline.passed, "tests_run": baseline.tests_run},
                )

                # 2. TriageAgent
                triage = self._run_triage(state, incident, ws, on_event)
                state.triage = triage

                # 3. DiagnosticsAgent
                state.phase = AgentPhase.DIAGNOSIS
                diagnosis = self._run_diagnosis(state, incident, ws, triage, on_event)
                state.diagnosis = diagnosis

                # 4. Patch -> Guardrail -> Verify retry loop
                prev_error = ""
                verified = False
                for attempt in range(1, self.guardrails.policy.max_patch_attempts + 1):
                    state.phase = AgentPhase.PATCHING
                    self._check_budget(state, on_event, attempt=attempt)
                    patch = self._run_patch(
                        state,
                        incident,
                        ws,
                        diagnosis,
                        attempt=attempt,
                        previous_error=prev_error,
                        simulate_retry_once=simulate_retry_once,
                        on_event=on_event,
                    )
                    state.patch = patch

                    # Validate patch safety via guardrails before executing tests
                    verdicts = self.guardrails.check_patch_safety(
                        target_file=patch.target_file,
                        unified_diff=patch.unified_diff,
                        patched_content=patch.patched_content,
                        original_content=patch.original_content,
                    )
                    for v in verdicts:
                        state.guardrail_checks.append(v.to_dict())
                        self._emit(
                            state,
                            on_event,
                            agent="GuardrailEngine",
                            phase=state.phase.value,
                            kind="guardrail",
                            summary=f"{v.check_name}: {v.reason}",
                            attributes=v.to_dict(),
                        )
                        if not v.passed:
                            raise GuardrailViolationError(v)

                    # Apply in isolated sandbox and execute real unit tests
                    ws.apply_patch(patch.target_file, patch.patched_content)
                    state.phase = AgentPhase.VERIFICATION
                    t0 = time.perf_counter()
                    verification = ws.run_tests()
                    state.tool_calls_count += 1
                    state.verification = verification
                    self._emit(
                        state,
                        on_event,
                        agent="VerificationAgent",
                        phase=state.phase.value,
                        kind="tool_call",
                        summary=(
                            f"Attempt {attempt}: unittest "
                            f"{'PASSED' if verification.passed else 'FAILED'} "
                            f"({verification.tests_run} tests, {verification.failures} failures, {verification.errors} errors)"
                        ),
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                        attributes={
                            "attempt": attempt,
                            "passed": verification.passed,
                            "tests_run": verification.tests_run,
                            "exit_code": verification.exit_code,
                        },
                    )

                    if verification.passed:
                        verified = True
                        break

                    # Restore file before retry
                    ws.restore_file(patch.target_file, patch.original_content)
                    state.retry_count += 1
                    prev_error = (verification.stderr or verification.stdout)[-400:]

                if not verified:
                    state.phase = AgentPhase.FAILED
                    state.error = "Patch verification failed after maximum retry attempts."
                    state.finished_at = utc_now_iso()
                elif auto_approve:
                    state.approval_status = "auto_approved"
                    state.approved_by = "eval-harness"
                    state.approval_note = "Auto-approved for headless benchmark execution."
                    state.phase = AgentPhase.COMPLETED
                    state.postmortem_markdown = self._build_postmortem(state, incident)
                    state.finished_at = utc_now_iso()
                    self._emit(
                        state,
                        on_event,
                        agent="PostMortemAgent",
                        phase=state.phase.value,
                        kind="phase_end",
                        summary="Generated incident post-mortem report (auto-approved).",
                    )
                else:
                    state.phase = AgentPhase.AWAITING_APPROVAL
                    self._emit(
                        state,
                        on_event,
                        agent="ApprovalGate",
                        phase=state.phase.value,
                        kind="approval",
                        summary="Verification passed. Paused at human-in-the-loop approval gate before rollout.",
                        attributes={"target_file": state.patch.target_file if state.patch else None},
                    )

        except GuardrailViolationError as exc:
            state.phase = AgentPhase.GUARDRAIL_BLOCKED
            state.error = str(exc)
            state.finished_at = utc_now_iso()
            self._emit(
                state,
                on_event,
                agent="GuardrailEngine",
                phase=state.phase.value,
                kind="error",
                summary=f"Run halted by safety guardrail: {exc}",
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            state.phase = AgentPhase.FAILED
            state.error = f"{type(exc).__name__}: {exc}"
            state.finished_at = utc_now_iso()
            self._emit(
                state,
                on_event,
                agent="Orchestrator",
                phase=state.phase.value,
                kind="error",
                summary=state.error,
            )

        state.total_latency_ms = (time.perf_counter() - overall_start) * 1000.0
        state.touch()
        self.trace_store.save_run(state)
        return state

    def decide_approval(
        self,
        run_id: str,
        decision: str,
        *,
        reviewer: str = "on-call-engineer",
        note: str = "",
    ) -> RunState:
        state = self._active_runs.get(run_id)
        if state is None:
            raise KeyError(f"Run '{run_id}' is not loaded in memory (or already expired).")
        if state.phase != AgentPhase.AWAITING_APPROVAL:
            raise ValueError(f"Run '{run_id}' is in phase '{state.phase.value}', not awaiting_approval.")

        parsed = Decision(decision.strip().lower())
        state.approved_by = reviewer
        state.approval_note = note or ("Approved for canary rollout." if parsed == Decision.APPROVE else "Rejected by reviewer.")
        incident = get_incident(state.incident_id)

        if parsed == Decision.APPROVE:
            state.approval_status = "approved"
            state.phase = AgentPhase.COMPLETED
            state.postmortem_markdown = self._build_postmortem(state, incident)
            state.finished_at = utc_now_iso()
            record_span(
                state,
                agent="ApprovalGate",
                phase=state.phase.value,
                kind="approval",
                summary=f"Approved by {reviewer}: {state.approval_note}",
            )
            record_span(
                state,
                agent="PostMortemAgent",
                phase=state.phase.value,
                kind="phase_end",
                summary="Generated structured SRE post-mortem report.",
            )
        else:
            state.approval_status = "rejected"
            state.phase = AgentPhase.REJECTED
            state.finished_at = utc_now_iso()
            record_span(
                state,
                agent="ApprovalGate",
                phase=state.phase.value,
                kind="approval",
                summary=f"Rejected by {reviewer}: {state.approval_note}",
            )

        state.touch()
        self.trace_store.save_run(state)
        return state

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        if run_id in self._active_runs:
            return self._active_runs[run_id].to_dict()
        return self.trace_store.get_run(run_id)

    # --- Individual Agent Stages ---

    def _run_triage(
        self,
        state: RunState,
        incident: IncidentScenario,
        ws: SandboxedWorkspace,
        on_event: EventCallback | None,
    ) -> TriageOutput:
        t0 = time.perf_counter()
        logs = ws.query_logs()
        metrics = ws.inspect_metrics()
        state.tool_calls_count += 2
        self._emit(
            state,
            on_event,
            agent="TriageAgent",
            phase=AgentPhase.TRIAGE.value,
            kind="tool_call",
            summary=f"Fetched {logs['count']} log entries and {len(metrics['metrics'])} service metrics.",
        )

        llm_resp = self.provider.complete_json(
            system_prompt="You are a senior SRE triage agent. Output strict JSON matching TriageOutput.",
            user_prompt=f"Alert: {json.dumps(incident.alert)}\nMetrics: {json.dumps(metrics)}\nLogs: {json.dumps(logs['entries'])}",
            context={"task": "triage", "alert": incident.alert, "logs": logs["entries"], "metrics": metrics["metrics"]},
        )
        data = json.loads(llm_resp.content)
        output = TriageOutput(**data)
        output.validate()
        self._emit(
            state,
            on_event,
            agent="TriageAgent",
            phase=AgentPhase.TRIAGE.value,
            kind="phase_end",
            summary=f"Classified as {output.suspected_category} ({output.severity}, conf={output.confidence:.2f}).",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            tokens_in=llm_resp.tokens_in,
            tokens_out=llm_resp.tokens_out,
            cost_usd=llm_resp.cost_usd,
            attributes={"category": output.suspected_category, "confidence": output.confidence},
        )
        return output

    def _run_diagnosis(
        self,
        state: RunState,
        incident: IncidentScenario,
        ws: SandboxedWorkspace,
        triage: TriageOutput,
        on_event: EventCallback | None,
    ) -> DiagnosisOutput:
        t0 = time.perf_counter()
        file_list = ws.list_files()
        files = ws.read_all_source_files()
        state.tool_calls_count += 1 + len(files)
        self._emit(
            state,
            on_event,
            agent="DiagnosticsAgent",
            phase=AgentPhase.DIAGNOSIS.value,
            kind="tool_call",
            summary=f"Scanned {len(file_list['files'])} sandboxed repository files for root cause.",
        )

        llm_resp = self.provider.complete_json(
            system_prompt="You are a senior SRE diagnostics agent. Output strict JSON matching DiagnosisOutput.",
            user_prompt=f"Triage: {json.dumps(triage.__dict__)}\nFiles: {json.dumps(list(files.keys()))}",
            context={"task": "diagnosis", "triage": triage.__dict__, "logs": incident.logs, "files": files},
        )
        data = json.loads(llm_resp.content)
        output = DiagnosisOutput(**data)
        output.validate()
        self._emit(
            state,
            on_event,
            agent="DiagnosticsAgent",
            phase=AgentPhase.DIAGNOSIS.value,
            kind="phase_end",
            summary=f"Localized fault to {output.root_cause_file}::{output.root_cause_symbol} (conf={output.confidence:.2f}).",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            tokens_in=llm_resp.tokens_in,
            tokens_out=llm_resp.tokens_out,
            cost_usd=llm_resp.cost_usd,
            attributes={"root_cause_file": output.root_cause_file, "symbol": output.root_cause_symbol},
        )
        return output

    def _run_patch(
        self,
        state: RunState,
        incident: IncidentScenario,
        ws: SandboxedWorkspace,
        diagnosis: DiagnosisOutput,
        *,
        attempt: int,
        previous_error: str,
        simulate_retry_once: bool,
        on_event: EventCallback | None,
    ) -> PatchProposal:
        from sre_agent.tools import make_unified_diff

        t0 = time.perf_counter()
        file_obj = ws.read_file(diagnosis.root_cause_file)
        state.tool_calls_count += 1
        original = file_obj["content"]

        llm_resp = self.provider.complete_json(
            system_prompt="You are a senior SRE remediation agent. Output minimal, safe Python patch JSON.",
            user_prompt=f"Diagnosis: {diagnosis.root_cause_summary}\nPrevious error: {previous_error}\nSource:\n{original}",
            context={
                "task": "patch",
                "target_file": diagnosis.root_cause_file,
                "source": original,
                "attempt": attempt,
                "previous_error": previous_error,
                "simulate_retry_once": simulate_retry_once,
            },
        )
        data = json.loads(llm_resp.content)
        patched_content = data["patched_content"]
        diff = make_unified_diff(diagnosis.root_cause_file, original, patched_content)
        proposal = PatchProposal(
            target_file=diagnosis.root_cause_file,
            original_content=original,
            patched_content=patched_content,
            unified_diff=diff,
            rationale=data["rationale"],
            risk_level=data.get("risk_level", "low"),
            rollback_note=data.get("rollback_note", "Revert single patch commit."),
            attempt=attempt,
        )
        proposal.validate()
        self._emit(
            state,
            on_event,
            agent="PatchAgent",
            phase=AgentPhase.PATCHING.value,
            kind="phase_end",
            summary=f"Proposed patch attempt {attempt} for {proposal.target_file} (risk={proposal.risk_level}).",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            tokens_in=llm_resp.tokens_in,
            tokens_out=llm_resp.tokens_out,
            cost_usd=llm_resp.cost_usd,
            attributes={"target_file": proposal.target_file, "attempt": attempt, "risk_level": proposal.risk_level},
        )
        return proposal

    @staticmethod
    def _build_postmortem(state: RunState, incident: IncidentScenario) -> str:
        diag = state.diagnosis
        patch = state.patch
        ver = state.verification
        assert diag is not None and patch is not None and ver is not None
        evidence_md = "\n".join(f"- {item}" for item in diag.evidence)
        return f"""# Incident Post-Mortem: {incident.title}

| Field | Value |
|---|---|
| **Incident ID** | `{incident.id}` |
| **Run ID** | `{state.run_id}` |
| **Severity** | {incident.severity} |
| **Service** | `{incident.service}` |
| **Status** | Resolved (verified in sandbox & {state.approval_status}) |
| **Reviewer** | {state.approved_by or 'pending'} |
| **Verification** | `{ver.command}` — **{ver.tests_run} passed, 0 failed ({ver.duration_ms:.1f} ms)** |
| **Latency / Cost** | {state.total_latency_ms:.1f} ms / ${state.total_cost_usd:.4f} |

## 1. Executive Summary
{incident.summary} The autonomous responder localized the fault in `{diag.root_cause_file}` (`{diag.root_cause_symbol}`), generated a minimal patch, passed all safety guardrails, and verified the fix against regression tests.

## 2. Root Cause
{diag.root_cause_summary}

**Blast Radius:** {diag.blast_radius}

### Evidence
{evidence_md}

## 3. Remediation Diff (`{patch.target_file}`)
**Rationale:** {patch.rationale}

```diff
{patch.unified_diff.strip()}
```

**Rollback Plan:** {patch.rollback_note}

## 4. Preventive Action Items
- [ ] Add automated regression test coverage for this failure mode to CI (verified in sandbox).
- [ ] Configure alert threshold and SLO burn-rate monitoring on `{incident.service}`.
- [ ] Roll out via canary (10% traffic for 15 minutes) before full promotion.
"""
