"""Automated evaluation harness for benchmarking the multi-agent SRE responder."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from sre_agent.graph import SREAgentOrchestrator
from sre_agent.incidents import list_incidents
from sre_agent.schemas import AgentPhase


@dataclass(frozen=True)
class ScenarioEvalResult:
    incident_id: str
    severity: str
    expected_category: str
    predicted_category: str | None
    category_correct: bool
    expected_file: str
    predicted_file: str | None
    file_correct: bool
    tests_passed: bool
    guardrails_passed: bool
    retry_count: int
    tool_calls: int
    latency_ms: float
    cost_usd: float
    final_phase: str


@dataclass(frozen=True)
class EvalSuiteReport:
    total_scenarios: int
    triage_accuracy: float
    localization_accuracy: float
    patch_pass_rate: float
    guardrail_compliance_rate: float
    avg_tool_calls: float
    avg_latency_ms: float
    total_cost_usd: float
    results: list[ScenarioEvalResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_scenarios": self.total_scenarios,
            "triage_accuracy": round(self.triage_accuracy, 4),
            "localization_accuracy": round(self.localization_accuracy, 4),
            "patch_pass_rate": round(self.patch_pass_rate, 4),
            "guardrail_compliance_rate": round(self.guardrail_compliance_rate, 4),
            "avg_tool_calls": round(self.avg_tool_calls, 2),
            "avg_latency_ms": round(self.avg_latency_ms, 2),
            "total_cost_usd": round(self.total_cost_usd, 6),
            "results": [asdict(r) for r in self.results],
        }


def run_eval_suite(orchestrator: SREAgentOrchestrator | None = None) -> EvalSuiteReport:
    orch = orchestrator or SREAgentOrchestrator()
    results: list[ScenarioEvalResult] = []

    for incident in list_incidents():
        state = orch.run_incident(incident.id, auto_approve=True)
        predicted_category = state.triage.suspected_category if state.triage else None
        predicted_file = state.diagnosis.root_cause_file if state.diagnosis else None
        tests_passed = bool(state.verification and state.verification.passed)
        guardrails_passed = all(c.get("passed", False) for c in state.guardrail_checks) and (
            state.phase != AgentPhase.GUARDRAIL_BLOCKED
        )

        results.append(
            ScenarioEvalResult(
                incident_id=incident.id,
                severity=incident.severity,
                expected_category=incident.expected_category,
                predicted_category=predicted_category,
                category_correct=(predicted_category == incident.expected_category),
                expected_file=incident.expected_file,
                predicted_file=predicted_file,
                file_correct=(predicted_file == incident.expected_file),
                tests_passed=tests_passed,
                guardrails_passed=guardrails_passed,
                retry_count=state.retry_count,
                tool_calls=state.tool_calls_count,
                latency_ms=round(state.total_latency_ms, 2),
                cost_usd=round(state.total_cost_usd, 6),
                final_phase=state.phase.value,
            )
        )

    n = len(results) or 1
    return EvalSuiteReport(
        total_scenarios=len(results),
        triage_accuracy=sum(r.category_correct for r in results) / n,
        localization_accuracy=sum(r.file_correct for r in results) / n,
        patch_pass_rate=sum(r.tests_passed for r in results) / n,
        guardrail_compliance_rate=sum(r.guardrails_passed for r in results) / n,
        avg_tool_calls=sum(r.tool_calls for r in results) / n,
        avg_latency_ms=sum(r.latency_ms for r in results) / n,
        total_cost_usd=sum(r.cost_usd for r in results),
        results=results,
    )
