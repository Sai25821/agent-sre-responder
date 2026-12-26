"""Typed contracts, state models, and strict runtime validation for the SRE agent."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    SEV1 = "SEV-1"
    SEV2 = "SEV-2"
    SEV3 = "SEV-3"


class AgentPhase(str, Enum):
    PENDING = "pending"
    TRIAGE = "triage"
    DIAGNOSIS = "diagnosis"
    PATCHING = "patching"
    VERIFICATION = "verification"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    COMPLETED = "completed"
    FAILED = "failed"
    GUARDRAIL_BLOCKED = "guardrail_blocked"


class Decision(str, Enum):
    APPROVE = "approve"
    REJECT = "reject"


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    agent: str
    tool_name: str
    arguments: dict[str, Any]
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(frozen=True)
class ToolResult:
    call_id: str
    tool_name: str
    ok: bool
    output: dict[str, Any]
    latency_ms: float
    error: str | None = None


@dataclass(frozen=True)
class SpanEvent:
    span_id: str
    parent_span_id: str | None
    run_id: str
    agent: str
    phase: str
    kind: str  # "phase_start" | "phase_end" | "tool_call" | "guardrail" | "approval" | "llm" | "error"
    summary: str
    timestamp: str = field(default_factory=utc_now_iso)
    latency_ms: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TriageOutput:
    severity: str
    impacted_service: str
    error_signature: str
    suspected_category: str
    hypothesis: str
    confidence: float

    def validate(self) -> None:
        if self.severity not in {s.value for s in Severity}:
            raise ValueError(f"Invalid severity: {self.severity}")
        if not self.impacted_service.strip():
            raise ValueError("impacted_service cannot be empty")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"confidence must be in [0, 1], got {self.confidence}")


@dataclass(frozen=True)
class DiagnosisOutput:
    root_cause_file: str
    root_cause_symbol: str
    root_cause_summary: str
    evidence: list[str]
    blast_radius: str
    confidence: float

    def validate(self) -> None:
        if not self.root_cause_file.strip():
            raise ValueError("root_cause_file cannot be empty")
        if not self.evidence:
            raise ValueError("evidence must contain at least one concrete observation")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"confidence must be in [0, 1], got {self.confidence}")


@dataclass(frozen=True)
class PatchProposal:
    target_file: str
    original_content: str
    patched_content: str
    unified_diff: str
    rationale: str
    risk_level: str  # "low" | "medium" | "high"
    rollback_note: str
    attempt: int = 1

    def validate(self) -> None:
        if not self.target_file.strip():
            raise ValueError("target_file cannot be empty")
        if self.risk_level not in {"low", "medium", "high"}:
            raise ValueError(f"Invalid risk_level: {self.risk_level}")
        if self.original_content == self.patched_content:
            raise ValueError("Patched content must differ from original content")


@dataclass(frozen=True)
class VerificationResult:
    passed: bool
    command: str
    exit_code: int
    tests_run: int
    failures: int
    errors: int
    stdout: str
    stderr: str
    duration_ms: float


@dataclass
class RunState:
    run_id: str
    incident_id: str
    incident_title: str
    provider: str
    phase: AgentPhase = AgentPhase.PENDING
    started_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)
    finished_at: str | None = None
    triage: TriageOutput | None = None
    diagnosis: DiagnosisOutput | None = None
    patch: PatchProposal | None = None
    verification: VerificationResult | None = None
    approval_status: str = "pending"  # "pending" | "approved" | "rejected" | "auto_approved"
    approval_note: str | None = None
    approved_by: str | None = None
    postmortem_markdown: str | None = None
    guardrail_checks: list[dict[str, Any]] = field(default_factory=list)
    tool_calls_count: int = 0
    retry_count: int = 0
    total_tokens_in: int = 0
    total_tokens_out: int = 0
    total_cost_usd: float = 0.0
    total_latency_ms: float = 0.0
    error: str | None = None
    spans: list[SpanEvent] = field(default_factory=list)

    def touch(self) -> None:
        self.updated_at = utc_now_iso()

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "incident_id": self.incident_id,
            "incident_title": self.incident_title,
            "provider": self.provider,
            "phase": self.phase.value,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "finished_at": self.finished_at,
            "triage": asdict(self.triage) if self.triage else None,
            "diagnosis": asdict(self.diagnosis) if self.diagnosis else None,
            "patch": asdict(self.patch) if self.patch else None,
            "verification": asdict(self.verification) if self.verification else None,
            "approval_status": self.approval_status,
            "approval_note": self.approval_note,
            "approved_by": self.approved_by,
            "postmortem_markdown": self.postmortem_markdown,
            "guardrail_checks": self.guardrail_checks,
            "tool_calls_count": self.tool_calls_count,
            "retry_count": self.retry_count,
            "total_tokens_in": self.total_tokens_in,
            "total_tokens_out": self.total_tokens_out,
            "total_cost_usd": round(self.total_cost_usd, 6),
            "total_latency_ms": round(self.total_latency_ms, 2),
            "error": self.error,
            "spans": [s.to_dict() for s in self.spans],
        }
