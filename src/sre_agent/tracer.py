"""OpenTelemetry-style span tracer and SQLite replay store."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from sre_agent.schemas import RunState, SpanEvent


class TraceStore:
    """Thread-safe SQLite store persisting run snapshots and execution spans for replay."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    approval_status TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    total_cost_usd REAL NOT NULL,
                    total_latency_ms REAL NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS spans (
                    span_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    agent TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs(run_id)
                );
                """
            )
            self._conn.commit()

    def save_run(self, state: RunState) -> None:
        payload = json.dumps(state.to_dict())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO runs (
                    run_id, incident_id, phase, approval_status, provider,
                    started_at, updated_at, total_cost_usd, total_latency_ms, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    phase = excluded.phase,
                    approval_status = excluded.approval_status,
                    updated_at = excluded.updated_at,
                    total_cost_usd = excluded.total_cost_usd,
                    total_latency_ms = excluded.total_latency_ms,
                    payload_json = excluded.payload_json
                """,
                (
                    state.run_id,
                    state.incident_id,
                    state.phase.value,
                    state.approval_status,
                    state.provider,
                    state.started_at,
                    state.updated_at,
                    state.total_cost_usd,
                    state.total_latency_ms,
                    payload,
                ),
            )
            self._conn.execute("DELETE FROM spans WHERE run_id = ?", (state.run_id,))
            self._conn.executemany(
                """
                INSERT INTO spans (span_id, run_id, seq, agent, phase, kind, timestamp, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        span.span_id,
                        state.run_id,
                        idx,
                        span.agent,
                        span.phase,
                        span.kind,
                        span.timestamp,
                        json.dumps(span.to_dict()),
                    )
                    for idx, span in enumerate(state.spans)
                ],
            )
            self._conn.commit()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT run_id, incident_id, phase, approval_status, provider,
                       started_at, updated_at, total_cost_usd, total_latency_ms
                FROM runs
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def replay_spans(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM spans WHERE run_id = ? ORDER BY seq ASC",
                (run_id,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def new_span_id() -> str:
    return uuid.uuid4().hex[:12]


def record_span(
    state: RunState,
    *,
    agent: str,
    phase: str,
    kind: str,
    summary: str,
    parent_span_id: str | None = None,
    latency_ms: float = 0.0,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cost_usd: float = 0.0,
    attributes: dict[str, Any] | None = None,
) -> SpanEvent:
    span = SpanEvent(
        span_id=new_span_id(),
        parent_span_id=parent_span_id,
        run_id=state.run_id,
        agent=agent,
        phase=phase,
        kind=kind,
        summary=summary,
        latency_ms=round(latency_ms, 2),
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=cost_usd,
        attributes=attributes or {},
    )
    state.spans.append(span)
    state.total_tokens_in += tokens_in
    state.total_tokens_out += tokens_out
    state.total_cost_usd += cost_usd
    state.touch()
    return span
