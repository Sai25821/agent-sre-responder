"""Flask REST + SSE server and mission-control dashboard host."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request, send_from_directory

from sre_agent.evaluator import run_eval_suite
from sre_agent.graph import SREAgentOrchestrator
from sre_agent.incidents import get_incident, list_incidents
from sre_agent.tracer import TraceStore

STATIC_DIR = Path(__file__).parent / "static"


def create_app(db_path: str | Path | None = None) -> Flask:
    app = Flask(__name__, static_folder=str(STATIC_DIR))
    resolved_db = db_path or os.getenv("SRE_TRACE_DB", str(Path.cwd() / "data" / "traces.db"))
    trace_store = TraceStore(resolved_db)
    orchestrator = SREAgentOrchestrator(trace_store=trace_store)
    app.config["ORCHESTRATOR"] = orchestrator
    app.config["TRACE_STORE"] = trace_store

    @app.get("/")
    def index() -> Response:
        return send_from_directory(STATIC_DIR, "index.html")

    @app.get("/api/health")
    def health() -> Response:
        return jsonify(
            {
                "status": "ok",
                "provider": orchestrator.provider.name,
                "model": orchestrator.provider.model,
                "incidents_loaded": len(list_incidents()),
            }
        )

    @app.get("/api/incidents")
    def api_incidents() -> Response:
        return jsonify({"incidents": [inc.to_summary() for inc in list_incidents()]})

    @app.get("/api/incidents/<incident_id>")
    def api_incident_detail(incident_id: str) -> tuple[Response, int] | Response:
        try:
            inc = get_incident(incident_id)
        except KeyError:
            return jsonify({"error": f"Unknown incident: {incident_id}"}), 404
        return jsonify(
            {
                **inc.to_summary(),
                "alert": inc.alert,
                "logs": inc.logs,
                "files": list(inc.files.keys()),
            }
        )

    @app.post("/api/runs")
    def api_start_run() -> tuple[Response, int] | Response:
        payload: dict[str, Any] = request.get_json(silent=True) or {}
        incident_id = payload.get("incident_id", "")
        auto_approve = bool(payload.get("auto_approve", False))
        simulate_retry_once = bool(payload.get("simulate_retry_once", False))
        try:
            state = orchestrator.run_incident(
                incident_id,
                auto_approve=auto_approve,
                simulate_retry_once=simulate_retry_once,
            )
        except KeyError:
            return jsonify({"error": f"Unknown incident: {incident_id}"}), 404
        return jsonify(state.to_dict()), 201

    @app.get("/api/runs")
    def api_list_runs() -> Response:
        limit = min(int(request.args.get("limit", 25)), 100)
        return jsonify({"runs": trace_store.list_runs(limit=limit)})

    @app.get("/api/runs/<run_id>")
    def api_get_run(run_id: str) -> tuple[Response, int] | Response:
        run_data = orchestrator.get_run(run_id)
        if run_data is None:
            return jsonify({"error": f"Run not found: {run_id}"}), 404
        return jsonify(run_data)

    @app.get("/api/runs/<run_id>/replay")
    def api_replay_run(run_id: str) -> tuple[Response, int] | Response:
        spans = trace_store.replay_spans(run_id)
        if not spans:
            return jsonify({"error": f"No spans found for run: {run_id}"}), 404
        return jsonify({"run_id": run_id, "span_count": len(spans), "spans": spans})

    @app.post("/api/runs/<run_id>/decision")
    def api_decide(run_id: str) -> tuple[Response, int] | Response:
        payload: dict[str, Any] = request.get_json(silent=True) or {}
        decision = str(payload.get("decision", "")).strip().lower()
        reviewer = str(payload.get("reviewer", "on-call-engineer")).strip() or "on-call-engineer"
        note = str(payload.get("note", "")).strip()
        try:
            state = orchestrator.decide_approval(run_id, decision, reviewer=reviewer, note=note)
        except KeyError as exc:
            return jsonify({"error": str(exc)}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(state.to_dict())

    @app.get("/api/stream/<incident_id>")
    def api_stream_run(incident_id: str) -> Response:
        def generate():
            events: list[dict[str, Any]] = []

            def collect(span: dict[str, Any]) -> None:
                events.append(span)

            try:
                state = orchestrator.run_incident(incident_id, on_event=collect)
            except KeyError:
                yield f"event: error\ndata: {json.dumps({'error': f'Unknown incident: {incident_id}'})}\n\n"
                return

            for span in events:
                yield f"event: span\ndata: {json.dumps(span)}\n\n"
            yield f"event: complete\ndata: {json.dumps(state.to_dict())}\n\n"

        return Response(generate(), mimetype="text/event-stream")

    @app.post("/api/eval")
    def api_run_eval() -> Response:
        report = run_eval_suite(orchestrator)
        return jsonify(report.to_dict())

    return app
