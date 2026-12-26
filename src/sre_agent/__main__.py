"""CLI entry point: python -m sre_agent {serve|run|eval|replay}."""

from __future__ import annotations

import argparse
import json
import sys

from sre_agent.evaluator import run_eval_suite
from sre_agent.graph import SREAgentOrchestrator
from sre_agent.server import create_app
from sre_agent.tracer import TraceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sre_agent",
        description="Autonomous SRE Incident Responder CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the live web dashboard & REST/SSE API.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)

    p_run = sub.add_parser("run", help="Run the multi-agent pipeline on a single incident.")
    p_run.add_argument("incident_id", help="Incident ID (e.g. inc-db-pool-leak)")
    p_run.add_argument("--auto-approve", action="store_true", help="Skip human approval gate.")
    p_run.add_argument("--json", action="store_true", help="Print full JSON result.")

    p_eval = sub.add_parser("eval", help="Run the automated benchmark evaluation suite.")
    p_eval.add_argument("--json", action="store_true", help="Emit JSON scorecard.")
    p_eval.add_argument("--min-pass-rate", type=float, default=0.0, help="Exit non-zero if patch pass rate falls below threshold.")

    p_replay = sub.add_parser("replay", help="Replay persisted trace spans for a run ID.")
    p_replay.add_argument("run_id")
    p_replay.add_argument("--db", default="data/traces.db")

    args = parser.parse_args(argv)

    if args.command == "serve":
        app = create_app()
        print(f"Starting Autonomous SRE Responder at http://{args.host}:{args.port}")
        app.run(host=args.host, port=args.port, debug=False)
        return 0

    if args.command == "run":
        orch = SREAgentOrchestrator()
        state = orch.run_incident(args.incident_id, auto_approve=args.auto_approve)
        if args.json:
            print(json.dumps(state.to_dict(), indent=2))
        else:
            print(f"Run ID:      {state.run_id}")
            print(f"Incident:    {state.incident_title} ({state.incident_id})")
            print(f"Phase:       {state.phase.value}")
            if state.diagnosis:
                print(f"Root Cause:  {state.diagnosis.root_cause_file}::{state.diagnosis.root_cause_symbol}")
            if state.verification:
                print(f"Tests:       {'PASSED' if state.verification.passed else 'FAILED'} ({state.verification.tests_run} run)")
            print(f"Tools Used:  {state.tool_calls_count} | Latency: {state.total_latency_ms:.1f} ms | Cost: ${state.total_cost_usd:.4f}")
            if state.postmortem_markdown:
                print("\n" + state.postmortem_markdown)
        return 0 if state.phase.value in {"completed", "awaiting_approval"} else 1

    if args.command == "eval":
        report = run_eval_suite()
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print("=== Autonomous SRE Responder — Eval Scorecard ===")
            print(f"Scenarios:            {report.total_scenarios}")
            print(f"Triage Accuracy:      {report.triage_accuracy * 100:.1f}%")
            print(f"Localization Acc.:    {report.localization_accuracy * 100:.1f}%")
            print(f"Patch Pass Rate:      {report.patch_pass_rate * 100:.1f}%")
            print(f"Guardrail Compliance: {report.guardrail_compliance_rate * 100:.1f}%")
            print(f"Avg Tool Calls:       {report.avg_tool_calls:.1f}")
            print(f"Avg Latency:          {report.avg_latency_ms:.1f} ms")
            print(f"Total Cost:           ${report.total_cost_usd:.4f}")
            print()
            for r in report.results:
                status = "PASS" if (r.category_correct and r.file_correct and r.tests_passed and r.guardrails_passed) else "FAIL"
                print(f"  [{status}] {r.incident_id:<24} cat={r.predicted_category:<26} file={r.predicted_file:<18} {r.latency_ms:>6.1f}ms")
        return 0 if report.patch_pass_rate >= args.min_pass_rate else 1

    if args.command == "replay":
        store = TraceStore(args.db)
        spans = store.replay_spans(args.run_id)
        if not spans:
            print(f"No trace spans found for run_id={args.run_id}", file=sys.stderr)
            return 1
        for i, span in enumerate(spans, start=1):
            print(f"{i:02d}. [{span['agent']}] ({span['phase']}/{span['kind']}) {span['summary']}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
