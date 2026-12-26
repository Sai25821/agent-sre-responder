from __future__ import annotations

import unittest

from sre_agent.evaluator import run_eval_suite
from sre_agent.graph import SREAgentOrchestrator
from sre_agent.incidents import list_incidents
from sre_agent.schemas import AgentPhase
from sre_agent.tracer import TraceStore


class TestOrchestratorAndEvaluator(unittest.TestCase):
    def test_all_incidents_pause_at_approval_and_complete_with_postmortem(self) -> None:
        store = TraceStore(":memory:")
        orch = SREAgentOrchestrator(trace_store=store)

        for inc in list_incidents():
            state = orch.run_incident(inc.id, auto_approve=False)
            self.assertEqual(state.phase, AgentPhase.AWAITING_APPROVAL, f"Unexpected phase for {inc.id}: {state.error}")
            self.assertIsNotNone(state.verification)
            self.assertTrue(state.verification.passed, f"Tests failed for {inc.id}")
            self.assertTrue(all(c["passed"] for c in state.guardrail_checks))

            # Replay spans from SQLite
            replayed = store.replay_spans(state.run_id)
            self.assertGreaterEqual(len(replayed), 8)

            # Approve and confirm post-mortem generation
            completed = orch.decide_approval(state.run_id, "approve", reviewer="test-reviewer")
            self.assertEqual(completed.phase, AgentPhase.COMPLETED)
            self.assertIn("Incident Post-Mortem", completed.postmortem_markdown or "")

    def test_retry_loop_recovers_from_failed_first_patch(self) -> None:
        orch = SREAgentOrchestrator()
        state = orch.run_incident("inc-rate-limiter-burst", simulate_retry_once=True, auto_approve=True)
        self.assertEqual(state.phase, AgentPhase.COMPLETED)
        self.assertEqual(state.retry_count, 1)
        self.assertIsNotNone(state.verification)
        self.assertTrue(state.verification.passed)

    def test_rejection_flow(self) -> None:
        orch = SREAgentOrchestrator()
        state = orch.run_incident("inc-db-pool-leak")
        rejected = orch.decide_approval(state.run_id, "reject", note="Need load test first")
        self.assertEqual(rejected.phase, AgentPhase.REJECTED)
        self.assertIsNone(rejected.postmortem_markdown)

    def test_eval_suite_hits_full_accuracy_on_local_benchmark(self) -> None:
        report = run_eval_suite()
        self.assertEqual(report.total_scenarios, 5)
        self.assertEqual(report.triage_accuracy, 1.0)
        self.assertEqual(report.localization_accuracy, 1.0)
        self.assertEqual(report.patch_pass_rate, 1.0)
        self.assertEqual(report.guardrail_compliance_rate, 1.0)


if __name__ == "__main__":
    unittest.main()
