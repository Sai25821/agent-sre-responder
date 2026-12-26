from __future__ import annotations

import unittest

from sre_agent.server import create_app


class TestServerAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(db_path=":memory:")
        self.client = self.app.test_client()

    def test_health_and_incidents(self) -> None:
        h = self.client.get("/api/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.get_json()["status"], "ok")

        inc = self.client.get("/api/incidents")
        self.assertEqual(inc.status_code, 200)
        self.assertEqual(len(inc.get_json()["incidents"]), 5)

        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Autonomous SRE Incident Responder", page.data)

    def test_full_run_decision_and_replay_endpoints(self) -> None:
        res = self.client.post("/api/runs", json={"incident_id": "inc-tenant-cache-leak"})
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        run_id = data["run_id"]
        self.assertEqual(data["phase"], "awaiting_approval")

        replay = self.client.get(f"/api/runs/{run_id}/replay")
        self.assertEqual(replay.status_code, 200)
        self.assertGreater(replay.get_json()["span_count"], 5)

        dec = self.client.post(f"/api/runs/{run_id}/decision", json={"decision": "approve", "reviewer": "qa"})
        self.assertEqual(dec.status_code, 200)
        self.assertEqual(dec.get_json()["phase"], "completed")

    def test_eval_and_sse_endpoints(self) -> None:
        ev = self.client.post("/api/eval")
        self.assertEqual(ev.status_code, 200)
        self.assertEqual(ev.get_json()["patch_pass_rate"], 1.0)

        sse = self.client.get("/api/stream/inc-billing-rounding")
        self.assertEqual(sse.status_code, 200)
        self.assertIn(b"event: complete", sse.data)


if __name__ == "__main__":
    unittest.main()
