# Autonomous SRE Incident Responder

A **production-style multi-agent AI engineering system** that triages live production alerts, inspects logs/metrics/source code inside an isolated sandbox, generates minimal code patches, enforces static & runtime safety guardrails, runs real regression tests in a subprocess, pauses at a **Human-in-the-Loop (HITL) approval gate**, and produces a structured SRE post-mortem report—all backed by an OpenTelemetry-style SQLite span tracer for deterministic replay.

> **Runs 100% offline out of the box** using a deterministic local reasoning engine (`$0.00` API cost) and optionally connects to any OpenAI-compatible LLM endpoint (`OPENAI_API_KEY`).

---

## Architecture

```mermaid
flowchart LR
    A["Alert + Logs + Metrics"] --> B["BaselineProbe (failing unittest)"]
    B --> C["TriageAgent"]
    C --> D["DiagnosticsAgent"]
    D --> E["PatchAgent (unified diff)"]
    E --> F{"GuardrailEngine\nAST · secrets · diff · tests"}
    F -- "Blocked" --> X["GUARDRAIL_BLOCKED"]
    F -- "Safe" --> G["VerificationAgent\n(sandboxed unittest)"]
    G -- "Fail (retry <= 3)" --> E
    G -- "Pass" --> H{"HITL Approval Gate"}
    H -- "Reject" --> R["REJECTED"]
    H -- "Approve" --> P["PostMortemAgent\n(Markdown Report)"]
    C & D & E & F & G & H & P -. spans .-> T[("SQLite TraceStore\n(Replay API)")]
```

---

## Key AI Engineering Signals

- **Stateful Multi-Agent Orchestration:** Explicit phase transitions with strict typed dataclass contracts and JSON schema validation between `TriageAgent`, `DiagnosticsAgent`, `PatchAgent`, `VerificationAgent`, and `PostMortemAgent`.
- **Sandboxed Tool Use:** Isolated `tempfile.TemporaryDirectory` workspaces copy real Python services and failing `unittest` suites before applying patches and running subprocess verification—no host files are ever mutated.
- **Defense-in-Depth Guardrails:**
  - Path containment (blocks `../`, absolute paths, `.env`, `.git`, `secrets`)
  - Immutable test protection (agents cannot edit test files to fake passing runs)
  - Python AST static analysis (blocks newly introduced dangerous imports/calls like `subprocess`, `socket`, `eval`, `exec`, `os.system`)
  - Regex secret scanning & diff-size cap (`<= 80` lines)
  - Execution budgets (max tool calls, retries, and USD cost)
- **Human-in-the-Loop Control:** Verified patches pause in `awaiting_approval` until an engineer explicitly approves or rejects rollout via the web UI or REST API.
- **Observability & Replay:** Every phase, tool call, guardrail verdict, token estimate, latency, and cost is recorded as a structured span in SQLite (`GET /api/runs/<id>/replay`).
- **Evaluation-Driven CI:** Includes a 5-scenario incident benchmark suite gated in GitHub Actions (`.github/workflows/ci.yml`).

---

## Measured Local Benchmark (`python -m sre_agent eval`)

Measured on Python 3.13.2 (Windows, local deterministic provider, offline):

| Metric | Value |
|---|---|
| Scenarios | **5** (SEV-1 & SEV-2) |
| Triage Accuracy | **100.0%** |
| Root-Cause Localization Accuracy | **100.0%** |
| Sandboxed Patch Pass Rate | **100.0%** |
| Guardrail Compliance Rate | **100.0%** |
| Avg Tool Calls / Incident | **8.0** |
| Avg End-to-End Latency | **258.5 ms** |
| Total API Cost | **$0.0000** |

| Incident ID | Severity | Category | Target File | Result | Latency |
|---|---|---|---|---|---|
| `inc-db-pool-leak` | SEV-1 | `resource_exhaustion` | `orders_service.py` | PASS | 246.9 ms |
| `inc-tenant-cache-leak` | SEV-1 | `security_isolation_bug` | `cache_keys.py` | PASS | 254.7 ms |
| `inc-billing-rounding` | SEV-2 | `data_integrity_bug` | `billing.py` | PASS | 291.0 ms |
| `inc-rate-limiter-burst` | SEV-2 | `concurrency_or_state_bug` | `rate_limiter.py` | PASS | 257.0 ms |
| `inc-payment-retry-dup` | SEV-1 | `resilience_bug` | `payment_client.py` | PASS | 243.0 ms |

---

## Quickstart (Local — Zero API Keys Needed)

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the live mission-control dashboard
```bash
# Windows PowerShell
$env:PYTHONPATH="src"
python -m sre_agent serve --port 8080

# macOS / Linux
PYTHONPATH=src python -m sre_agent serve --port 8080
```
Open `http://127.0.0.1:8080` in your browser. Click any incident, click **Run Agent Pipeline**, inspect the diff & span trace, then click **Approve & Post-Mortem** (or **Run Eval Suite** for the full benchmark scorecard).

### 3. CLI commands
```bash
# Single incident run (auto-approve prints full Markdown post-mortem)
PYTHONPATH=src python -m sre_agent run inc-db-pool-leak --auto-approve

# Run full evaluation benchmark (fails if pass rate < 1.0)
PYTHONPATH=src python -m sre_agent eval --min-pass-rate 1.0

# Replay persisted trace spans
PYTHONPATH=src python -m sre_agent replay <run_id>

# Run unit + API tests (11 tests)
PYTHONPATH=src python -m unittest discover -s tests -v
```

### 4. Docker
```bash
docker compose up --build
```

### 5. Optional: Connect a Live LLM
Copy `.env.example` to `.env` and set:
```env
SRE_LLM_PROVIDER=openai
OPENAI_API_KEY=your_key_here
OPENAI_MODEL=gpt-4o-mini
```

---

## Project Structure

```text
agent-sre-responder/
├── .github/workflows/ci.yml      # Automated unit tests + eval regression gate
├── Dockerfile & docker-compose.yml
├── pyproject.toml                # Package & `sre-agent` CLI entry point
├── docs/architecture.md          # Design trade-offs & production roadmap
├── src/sre_agent/
│   ├── schemas.py                # Typed contracts & state models
│   ├── llm_provider.py           # Local deterministic engine + OpenAI adapter
│   ├── incidents.py              # 5 real buggy Python microservices & unit tests
│   ├── guardrails.py             # Path, AST, secret, diff & budget enforcement
│   ├── tools.py                  # Sandboxed workspace & subprocess test runner
│   ├── tracer.py                 # OpenTelemetry-style SQLite span store
│   ├── graph.py                  # Multi-agent orchestrator + retry + HITL gate
│   ├── evaluator.py              # Automated benchmark scorecard
│   ├── server.py                 # Flask REST + SSE streaming API
│   └── static/index.html         # Dark-mode mission-control dashboard
└── tests/                        # Guardrails, orchestrator, retry, HITL & API tests
```

---

## Interview Talking Points

- **Why separate Triage, Diagnostics, Patch, and Verification instead of one big prompt?** Smaller scoped steps allow strict schema validation, per-stage retries, independent eval metrics (triage vs. localization vs. patch pass rate), and lower blast radius when a single stage fails.
- **How do you stop an autonomous agent from cheating tests or leaking secrets?** The `GuardrailEngine` enforces immutable test paths, checks the Python AST for newly introduced unsafe imports/calls, scans for credential regexes, caps changed lines, and verifies execution in an isolated temp directory before any human sees the diff.
- **How would you evolve this for real production infrastructure?** Replace `SandboxedWorkspace` with ephemeral Docker/Firecracker sandboxes, connect real Prometheus/Loki/GitHub MCP tools, persist runs in Postgres, and swap `LocalDeterministicProvider` with a fine-tuned model or frontier LLM with structured outputs and prompt-caching.

---

## License
MIT
