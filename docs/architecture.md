# Architecture & Engineering Trade-Offs

## 1. Why Deterministic Local Fallback Matters
Most LLM agent repos break immediately when cloned without a paid API key. `LocalDeterministicProvider` implements the exact same `BaseLLMProvider.complete_json()` contract as `OpenAICompatibleProvider`, enabling:
- Reproducible CI regression gates (`python -m sre_agent eval --min-pass-rate 1.0`)
- Deterministic trace replay across code changes
- Zero-cost interactive demos for recruiters and reviewers

**Honest scope note:** The local benchmark scores (100% across 5 incidents) measure the deterministic engine on the 5 included microservice scenarios—they are regression checks verifying the end-to-end orchestration, sandbox patching, guardrail enforcement, and retry loops. When plugging in a live LLM (`SRE_LLM_PROVIDER=openai`), expect non-zero variance and expand `incidents.py` with held-out unseen faults for true generalization benchmarks.

## 2. Safety & Containment Design
1. **Path containment:** Normalizes separators, rejects `..` and leading `/`, blocks protected segments (`.env`, `.git`, `secrets`), and verifies `Path.resolve().relative_to(root)`.
2. **AST diff check:** Compares imports and calls in the *patched* AST against the *original* AST so legitimate existing code is allowed while newly introduced dangerous primitives (`subprocess`, `eval`, `os.system`, etc.) are blocked.
3. **Immutable regression tests:** Prevents reward hacking where an agent edits `tests/` to make broken code pass.
4. **Human-in-the-loop gate:** No patch transitions to `COMPLETED` without explicit `approve` (except when `--auto-approve` is passed by the headless eval harness).

## 3. Production Scaling Roadmap
- Replace temp-dir subprocess execution with rootless containers / gVisor sandboxes with CPU, memory, and network egress limits.
- Stream spans to an OpenTelemetry collector (Jaeger / Grafana Tempo / Langfuse).
- Add real Git PR creation + canary rollback hooks upon approval.
- Expand the incident benchmark suite with synthetic noise logs, multi-file faults, and flaky test cases.
