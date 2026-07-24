# AGENTS.md — zero-trust-blockchain-fintech-poc

> **Read this first.** Onboarding brief for any developer or AI agent continuing this repo.

---

## 1. What this project is

A single-machine Python **simulation** of a **Zero-Trust** access-control model over a **mock blockchain**
for P2P fintech payments. Each transaction is evaluated (continuous auth + policy checks in parallel),
scored 0–100, resolved to **PERMIT / CHALLENGE / DENY**, and logged to an immutable audit chain. It is a
**concept demonstrator**, not a real system.

## 2. Current state (crucial context)

| Component | State |
|-----------|-------|
| Zero-Trust decision pipeline (risk scoring, PERMIT/CHALLENGE/DENY) | ✅ Works |
| Mock blockchain (PoW mining + Merkle tree + audit chain) | ✅ Works (in the sync sim) |
| Async pipeline (batching, circuit breaker, rate limiting) | ✅ Works |
| eKYC hashed proofs, sanctions/velocity/limit policies | ✅ Simulated |
| Fraud scoring (LSTM/XGBoost/IsolationForest naming) | ⚠️ Heuristic — emulates ensemble behavior; no trained model / ML lib |
| Performance figures (throughput, latency, detection) | ⚠️ Design targets / illustrative — not measured by the code |
| `test` file | ❌ Broken fragment — won't even import |
| `requirements.txt` / `.gitignore` | ❌ Missing in original (provided here) |

## 3. Two entry points (they overlap — key thing to understand)

```
zero_trust_blockchain_fintech.py       zero_trust_blockchain_simulation.py
  async, asyncio                          synchronous
  batching + circuit breaker              real PoW mining + Merkle blockchain
  rate limiting, "1M tx" load loop        scripted demo scenarios
  --mode / --test flags                   run directly (no flags)
        └──────────── both reimplement (with slightly different APIs) ───────────┐
                       Audit logging · eKYC proofs · policy checks · risk scoring · PERMIT/CHALLENGE/DENY
```

Both files are large monoliths (~32KB / ~41KB) that **duplicate** the same core concepts. Consolidating
them into a shared package is the main structural improvement.

## 4. Key files (start here)

- `zero_trust_blockchain_simulation.py` — easiest to read end-to-end; shows the blockchain + demo scenarios.
- `zero_trust_blockchain_fintech.py` — the async/throughput-oriented variant.
- `SYSTEM_ANALYSIS_REPORT.md` — the clearest explanation of *intended* architecture (bilingual). Treat its numbers as targets.

## 5. How to run

Python 3.12, stdlib only. See `README.md`:
- `python zero_trust_blockchain_fintech.py --mode development --test quick`
- `python zero_trust_blockchain_simulation.py`

## 6. Known issues / gotchas

1. **`.venv/` is committed** (~13MB, includes Windows `.exe`: `python.exe`, `pip.exe`, `distlib/t64.exe`). Untrack it.
2. **No `requirements.txt`** (README's install section literally ends mid-sentence). Provided here (stdlib-only note).
3. **`test` is not a test** — a truncated `AuditLogger` fragment referencing undefined `generate_uuid`, `now_utc`, `json`. Delete and write real tests.
4. **Metrics** in the docs are design targets, not measured — either measure them or keep them labelled as targets.
5. **Dependency list** — the project runs on stdlib only; keep `requirements.txt` accurate (the old README listed libs that aren't imported).
6. `datetime.utcnow()` is deprecated; the `iso()` helper appends a literal `'Z'` to a naive timestamp (use `datetime.now(timezone.utc)`).

## 7. Recommended next steps (roadmap)

- [ ] Hygiene: untrack `.venv`, add `.gitignore` + `requirements.txt`, delete broken `test`.
- [ ] Extract shared primitives into a package: `ztb/audit.py`, `ztb/blockchain.py`, `ztb/policy.py`, `ztb/ml.py`; both entry points import them.
- [ ] Write real tests (pytest): risk scoring, each policy (sanctions/velocity/limit), chain validation.
- [ ] Decide on metrics: either measure real throughput/latency via `audit.get_performance_stats()` and report those, or relabel all figures as illustrative targets.
- [ ] Fix timestamps: `datetime.now(timezone.utc)`.
- [ ] (Optional) If you want real fraud ML, add a library + trained model and replace the heuristic `MLFraudDetector`.

## 8. Conventions

- Python 3.12, stdlib only (keep it dependency-free unless real ML is added).
- Be explicit in docs about what is simulated vs. measured — this is the project's main credibility lever.
