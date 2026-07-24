# Zero-Trust Blockchain Fintech — Proof of Concept

<p>
  <img src="https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen" />
  <img src="https://img.shields.io/badge/type-concept%20simulation-blueviolet" />
  <img src="https://img.shields.io/badge/status-PoC-orange" />
</p>

A single-machine Python **simulation** that demonstrates a **Zero-Trust** access-control model layered
over a **mock blockchain** for peer-to-peer fintech payments. Every transaction flows through a
Policy Decision / Enforcement pipeline — continuous auth + smart-contract-style policy checks — is scored
0–100 for risk, and resolved to **PERMIT / CHALLENGE / DENY**, with decisions written to an immutable
audit chain.

> **This is a conceptual PoC, not a product.** It illustrates *ideas* — eKYC that stores only hashed
> proofs (no raw PII), PBFT-style consensus, sanctions/velocity/daily-limit enforcement, and ensemble
> fraud scoring. The fraud scoring is heuristic and any performance figures are illustrative design
> targets (see *Scope & interpretation* below).

---

## What it demonstrates

- **Zero-Trust pipeline** — "never trust, always verify": continuous authentication and policy evaluation on *every* transaction, run in parallel, then combined into a risk score → PERMIT / CHALLENGE / DENY.
- **Mock blockchain** — Proof-of-Work mining + Merkle-tree blocks + an append-only audit chain for tamper-evident decision logging.
- **Privacy-aware eKYC** — identity checks produce only **hashed proofs**; no raw personal data is stored.
- **Policy enforcement** — sanctions screening, velocity limits, daily caps, expressed as smart-contract-style rules.
- **Fraud scoring** — an ensemble (`MLFraudDetector`) that *simulates* LSTM / XGBoost / Isolation-Forest behavior with heuristics.

## Architecture

```mermaid
flowchart TD
    TX[Incoming P2P transaction] --> PEP[Policy Enforcement Point]
    PEP --> AUTH[Continuous auth]
    PEP --> POL[Smart-contract policy checks<br/>sanctions · velocity · daily limit]
    AUTH --> RISK[Risk engine<br/>score 0-100]
    POL --> RISK
    RISK --> DEC{Decision}
    DEC -->|PERMIT| CHAIN[Commit to mock blockchain]
    DEC -->|CHALLENGE| STEP[Step-up auth]
    DEC -->|DENY| REJ[Reject]
    CHAIN --> AUDIT[(Immutable audit chain)]
    DEC --> AUDIT
```

---

## Requirements

- **Python 3.12** — **standard library only** (`asyncio`, `hashlib`, `hmac`, `dataclasses`, `statistics`, `concurrent.futures`, `argparse`).
- No third-party packages are required. *(An earlier README listed numpy/pandas/scikit-learn/torch — those are **not** used anywhere in the code.)*

## Run

There are two independent entry points:

```bash
# 1) Async pipeline: batching, circuit breaker, rate limiting, load test
python zero_trust_blockchain_fintech.py --mode development --test quick

# 2) Synchronous sim: real PoW mining + Merkle blockchain, scripted demo scenarios
python zero_trust_blockchain_simulation.py
```

The simulation script walks through demo scenarios (normal payment, sanctions hit, velocity breach,
over-limit, etc.) and prints each Zero-Trust decision plus the resulting audit-chain state.

---

## Scope & interpretation

This is a **conceptual proof-of-concept** — it demonstrates the architecture and decision flow rather than
benchmarking a production system. A couple of things to keep in mind when reading the code and docs:

- The fraud-scoring component is **heuristic** — it emulates ensemble-model behavior to illustrate the
  pipeline, without a trained ML model.
- Any performance figures (throughput, latency, detection rate) in the docs are **design targets /
  illustrative**, not measurements from a benchmark run.
- `SYSTEM_ANALYSIS_REPORT.md` is best read as an **architecture & vision document**.

## Project layout

| Path | Role |
|------|------|
| `zero_trust_blockchain_fintech.py` | Async pipeline (batching, circuit breaker, rate limiting, load test) |
| `zero_trust_blockchain_simulation.py` | Synchronous sim: PoW mining, Merkle blockchain, demo scenarios |
| `SYSTEM_ANALYSIS_REPORT.md` | Architecture & vision doc (bilingual VI/EN) — see honesty note |

## Roadmap / next steps

- [ ] Remove the committed `.venv/` (includes Windows `.exe` binaries) and add a `.gitignore` (provided).
- [ ] Add a `requirements.txt` — even if it just documents "stdlib only" (provided).
- [ ] Delete the broken `test` fragment; add a real `tests/` (pytest) covering risk scoring, policy enforcement, and chain validation.
- [ ] Extract shared primitives (`audit`, `blockchain`, `policy`, `ml`) into a small package so both entry points import them instead of duplicating logic.
- [ ] Wire real measured metrics from `audit.get_performance_stats()` (keeping any unmeasured figures labelled as design targets).
- [ ] Replace deprecated `datetime.utcnow()` with `datetime.now(timezone.utc)`.

## License

Add a `LICENSE` file (e.g. MIT).
