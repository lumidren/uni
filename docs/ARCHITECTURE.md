# Mobius architecture

Mobius is one platform with three subsystems (Red, Blue, GRC) that talk to each other only through four REST contracts. This page explains how it is put together and why.

![Integrated architecture](img/architecture.png)

## 1. The loop

```
        API-01 asset criticality                     API-03 verified findings
  GRC ───────────────────────────► Red ──────────────────────────────────────► GRC
   ▲                                │  attack traffic tagged with                │ inherent risk goes up
   │                                │  X-Exercise-Run-ID (API-02)                │ controls marked as drifting
   │                                ▼                                            ▼
   │                           Lab targets ──► device and web logs ──► Blue ──► detect, explain, contain
   │                                                                    │
   └────────────────────────────────────────────────────────────────────┘
                 API-04 incidents with MTTD / MTTC / MTTR  →  residual risk recalculated, review drafted
```

Each arrow is a real HTTP call with a schema-checked JSON body. Even when everything runs in one process, the subsystems call each other over loopback HTTP, so the single-process demo and the four-container deployment run the same code path.

## 2. Five layers

| Layer | What is in it | Code |
|---|---|---|
| 1. User experience | One web console with four role workspaces and a shared trace timeline | `mobius/web` |
| 2. Business services | Red engine, Blue engine, GRC engine, purple loop | `mobius/red`, `mobius/blue`, `mobius/grc`, `mobius/purple` |
| 3. Identity, safety and governance | SSO token, RBAC, target allowlist, proof gate, SOAR guardrails, signed approvals, AI registry, audit log | `mobius/core/auth.py`, `red/allowlist.py`, `red/verify.py`, `blue/soar.py`, `grc/governance.py`, `core/audit.py` |
| 4. Intelligence | Behaviour model, exact SHAP, TF-IDF retrieval, attack planner, risk calculators, optimiser, AI router | `blue/ml.py`, `core/textindex.py`, `red/chain.py`, `grc/risk.py`, `grc/treatment.py`, `core/llm.py` |
| 5. Integration and persistence | API gateway, JSON-Schema contracts, log normaliser, SARIF export, peer client with outbox, SQLite store | `mobius/api`, `core/contracts.py`, `blue/normalize.py`, `red/report.py`, `core/peers.py`, `core/store.py` |

## 3. Components

```
                         ┌──────────────────────── web console (static files, no build step) ────────────────────────┐
                         │ Mission control │ Purple loop and trace │ Red console │ SOC workbench │ CISO portal │ Admin │
                         └───────────────────────────────────────┬────────────────────────────────────────────────────┘
                                                                 │ /api/v1  (Bearer token, RBAC, JSON Schema, audit)
┌───────────────────────────────┬────────────────────────────────┴───────────────┬───────────────────────────────────┐
│ RED                           │ BLUE                                           │ GRC                               │
│ recon → hypothesis → verify   │ collectors → normaliser → features             │ knowledge base → ingest → map     │
│ transport choke point:        │ rules (10)  +  behaviour model  +  novelty     │ gaps, drift, conflicts, policies  │
│   allowlist, budget, dedupe,  │ XAI (exact SHAP)  →  triage (retrieval)        │ six risk methods, ALE             │
│   rate governor, tags         │ SOAR: intents → vendor drivers                 │ treatment, exact optimiser        │
│ memory, chain planner         │ guardrails, tiered autonomy, approvals         │ BIA, sites, SLA, clocks, AAR      │
│ proof gate → JSON + SARIF     │ virtual patch + PoC replay, KPIs               │ sign-offs, traceability graph     │
└──────────────┬────────────────┴───────────────────────┬────────────────────────┴───────────────────────────────────┘
               │ HTTP inside the allowlist only          │ REST / CLI / agent calls
┌──────────────▼─────────────────────────────────────────▼─────────────────────────────────────────────────────────────┐
│ LAB  shop (web) · support chatbot (LLM) · mobile API · perimeter (edge firewall + WAF) · device APIs                 │
│      FortiGate REST, Cisco CLI, Linux agent, Windows agent, Active Directory  ·  log simulator for seven attacks     │
└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## 4. Data

One SQLite file holds everything, in five tables:

| Table | Purpose |
|---|---|
| `docs(kind, id, data)` | Every business record as a JSON document: assets, findings, incidents, risks, policies, sign-offs |
| `events` | Normalised telemetry, indexed by entity and time |
| `audit` | Append-only log. Each row stores the SHA-256 of the previous row. Database triggers refuse `UPDATE` and `DELETE` |
| `seen` | Idempotency keys, so a repeated delivery is recognised |
| `outbox` | Calls that could not reach a peer and wait to be replayed |

Identifiers are UUIDs. Timestamps are UTC with milliseconds and a trailing `Z`. One exercise run ID (`run-YYYYMMDD-xxxxxx`) is written by every subsystem and is the single key that joins an asset to a finding, to telemetry, to an incident and to a risk update.

## 5. Safety boundaries

| Boundary | How it is enforced |
|---|---|
| Red cannot leave the lab | The allowlist (loopback and `172.28.0.0/24`) is a constant in code, not a setting. It is checked on the resolved IP before the socket opens, on every request and every redirect, and the connection is pinned to the checked IP |
| No unproven finding is exported | A hypothesis becomes a finding only when a verifier returns evidence. The GRC API also rejects any finding without verification evidence (HTTP 422) |
| The model cannot see the exercise tag | The feature extractor reads events through a view that contains only an explicit list of fields. Labels and raw lines are not on the list. A test runs the same traffic with and without tags and compares the feature vectors |
| Blue cannot take the network down | Protected hosts, addresses and accounts are refused before any device call. A blast-radius limit stops repeated isolation. Tier 1 and Tier 2 assets wait for a human |
| A language model never decides | Every AI task has a deterministic fallback, and verification, risk arithmetic, BIA arithmetic and approvals are plain code. Sensitive tasks are never routed to an external provider |
| Approvals cannot be forged | Sign-offs carry an HMAC signature over the decision, the signer and the time |

## 6. Deployment modes

| Mode | Command | What runs |
|---|---|---|
| All in one | `py mobius.py` | One process: console, three engines, the lab |
| Standalone | `MOBIUS_MODE=standalone py mobius.py serve --service blue` | One subsystem. Peer calls are answered from `mobius/fixtures/*.json` |
| Integrated, microservices (default) | `docker compose up` | Four containers on `172.28.0.0/24`: grc, red, blue, lab. `docker compose run --rm purple` drives the closed loop across them |
| Docker, all in one | `docker compose -f docker-compose.allinone.yml up` | The all-in-one process inside one container |

The same signing secret (`MOBIUS_SECRET`) is given to every container, so a token issued by one is accepted by the others. That is the single sign-on simulation.

## 7. Request pipeline

Every API call passes through the same steps, in this order:

1. Route match
2. Chaos switch (used by the resilience tests to simulate an outage)
3. Authentication (signed token)
4. Role check against the permission table
5. JSON parsing and schema validation (HTTP 422 on failure)
6. Handler
7. Audit entry
8. Latency sample

## 8. Technology

Python 3.12 standard library only. No package is installed. The web console is plain JavaScript modules and CSS with inline SVG charts. The only external program is the Edge or Chrome already on the machine, used headless to prove that an injected script really runs.

Decisions and their reasons are recorded in [`docs/adr`](adr).
