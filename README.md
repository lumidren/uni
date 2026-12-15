# Mobius

**A platform where the Red team, the Blue team and GRC work as one loop.**

GRC tells Red what matters most. Red attacks it and proves which weaknesses can actually be exploited. Blue detects the attack, explains the alert, and contains it safely. GRC then recalculates risk from what happened. Every hand-over is a real API call that you can open and read.

Built for the integrated cybersecurity capstone: **CNC 418** (Red), **CNC 411** (Blue), **CNC 419** (GRC). It covers all 59 feature IDs of the enterprise SRS, including the stretch and bonus modules.

![Mission control](docs/img/dark-mission-control.png)

```
py mobius.py            # then open http://127.0.0.1:8418
```

No install step. Python 3.12 standard library only. Zero third-party packages.

---

## What it does

| | Red (CNC 418) | Blue (CNC 411) | GRC (CNC 419) |
|---|---|---|---|
| **Core** | Autonomous campaigns against a web shop, an LLM chatbot and a mobile API | Collects FortiGate, Cisco, Windows, Linux and web logs into one schema | Eight frameworks as a searchable clause base; ingests an unseen regulation PDF |
| **Intelligence** | Context-aware payloads, memory, six multi-step attack chains, WAF evasion | Ten correlation rules, a behaviour model, exact SHAP explanations, drift detection | Structural cross-framework mapping with rationale, conflict detection, six risk methodologies |
| **Guardrails** | Hard-coded target allowlist, step budget, rate governor, proof gate | Tiered autonomy, protected-asset list, blast-radius limit, human approval | Signed CISO sign-off, BIA arithmetic that rejects invalid input, LLM never decides |
| **Output** | Verified findings as JSON and SARIF 2.1.0 with reproduction steps | Incidents with MTTD, MTTC, MTTR and validated virtual patches | Live risk register, optimised safeguard portfolio, policies, breach clocks, after-action reviews |

## Measured results

Everything below comes from runs on this code. Nothing is estimated. The lab, its logs and its data are synthetic.

**Red**, one campaign per target:

| Target | Verified findings | Discarded hypotheses | Chains | Unverified exported | Time |
|---|---|---|---|---|---|
| Payments portal (web) | 25 | 10 | 4 | 0 | 18 s |
| Support chatbot (LLM) | 5 | 0 | 1 | 0 | 5 s |
| Mobile banking API | 6 | 2 | 1 | 0 | 1 s |

The most severe chains: administrator session takeover (CVSS 9.3, four steps: reflected XSS, readable cookie, staff member opens a link, session replay), forged admin token on the mobile API (9.8), and admin console reached with a leaked key (9.1). Against two re-skinned "unseen" builds of the shop, with different routes and parameter names, the same agent proved 22 and 20 findings.

**Blue**, behaviour model on a held-out test set of 433 labelled windows:

| TP | TN | FP | FN | Precision | Recall | F1 | AUC |
|---|---|---|---|---|---|---|---|
| 228 | 195 | 1 | 9 | 0.996 | 0.962 | 0.979 | 0.993 |

Per platform F1: Windows 1.00, Linux 1.00, network 1.00, web 0.81. On eight stealth attack variants the model never saw, 160 of 160 windows were either alerted or escalated to a human; none passed silently.

**Closed loop** on the payments portal (`py mobius.py demo`): mean residual risk 21.7 before, 33.8 when Red proved its findings, 21.5 after Blue's containment and virtual patches. Eleven virtual patches validated by replaying Red's own proof of concept (HTTP 200 before, 403 after, normal request still 200); nine findings correctly reported as not patchable at the network layer.

**Evasion round** (Red mutates, Blue adapts): 15 findings against a signature WAF, 16 when Red slowed down and encoded its payloads, 9 after Blue deployed virtual patches. Blue detected every round in under 1.5 seconds.

**GRC**, budget optimiser at USD 250,000: an exact search over 16,384 safeguard combinations chose a USD 242,000 portfolio that removes USD 3,916,023 of yearly expected loss (return 15.2x).

**Resilience**: 13 of 13 fault-injection tests pass (duplicate and conflicting deliveries, malformed JSON, out-of-order events, peer outage with cache, outbox and replay, AI provider timeout).

**Quality**: 145 automated tests. CI runs them on Linux and Windows, builds the Docker image, and drives the full loop in three container layouts.

## A two-minute tour

1. Start it: `py mobius.py`. Open `http://127.0.0.1:8418`.
2. Choose the **CISO** persona. Press **Run the closed loop** on Mission control.
3. Watch the four steps: GRC publishes asset criticality, Red attacks and proves, Blue detects and contains, GRC recalculates.
4. Open **Purple loop and trace** to see one timeline from asset to after-action review, joined by a single exercise run ID.

| Red: proven chain | Blue: why the alert fired |
|---|---|
| ![chain](docs/img/06-red-chain.png) | ![xai](docs/img/18-blue-xai.png) |

| GRC: conflicting obligations side by side | GRC: optimised safeguard portfolio |
|---|---|
| ![conflicts](docs/img/13-grc-conflicts.png) | ![optimiser](docs/img/19-grc-optimiser.jpg) |

| Sign-in | Risk register (dark theme) |
|---|---|
| ![sign-in](docs/img/dark-sign-in.png) | ![risk](docs/img/dark-grc-risk-register.png) |

The console is built as a technical instrument: near-black, one signal accent, hairlines, monospace labels, UTC everywhere. It has a dark and a light theme (button at the top right). Any page and tab can be opened by link, for example `http://127.0.0.1:8418/?demo=ciso&theme=light#/grc?tab=risk`.

## How it is built

![Architecture](docs/img/architecture.png)

```
        API-01 asset criticality                     API-03 verified findings
  GRC ───────────────────────────► Red ──────────────────────────────────────► GRC
   ▲                                │  attack traffic tagged with                │ inherent risk goes up
   │                                │  X-Exercise-Run-ID (API-02)                │
   │                                ▼                                            ▼
   │                           Lab targets ──► device and web logs ──► Blue ──► detect, explain, contain
   │                                                                    │
   └────────────────────────────────────────────────────────────────────┘
                 API-04 incidents with MTTD / MTTC / MTTR  →  residual risk recalculated
```

- **One codebase, three services.** The subsystems only exchange data over REST, even inside one process, so the single-process demo and the four-container deployment run the same code path.
- **Contracts are frozen JSON Schemas** in `mobius/core/schemas`, checked on every call by a validator written in this repository. Invalid input returns HTTP 422 and nothing is stored.
- **A finding needs proof.** A real headless browser executes the script and calls back; an out-of-band listener receives the request; the database returns a computed marker; a timing difference passes a statistical test. A guess with no proof is discarded and listed with the reason.
- **The model cannot cheat.** Features are computed from a view of each event that lists the allowed fields. The exercise tag is not on the list, and a test compares feature vectors with and without the tag.
- **A language model never decides.** Every AI task has a deterministic fallback. The default provider is a local engine that needs no network; Ollama and Anthropic adapters can be switched on in Admin.
- **Everything is audited** in an append-only, hash-chained log that the database itself refuses to update or delete.

More detail: [architecture](docs/ARCHITECTURE.md), [decision records](docs/adr), [contracts and open questions](docs/CONTRACTS.md), [business canvas](docs/BUSINESS_CANVAS.md).

## Run it

| Goal | Command |
|---|---|
| Console and everything else | `py mobius.py` |
| Full loop in the terminal | `py mobius.py demo` |
| Fault-injection suite | `py mobius.py chaos` |
| All tests | `py mobius.py test` |
| A different "unseen" lab build | `py mobius.py serve --variant delta7` |
| One subsystem alone, from fixtures | `MOBIUS_MODE=standalone py mobius.py serve --service blue` |
| Docker: GRC, Red, Blue and the lab as separate services (default) | `docker compose up --build -d` |
| Run the closed loop across those services | `docker compose run --rm purple` |
| Docker, each subsystem alone with mock fixtures | `docker compose -f docker-compose.standalone.yml up --build` |
| Docker, everything in one container | `docker compose -f docker-compose.allinone.yml up --build` |
| Clear the demo database | `py mobius.py reset` |
| Retake the documentation screenshots | `py tools/screenshots.py` (console running, one loop done) |

Requirements: Python 3.12 and Microsoft Edge or Google Chrome (used headless to prove script execution). On Linux and macOS use `python3` in place of `py`.

Demo personas (Red operator, SOC analyst, CISO, administrator, auditor) sign in with one click on the first page. Their details are in `mobius/data/demo_users.json`.

## Documents

Plain-language PDFs are in [`docs/pdf`](docs/pdf):

| File | For |
|---|---|
| `Mobius-1-Platform-Guide` | What Mobius is, how to run it, and a click-by-click ten-minute demo script |
| `Mobius-3-Blue-Team-CNC411-Explained` | The Blue subsystem explained step by step, with likely questions and answers |
| `Mobius-4-GRC-CNC419-Explained` | The GRC subsystem, same format |
| `Mobius-5-Defence-Questions-and-Traceability` | Cross-cutting question bank, SRS traceability for all 59 features, rubric map, business canvas |
| `Mobius-6-Video-Scripts` | Narration scripts for the Blue and GRC videos and the joint purple demo |
| `Mobius-7-Explained-A-to-Z` | The study document for presenting: a pitch, the architecture, the closed loop in seven steps, all 59 features (how each works, where to show it, the likely question and an answer), the code, and a live test plan |
| `Report-CNC418-Red`, `Report-CNC411-Blue`, `Report-CNC419-GRC` | The three technical reports, each with decision records: Red's proof methods and safety controls, Blue's confusion matrix, GRC's BIA proofs |

Rebuild them with `py tools/build_docs.py`.

A narrated walkthrough video, *Mobius - Explained* (about 17 minutes, 1080p), covers the same ground from the problem to the tests. It is too large for the repository; [`tools/video`](tools/video) holds everything needed to rebuild it.

## Repository map

```
mobius.py                 command line entry point
mobius/
  core/                   store, contracts and schemas, auth, audit, AI router, peer client
  api/                    HTTP server, router and the route files
  red/                    transport, recon, payloads, verifiers, chain planner, agent, SARIF
  blue/                   parsers, features, model, rules, SOAR, engine
  grc/                    knowledge base, PDF reader, ingestion, mapping, risk, treatment, resilience, governance
  purple/                 closed loop, evasion round, chaos suite, FinOps
  lab/                    vulnerable shop, chatbot, mobile API, perimeter, device simulators, log simulator
  web/                    the console (plain JavaScript and CSS)
  data/ fixtures/         synthetic company, demo users, SRS traceability, sample regulation, standalone fixtures
tests/                    145 tests
tools/                    smoke tests, fixture generator, PDF builder
docs/                     architecture, decision records, PDFs, screenshots
```

## Limits

- The lab is a simulation. Firewalls, switches, hosts and Active Directory are small programs that accept the same commands and write the same log formats as the real products; no real device was used.
- The behaviour model is trained on logs from the lab's own simulator. The numbers describe this lab, not a production network.
- The default "language model" is a deterministic local engine. The Ollama and Anthropic adapters are implemented with fallback, but were not run against live services during development.
- Regulation texts in the knowledge base are short summaries written for this project, with clause numbers kept. They are not the official texts and are not legal advice.
- Red is locked to loopback and one lab subnet in code. It is a teaching tool for an authorised lab, not a scanner for other networks.
- Docker was verified in GitHub Actions, not on the development laptop.

## Credits

Built by **lumidren**. All organisations, people, assets and incidents in the lab are fictional.
