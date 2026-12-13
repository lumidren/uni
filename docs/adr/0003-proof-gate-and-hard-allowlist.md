# ADR 0003: Findings need proof, and the target allowlist is code

**Status:** accepted

## Context
An autonomous attack agent has two dangerous failure modes. It can report a vulnerability that is not there, and it can attack something it should not. The SRS names both: M04-03 (anti-hallucination gate) and M04-01 (hard-coded allowlist).

## Decision
1. The agent's planner raises *hypotheses*. A hypothesis becomes a *finding* only when a deterministic verifier returns evidence: a real browser executed the script and called back, an out-of-band listener received a request, a computed marker came back from the database, a timing difference passed a statistical test, or server state changed. Everything else is discarded and listed with the reason.
2. All Red traffic goes through one transport object. Before any socket opens, it resolves the host name and checks the IP against a constant list: `127.0.0.0/8`, `::1` and `172.28.0.0/24`. The connection is then pinned to that IP. There is no setting, environment variable or API that can add a network.

## Why
- "Reflected in the HTML" is not proof of XSS, and "the page took longer once" is not proof of SQL injection. Proof by effect removes false positives at the source.
- A constant cannot be misconfigured. Checking the resolved IP, and pinning it, also defeats DNS tricks and redirects to outside hosts.

## Consequences
- Some real weaknesses that cannot be proven automatically are not reported. This is the intended trade: zero unverified findings.
- A real engagement against another network would need a code change and a new build. That is deliberate.
