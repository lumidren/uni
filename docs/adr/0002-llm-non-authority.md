# ADR 0002: A language model may explain, but never decide

**Status:** accepted

## Context
Assumption A-03 of the SRS says a language model must not be the only authority for the existence of a vulnerability, for risk or BIA arithmetic, or for high-impact approvals. Assumption A-01 says no sensitive data may go to an external model. The platform must also run in a classroom with no internet and no API key.

## Decision
Every AI task is defined by two things: a dictionary of facts computed by ordinary code, and a deterministic template that turns those facts into text. A provider (local engine, Ollama, or the Anthropic API) may rewrite the text, but it only ever receives the facts, and its answer is checked before use. If the provider fails, times out, refuses or runs over budget, the template text is used.

The default provider is the local engine. It needs no network.

Tasks marked sensitive (log triage, anything with identities) are never sent to an external provider, whatever the setting.

## Why
- The platform is fully functional offline, and the result of every calculation is reproducible.
- "Hallucination" cannot create a finding, change a risk score, or approve an action, because those paths contain no model call.
- Cost is metered per task, so the FinOps page shows real token counts and what they would cost on an external model.

## Consequences
- Text written by the local engine is plain. That is acceptable: correctness matters more than style here.
- The Ollama and Anthropic adapters are implemented but were not exercised against live services during development. The fallback path is exercised by the chaos suite.
