# ADR 0001: One codebase, three services, contracts over HTTP

**Status:** accepted

## Context
The SRS asks for three subsystems (Red, Blue, GRC) that are graded separately and also work together. It asks for a Standalone Mode and an Integrated Mode (A-04). A team could build three separate programs, or one program.

## Decision
Mobius is one Python package. A setting chooses which services a process serves: `all`, `grc`, `red`, `blue` or `lab`. The services never import each other's engines to exchange data. They call each other's REST endpoints, even inside one process, through one peer client.

## Why
- The demo starts with one command, so it is easy to show and to explain.
- Because the in-process path and the container path are the same HTTP calls, a passing local run is real evidence that the split deployment works. CI confirms this by running the same smoke test against four containers.
- The contracts are tested all the time, not only on integration day.

## Consequences
- A little overhead from loopback HTTP in the all-in-one mode. Measured contract calls take a few milliseconds.
- The peer client must handle a missing peer. It does: stale cache for asset profiles, an outbox with replay for deliveries, and fixtures in standalone mode.
