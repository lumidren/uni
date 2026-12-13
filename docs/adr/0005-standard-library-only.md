# ADR 0005: Python standard library only

**Status:** accepted

## Context
The project must run on a student laptop and on the examiner's machine with no setup problems, and every member must be able to explain every line during the oral defence.

## Decision
No third-party package. The HTTP server, router, JSON-Schema validator, JWT signing, logistic regression, TF-IDF retrieval, PDF text extraction, CVSS calculator and optimiser are all written in the repository with the standard library. The browser console uses no framework and has no build step.

## Why
- `py mobius.py` works on a fresh Python 3.12. Nothing to install, nothing to break.
- Nothing is a black box. A question such as "how does your SHAP work" is answered by opening a 30-line function.
- The supply-chain attack surface is zero packages.

## Consequences
- More code to write and test (the repository has its own tests for each of these parts).
- Some parts are simpler than a mature library. For example the PDF reader handles text PDFs, not scanned images.
