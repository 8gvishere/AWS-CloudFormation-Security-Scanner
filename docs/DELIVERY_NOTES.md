# Project delivery notes — 2026-12-18

This package contains a runnable **reference implementation** of the proposed offline-first
AWS CloudFormation static security scanner, not a finished or supervisor-approved BSc thesis.
It includes a local web dashboard, CLI, 12 narrowly scoped rules, YAML/JSON subset parser,
structured reports, automated tests, 72 generated labelled examples and an evaluation runner.

Verified locally with Python 3.13: automated unit/integration suite, sample scans,
HTTP upload routes (FastAPI TestClient), and generated-fixture agreement experiment.

**Unfinished research requirements:** independent/realistic fixture validation;
comparison to equivalently configured AWS CloudFormation Guard rules; measured evaluation
across sizes and machines; supervisor review; genuine implementation/design contributions
and student-written thesis. The project is educational; do not make real-world safety
assurances, host publicly, or deploy intentionally insecure sample templates.
