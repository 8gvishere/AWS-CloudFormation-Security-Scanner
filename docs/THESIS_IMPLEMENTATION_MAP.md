# Thesis plan implementation map

This mapping distinguishes completed repository features from future work. It is **not** an official university compliance or grade assessment, and should be reviewed with the supervisor.

| Proposed objective | Implementation | Present status |
|---|---|---|
| FR-01: YAML/JSON input | `scanner/parser.py`, `scanner/web.py`, `scanner/cli.py` | Implemented for documented syntax subset |
| FR-02: Reject invalid/unsafe input | Size and type checks, SafeLoader allowlist, duplicate and recursion validation | Implemented for documented limits; not a formal security proof |
| FR-03: Intrinsic function normalization | Intrinsic tag constructors convert `!Ref`, `!Sub` etc. to structured mappings | Implemented (bounded subset; not resolved) |
| FR-04: Resource extraction | `scan_document` traverses logical resource IDs/types/properties | Implemented |
| FR-05: Resource-specific rules | `scanner/rules.py` contains 12 named rules | Implemented for selected literal predicates |
| FR-06: PASS/FAIL/REVIEW/N/A | Enum and per-rule check results | Implemented |
| FR-07: Explainable evidence | Finding model includes path, evidence, rationale and remediation | Implemented |
| FR-08: Severity and deterministic outputs | Fixed severity and sorted findings | Implemented; **not** a learned risk score |
| FR-09: Web interface | Local FastAPI + HTML/JS/CSS | Implemented; no authentication |
| FR-10: JSON/CSV exports | CLI, API, browser controls | Implemented |
| FR-11: Automated tests | `tests/` plus fixture corpus | Implemented; run tests for actual current count |
| FR-12: Reproducible evaluation | `evaluation/manifest.json`, runner | Implemented for constructed fixtures |
| Comparative evaluation against Guard | External baseline and independent dataset | **Not implemented** |
| 60–80 labelled fixtures | 72 constructed scenarios | Implemented; independent validation **not implemented** |
| Scan history/database | Nonessential extension | Not implemented (intentionally excluded) |
| Final thesis results and interpretation | Must follow independent experiments | Not yet written |

## Recommended next student-owned enhancements

Study and document known false negatives, add independently labelled examples, improve nested and conditional expression semantics while avoiding unsound assumptions, extend CI tests, compare matched checks with CloudFormation Guard, and collect original benchmark results. Maintain a journal showing what was changed, learned and independently tested, and discuss AI-assisted foundation code with the advisor.
