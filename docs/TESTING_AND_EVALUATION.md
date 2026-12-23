# Testing and reproducible evaluation

## Automated test layers

1. **Parser unit tests** — supported YAML/JSON and intrinsic syntax, duplicate keys, unsafe YAML tags, recursive aliases, unsupported extensions, oversized inputs.
2. **Rule unit tests** — the rule-specific corpus contains 72 cases with manually authored expected outcomes, including static FAIL/PASS and dynamic REVIEW scenarios.
3. **Service integration tests** — coherent example templates with multiple resources, sorted findings, deterministic JSON/CSV output, and FAIL precedence over unrelated unknowns.
4. **Web API tests** — browser index, rule catalogue, multipart uploads, JSON/CSV response, rejected malicious inputs and security headers.
5. **CLI tests** — result serialization and strict error exit codes.

Run `python -m pytest -q` from the repository root.

## Rule corpus

`evaluation/manifest.json` identifies 72 **rule-derived and constructed** fixtures: for each rule, three examples expected to FAIL, two expected to PASS and one expected to REVIEW. The corpus is generated deterministically by `python evaluation/generate_fixtures.py`, and stored as CloudFormation JSON templates under `evaluation/fixtures/`.

A dataset generated from the author's own rule logic is valuable for regression and functional verification, **not** for unbiased estimates of real-world detection accuracy. These fixtures are not proof that the rules are complete, free of false positives, or adequate to independently interpret AWS account policy.

`python -m evaluation.run_evaluation` computes the fraction of authored expected outcomes matched, per-rule outcome counts, and measured local processing times. The output includes the Python version, operating system, and a runtime disclaimer. Report these measurements only with their test environment, dataset construction method, and limitations.

## Suggested independent BSc experiments (not implemented)

- Assemble an additional dataset from **independent**, publicly documented best-practice policies or supervisor-authored cases; establish expected outcomes without looking at scanner output.
- Run a comparable evaluation with AWS CloudFormation Guard on the subset of predicates that can be represented fairly. Clearly document mismatches in policy scope, parsing behavior, and treatment of unknown values.
- Construct a confusion matrix for independent literal cases (TP, FP, FN, TN). Report precision `TP / (TP + FP)` and recall `TP / (TP + FN)` with clear denominators. Report REVIEW frequency separately rather than silently classifying uncertain cases as PASS.
- Compare processing time across templates of increasing resource count, repeating measurements to quantify variability. Note operating system, hardware, Python version, and file sizes.
- Add and document tests for malformed templates, excessive nesting and unsupported YAML tags. Do not interpret response-time measurements as a formal denial-of-service security proof.

## Acceptance checklist

- A reviewer can start the local application and upload the insecure sample.
- Insecure and secure examples produce expected rule outcomes.
- An unresolved `!Ref` produces REVIEW.
- JSON and CSV export contain rule IDs, resource paths and explanations.
- No AWS credentials or active cloud resources are necessary.
- Automated tests and fixture experiment run using one command each.
- Any final thesis includes separately measured independent evaluation and honest limitations.
