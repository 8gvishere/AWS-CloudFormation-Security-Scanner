# Security boundaries, assumptions and known limitations

## Intended use

A local, non-production teaching and thesis implementation for analyzing declared AWS CloudFormation YAML/JSON templates. It is not an AWS auditing service, live account discovery tool, deployment system, or complete CloudFormation validator.

## Input and parser limitations

The scanner uses `yaml.SafeLoader` extended with a fixed allowlist of CloudFormation intrinsic short tags, plus the standard JSON library. Size is limited to 1 MiB; duplicate keys, excessive nesting, recursive aliases and unsafe YAML tags are rejected. Node checks occur **after parsing**, so the implementation does not claim immunity to every resource exhaustion pattern. Do not expose the web server publicly or process untrusted files as a privileged service.

Not supported: arbitrary custom YAML tags, all CloudFormation macro/transform semantics, nested stacks, multi-template property resolution, cross-account or organization-level policies, complete parameter substitution and `Fn::If` evaluation, and validation against full resource schemas.

## Detection limitations

An AWS template may be changed after deployment, may be deployed with account-level guardrails or may use defaults not explicit in the template. Conversely, a PASS may omit critical runtime controls. The checker considers selected literal syntax only and is not a semantic IAM policy evaluator. Missing bucket-level public access block flags are flagged as a **local policy gap**, not as proof of actual public access. IAM findings may overestimate effective authorization when permission boundaries or SCPs restrict access. S3 public ACLs may be ignored by ownership settings or public access blocks.

## Web interface limitations

The app processes uploads in memory and does not store them. It has no login system, rate limiting, reverse proxy, or TLS. Listen on `127.0.0.1` by default; **do not** bind to an internet-facing host without a separate threat model and production-grade security work.

## CI and dependencies

Use an isolated Python environment and review dependency updates. The included GitHub Actions workflow uses conventional setup actions; review action provenance and pin to commit SHAs if deploying in a controlled environment. Never commit AWS secrets or user-provided private production templates.

## Ethics and academic practice

The repository contains a working starting implementation created with AI assistance. Verify each rule and library behavior, write your own explanation, retain substantive independent contributions, and comply with supervisor and institution rules on tool-assisted work. The project must be presented accurately as static pre-deployment template analysis, never as a complete AWS compliance audit.
