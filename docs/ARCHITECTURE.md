# Architecture and design decisions

## Data flow

```mermaid
flowchart TD
    A[Upload or CLI file] --> B[Extension, size, UTF-8 checks]
    B --> C[Safe YAML or JSON parsing]
    C --> D[Normalize intrinsic expressions]
    D --> E[Resource and rule selection]
    E --> F[12 rule evaluators]
    F --> G[PASS, FAIL, REVIEW, NOT_APPLICABLE]
    G --> H[Deterministic report aggregation]
    H --> I[JSON, CSV or text]
    H --> J[Browser findings dashboard]
```

## Major modules

`parser.py` accepts CloudFormation YAML/JSON, adds selected YAML intrinsic tags as structured long-form keys, rejects duplicate keys and unsupported unsafe YAML constructors, then validates total nodes and depth. This is a **syntax subset**, not CloudFormation's complete compiler.

`rules.py` contains immutable metadata and 12 separate evaluators. Each evaluator returns a `Check` object with a status, exact template path, evidence, and rationale. Networking checks use Python `ipaddress` to interpret IPv4 and IPv6 CIDRs. IAM and S3 checks focus on deliberately narrow literal predicates.

`service.py` traverses resources in sorted order, chooses applicable rules, and produces a stable `Finding` object. Conditionally created resources are marked REVIEW rather than asserted present. Each check result remains inspectable, including PASS and NOT_APPLICABLE; unlike a vulnerability-only feed, this supports testable rule coverage.

`reports.py` generates deterministic JSON/CSV/text. `web.py` exposes upload endpoints and a local dashboard, without retaining input files or making AWS calls. `cli.py` shares the same core service so API, CLI, and test calls produce matching results.

## Application trust boundaries

1. Uploaded templates are untrusted text data, not commands. User-controlled strings never become HTML; the frontend escapes them before insertion into the DOM.
2. YAML tags outside an allowlist are rejected. A strict 1 MiB input limit is applied before parsing; size/depth/node limits are further safeguards.
3. The app has no AWS credentials and makes no cloud deployment calls.
4. The local HTTP server is for trusted development machines. It has no production authentication, TLS, or rate limiting.
5. JSON/CSV findings expose template content, so reports should be treated as potentially sensitive.

## Rule logic and uncertainty

Each rule is a function accepting a resource dictionary, returning PASS for supported literal values satisfying a predicate, FAIL for supported literal values violating it, REVIEW when a relevant expression cannot be resolved, or NOT_APPLICABLE if the rule has no subject within an otherwise applicable resource (for example, an IAM role without inline policies). If the resource itself has a `Condition`, applicability is not assumed.

A broad `Fn::If` expression cannot be safely inferred without input parameter values. The project intentionally avoids resolving transforms, macros, nested stacks and organization-wide policy. When a secure and insecure source are both possible, REVIEW is necessary. If one literal ingress entry definitely violates the rule, FAIL takes priority over unresolved unrelated entries.

## Architectural decisions and alternatives

- **No AWS SDK:** a scanner for declared intent has no need for Boto3 or credentials. Avoids costs and makes tests repeatable.
- **No database:** uploaded documents and results are short-lived; persistent history increases privacy and security obligations without improving core rule evaluation.
- **No React:** a simple standalone frontend is easy to inspect, has no build step, and is sufficient for a thesis prototype.
- **No third-party security scanner as the core implementation:** original rule logic permits focused academic evaluation. Existing tools can be used as comparison baselines later.

## Future extensions

Independent benchmark against AWS CloudFormation Guard, more sophisticated condition propagation, test-case mutation, severity weights with documented evidence, SARIF output, safe multi-template processing, and a plug-in style rule registry. These are **not** claimed to be implemented.
