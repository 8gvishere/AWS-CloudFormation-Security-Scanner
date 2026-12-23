# StratusScan — AWS CloudFormation Security Scanner

**Offline-first security misconfiguration analysis for AWS CloudFormation YAML and JSON templates.**

Author: **Syed Hassan Faraz Subzwari**  
Project category: BSc thesis implementation / cloud security / infrastructure as code  
Version: **1.0.1 (educational implementation)**

StratusScan analyzes CloudFormation **declarations**, evaluates 12 explainable rules, and returns PASS, FAIL, REVIEW, or NOT_APPLICABLE outcomes with resource paths, evidence and remediation suggestions. It has a polished local web dashboard, JSON/CSV exports, a command-line interface, a repeatable evaluation corpus, and automated tests. **AWS credentials are not required.**

> **Important limitations:** This application does not deploy infrastructure, inspect running AWS accounts, or prove that a deployed resource is exposed or secure. Some template values are determined at deployment and are reported as REVIEW. The supported CloudFormation subset and rule predicates are documented in `docs/RULE_CATALOGUE.md`.

## 1. Quick start on Windows (PowerShell)

Prerequisites: **Python 3.10+**, Windows 10/11, and optionally VS Code and Git.

```powershell
cd path\to\aws-cloudformation-security-scanner
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m scanner serve
```

Open **http://127.0.0.1:8000** in your browser. Choose `samples/insecure.yaml` (or download it from the dashboard), then click **Run security scan**.

If PowerShell blocks activation, you can skip activation and run commands through `.venv\Scripts\python.exe` directly. See [`docs/WINDOWS_SETUP.md`](docs/WINDOWS_SETUP.md).

### Alternative: double-click starter

Run `start_windows.bat` from the project directory. It creates `.venv` if needed, installs dependencies, and starts the local application. It requires Python's `py` launcher or `python` on PATH.

### Updating your existing three-week Git repository

**Already have the Weeks 1–3 project in `Documents/GitHub/aws-cloudformation-security-scanner`?**
Follow [`docs/UPGRADE_FROM_WEEK_3.md`](docs/UPGRADE_FROM_WEEK_3.md) to merge this package
without deleting your existing `.git` folder or overwriting work unintentionally.

## 2. CLI examples

```bash
python -m scanner rules
python -m scanner scan samples/insecure.yaml
python -m scanner scan samples/secure.yaml --format json --output outputs/secure.json
python -m scanner scan samples/insecure.yaml --format csv --output outputs/findings.csv
python -m scanner scan samples/unresolved.yaml --fail-on review
```

The output directory must exist before writing output. The first command requires no AWS configuration. `--fail-on fail` returns exit code **2** if any FAIL was found, suitable for CI; `--fail-on review` also treats unresolved results as a gate failure. Input errors return **1**. By default, detected findings do not change the process exit code.

## 3. Web API

The application provides local REST endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Interactive HTML dashboard |
| GET | `/health` | Health status |
| GET | `/api/rules` | Rule definitions (JSON) |
| GET | `/rules` | Human-readable rule catalogue |
| POST | `/api/scan` | Multipart file upload; JSON response |
| POST | `/api/scan?format=csv` | CSV findings export |
| GET | `/api/sample/insecure` | Download constructed insecure sample |
| GET | `/api/sample/secure` | Download bounded secure sample |
| GET | `/api/sample/unresolved` | Download unknown-value sample |

Example `curl` request:

```bash
curl -F "file=@samples/insecure.yaml" http://127.0.0.1:8000/api/scan
```

## 4. Rules and behavior

| Area | Rule IDs | Checks |
|---|---|---|
| EC2 ingress | NET-01 – NET-05 | SSH IPv4/IPv6, RDP, all-protocol public access, standalone ingress |
| IAM | IAM-01 – IAM-02 | Full wildcard grants and selected broad `service:*` grants |
| S3 | S3-01 – S3-03 | Bucket-level public access block, public ACLs, wildcard bucket-policy principal |
| CloudTrail | LOG-01 – LOG-02 | Logging enabled and log file integrity validation |

The `S3-01` check is a **local policy requirement** for explicit bucket-level protections. A missing declaration is not proof that AWS account-level protections are absent. S3 buckets may also be protected by service defaults. `LOG-02` correctly checks `EnableLogFileValidation`, the CloudFormation property, **not** `LogFileValidationEnabled` seen in some CloudTrail API responses.

The scanner deliberately does **not** try to interpret every CloudFormation intrinsic or IAM policy statement. It reports REVIEW when relevant values remain uncertain. The included fixtures are **constructed from the rule definitions**, not independent evidence of real-world accuracy.

## 5. Run tests and experiments

```bash
python -m pytest -q
python -m evaluation.run_evaluation
```

The experiment measures agreement with **72 labelled, constructed scenarios** (six per rule: three FAIL, two PASS and one REVIEW) and local processing times. It does not establish real-world detection accuracy or efficacy against novel vulnerabilities. Results are reproducible and appropriate as an initial controlled evaluation; an academic comparison with AWS CloudFormation Guard would require additional independent test material.

## 6. Project layout

```text
aws-cloudformation-security-scanner/
├── scanner/
│   ├── parser.py                 # Safe, bounded JSON/YAML parser and intrinsic normalization
│   ├── rules.py                  # Twelve rule evaluators
│   ├── service.py                # Resource selection and result aggregation
│   ├── models.py                 # Typed check/rule/finding data models
│   ├── reports.py                # Deterministic JSON/CSV/plain-text exporters
│   ├── cli.py                    # CLI and exit codes
│   ├── web.py                    # FastAPI web interface and HTTP API
│   ├── templates/index.html      # Accessible dashboard markup
│   └── static/                   # Front-end JS and CSS
├── samples/                       # Secure, insecure and unresolved illustrative templates
├── tests/                         # Automated unit and integration tests
├── evaluation/
│   ├── fixtures/                  # 72 constructed reference inputs
│   ├── manifest.json              # Expected primary rule outcomes
│   ├── generate_fixtures.py       # Deterministic fixture authoring
│   └── run_evaluation.py          # Agreement and local timing experiment
├── docs/                          # Architecture, assumptions, rule definitions, setup
├── .github/workflows/tests.yml    # Automated GitHub Actions test run
├── pyproject.toml
├── requirements.txt
├── requirements-tested.txt      # Exact directly tested versions (not a full lock)
└── start_windows.bat
```

## 7. Chosen technologies: why these?

| Technology | Purpose | Practical rationale |
|---|---|---|
| **Python 3.10+** | Core detection and CLI | Readable, strong test tooling, ideal for structured configuration analysis |
| **PyYAML SafeLoader** | Restricted YAML parser | Safe constructor base; only documented intrinsic short tags added; no custom Python object execution |
| **Python `json`, `ipaddress`, `csv`** | JSON templates, CIDR comparisons, exports | Standard library, minimizing complexity and dependencies |
| **FastAPI** | Local REST API and uploads | Typed Python HTTP endpoints, straightforward file handling, auto-generated API docs |
| **Jinja2 + vanilla JavaScript/CSS** | Dashboard and report tables | No React build chain or additional Node.js tooling; easy for supervisors to reproduce |
| **pytest + HTTPX** | Unit, integration and regression testing | Works locally and in GitHub Actions; checks API behavior and the 72-case corpus |
| **GitHub Actions** | CI test workflow | Re-runs scanner tests on each Git push |

Deliberately **not included**: paid AWS services, a database, user accounts, machine learning, Kubernetes, JavaScript bundlers, or live AWS API calls. They add scope but are not required for an explainable offline static analysis thesis.

## 8. Safety and academic integrity

- Uploads are restricted to 1 MiB, UTF-8 text, and supported file extensions. The server does not persist uploaded templates. YAML constructors reject unsupported tags; node count, recursive alias and depth checks reject unsupported structures.
- Templates are data, not code. No macros, dynamic commands, custom resources, scripts, or AWS provisioning are executed.
- Use the web app on **localhost only**: it has no user authentication or TLS. Do not expose it on the public internet or upload secrets in templates.
- Use only authorized infrastructure examples and test data. The intentionally insecure sample must not be deployed.
- The repository is a **reference implementation**, not evidence of independent student authorship. To claim the work as your thesis contribution, independently study, revise, test, explain, and extend the code; disclose AI assistance according to your program's requirements and obtain supervisor approval.

## 9. Further documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — data flow, decisions and boundaries
- [`docs/RULE_CATALOGUE.md`](docs/RULE_CATALOGUE.md) — exact predicates and confidence caveats
- [`docs/TESTING_AND_EVALUATION.md`](docs/TESTING_AND_EVALUATION.md) — experiments and reproducibility
- [`docs/THESIS_IMPLEMENTATION_MAP.md`](docs/THESIS_IMPLEMENTATION_MAP.md) — planned vs implemented features
- [`docs/WINDOWS_SETUP.md`](docs/WINDOWS_SETUP.md) — practical setup and GitHub import
- [`docs/SECURITY_BOUNDARIES.md`](docs/SECURITY_BOUNDARIES.md) — threat assumptions and deployment cautions

## External reference documentation

- [AWS CloudFormation resource and property reference](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-template-resource-type-ref.html)
- [AWS CloudFormation intrinsic functions](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/intrinsic-function-reference.html)
- [AWS CloudTrail trail CloudFormation properties](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudtrail-trail.html)
- [FastAPI file uploads](https://fastapi.tiangolo.com/tutorial/request-files/)
- [AWS CloudFormation Guard](https://docs.aws.amazon.com/cfn-guard/latest/ug/what-is-guard.html)
