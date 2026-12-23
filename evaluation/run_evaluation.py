"""Deterministic labelled-fixture evaluation with local runtime measurements."""
import json
import platform
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

# Allow both `python -m evaluation.run_evaluation` and
# `python evaluation/run_evaluation.py` from a fresh repository checkout.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scanner.service import scan_bytes

BASE = Path(__file__).resolve().parent


def evaluate():
    records = json.loads((BASE / "manifest.json").read_text(encoding="utf-8"))["cases"]
    stats = defaultdict(lambda: {"matches":0,"total":0,"fail":0,"pass":0,"review":0})
    errors, timings = [], []
    for case in records:
        raw = (BASE / "fixtures" / case["file"]).read_bytes()
        start = time.perf_counter()
        report = scan_bytes(raw, case["file"])
        timings.append((time.perf_counter() - start) * 1000)
        checks = [f for f in report["findings"] if f["rule_id"] == case["rule_id"] and
                  f["resource_id"] == case["resource_id"]]
        actual = checks[0]["status"] if len(checks) == 1 else "MISSING_OR_DUPLICATE"
        group = stats[case["rule_id"]]
        group["total"] += 1
        group[case["expected"].lower()] += 1
        group["matches"] += actual == case["expected"]
        if actual != case["expected"]:
            errors.append({"file":case["file"],"rule":case["rule_id"],"expected":case["expected"],"actual":actual})
    result = {
        "dataset": "Constructed, rule-derived fixtures (not independent ground truth)",
        "environment": {"python":platform.python_version(),"platform":platform.platform()},
        "cases": len(records), "matched": len(records)-len(errors), "mismatches": errors,
        "match_rate": round((len(records)-len(errors))/len(records),4) if records else None,
        "median_scan_ms":round(statistics.median(timings),4) if timings else None,
        "p95_scan_ms":round(sorted(timings)[min(len(timings)-1,int(len(timings)*0.95))],4) if timings else None,
        "per_rule": dict(stats),
        "interpretation": "Match rate measures agreement with authored rule fixtures; it is NOT unbiased detection accuracy or real-world recall.",
    }
    return result


def main():
    result = evaluate()
    print(json.dumps(result,indent=2))
    return 0 if not result["mismatches"] else 1


if __name__ == "__main__":
    sys.exit(main())
