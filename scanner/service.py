"""Selection, assessment and deterministic reporting."""
from pathlib import Path
from typing import Any

from scanner.models import Finding, Status
from scanner.parser import parse_template
from scanner.rules import RULES, RULE_VERSION, review


DISCLAIMER = (
    "Static declaration-policy analysis only. A FAIL is not proof of deployed exposure; "
    "a PASS is not proof of account security. Dynamic and conditional values may need REVIEW."
)


def scan_document(document: dict, filename: str = "template.yaml") -> dict:
    results = []
    types = {}
    for logical_id, resource in sorted(document["Resources"].items()):
        kind = resource["Type"]
        types[kind] = types.get(kind, 0) + 1
        for rule in RULES:
            if kind not in rule.resource_types:
                continue
            if "Condition" in resource:
                check = review("Condition", resource["Condition"],
                               "Resource has a conditional existence expression; applicability needs review.")
            else:
                check = rule.check(resource)
            finding = Finding(
                rule_id=rule.id, title=rule.title, category=rule.category,
                severity=rule.severity, status=check.status,
                resource_id=logical_id, resource_type=kind,
                path=f"Resources.{logical_id}.{check.path}",
                evidence=check.evidence, message=check.message,
                recommendation=rule.remediation if check.status != Status.PASS else "",
                confidence="HIGH" if check.status in (Status.FAIL, Status.PASS) else "LOW",
            )
            results.append(finding.to_dict())
    counts = {status.value: 0 for status in Status}
    for item in results:
        counts[item["status"]] += 1
    return {
        "filename": Path(filename).name,
        "rule_version": RULE_VERSION,
        "resource_count": len(document["Resources"]),
        "resource_types": types,
        "summary": counts,
        "findings": sorted(results, key=lambda x: (x["resource_id"], x["rule_id"], x["path"])),
        "disclaimer": DISCLAIMER,
    }


def scan_bytes(data: bytes, filename: str) -> dict:
    return scan_document(parse_template(data, filename), filename)
