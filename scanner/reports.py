"""Consistent, deterministic outputs suitable for scripts and exports."""
import csv
import io
import json


CSV_COLUMNS = ["resource_id", "resource_type", "rule_id", "status", "severity",
               "title", "category", "path", "evidence", "message", "recommendation", "confidence"]


def as_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def csv_safe(value) -> str:
    """Prevent spreadsheet formula interpretation when CSV files are opened in Excel."""
    value = str(value if value is not None else "")
    if value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def as_csv(report: dict) -> str:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for finding in report["findings"]:
        writer.writerow({k: csv_safe(json.dumps(finding[k], sort_keys=True) if k == "evidence" else finding[k])
                         for k in CSV_COLUMNS})
    return output.getvalue()


def as_text(report: dict) -> str:
    lines = [f"CloudFormation Security Scanner — {report['filename']}",
             f"Resources: {report['resource_count']} | Checks: {len(report['findings'])}",
             " ".join(f"{k}={v}" for k, v in report["summary"].items()), ""]
    for f in report["findings"]:
        lines.append(f"[{f['status']}] {f['rule_id']} [{f['severity']}] {f['resource_id']} — {f['title']}")
        if f["status"] in ("FAIL", "REVIEW"):
            lines.append(f"  {f['path']}: {f['message']}")
    lines.append("\n" + report["disclaimer"])
    return "\n".join(lines) + "\n"
