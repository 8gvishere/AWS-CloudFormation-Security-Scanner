"""Command line interface: `python -m scanner ...` or installed `cfnscan ...`."""
import argparse
import json
import sys
from pathlib import Path

from scanner.parser import TemplateError, load_path
from scanner.reports import as_csv, as_json, as_text
from scanner.rules import RULES
from scanner.service import scan_document


def main(argv=None) -> int:
    # Backwards compatibility with the three-week starter project:
    # `python -m scanner samples/02_insecure_ssh.yaml --json`.
    args = list(sys.argv[1:] if argv is None else argv)
    if args and Path(args[0]).suffix.lower() in (".yaml", ".yml", ".json"):
        args.insert(0, "scan")
    if args and args[0] == "scan" and "--json" in args:
        args = [item for item in args if item != "--json"] + ["--format", "json"]
    parser = argparse.ArgumentParser(description="Offline CloudFormation declaration-policy scanner")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Scan one .yaml/.yml/.json template")
    scan.add_argument("template")
    scan.add_argument("--format", choices=("text", "json", "csv"), default="text")
    scan.add_argument("--output", help="Write report to this file instead of stdout")
    scan.add_argument("--fail-on", choices=("none", "fail", "review"), default="none",
                      help="Return code 2 for FAIL; review also includes unresolved results")
    commands.add_parser("rules", help="List security rule metadata")
    serve = commands.add_parser("serve", help="Run local web interface")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", default=8000, type=int)
    opts = parser.parse_args(args)
    if opts.command == "rules":
        print(json.dumps([r.metadata() for r in RULES], indent=2))
        return 0
    if opts.command == "serve":
        import uvicorn
        uvicorn.run("scanner.web:app", host=opts.host, port=opts.port)
        return 0
    try:
        report = scan_document(load_path(opts.template), Path(opts.template).name)
    except TemplateError as error:
        print(f"Scan input error: {error}", file=sys.stderr)
        return 1
    data = {"text": as_text, "json": as_json, "csv": as_csv}[opts.format](report)
    if opts.output:
        Path(opts.output).write_text(data, encoding="utf-8", newline="")
        print(f"Report saved to {opts.output}", file=sys.stderr)
    else:
        print(data, end="")
    if opts.fail_on == "fail" and report["summary"]["FAIL"]:
        return 2
    if opts.fail_on == "review" and (report["summary"]["FAIL"] or report["summary"]["REVIEW"]):
        return 2
    return 0
