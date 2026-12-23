import json

from scanner.cli import main
from scanner.reports import csv_safe


def test_cli_returns_failure_for_rule_findings(capsys):
    code = main(["scan", "samples/insecure.yaml", "--format", "json", "--fail-on", "fail"])
    report = json.loads(capsys.readouterr().out)
    assert code == 2
    assert report["summary"]["FAIL"] >= 10


def test_cli_rules(capsys):
    assert main(["rules"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 12


def test_csv_formula_is_escaped():
    assert csv_safe("=SUM(1,1)") == "'=SUM(1,1)"
    assert csv_safe("@Evil") == "'@Evil"


def test_old_starter_cli_path_compatibility(capsys):
    from scanner.cli import main
    from pathlib import Path
    sample = Path(__file__).resolve().parents[1] / "samples" / "insecure.yaml"
    assert main([str(sample), "--json"]) == 0
    out = capsys.readouterr().out
    assert '"rule_id": "NET-01"' in out
