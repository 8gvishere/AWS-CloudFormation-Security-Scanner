import json
from pathlib import Path

from scanner.rules import RULES
from scanner.service import scan_bytes
from scanner.reports import as_csv, as_json

ROOT = Path(__file__).resolve().parents[1]


def run(name):
    path = ROOT / "samples" / name
    return scan_bytes(path.read_bytes(), path.name)


def test_12_unique_rules():
    assert len(RULES) == 12
    assert len(set(x.id for x in RULES)) == 12


def test_insecure_example_has_expected_failures():
    out = run("insecure.yaml")
    failures = {f["rule_id"] for f in out["findings"] if f["status"] == "FAIL"}
    assert {"NET-01","NET-03","NET-04","NET-05","IAM-01","S3-01","S3-02","S3-03","LOG-01","LOG-02"} <= failures
    assert out["summary"]["FAIL"] >= 10


def test_secure_example_has_no_fail_review():
    out = run("secure.yaml")
    assert out["summary"]["FAIL"] == out["summary"]["REVIEW"] == 0


def test_unresolved_cloudformation_values_are_reviewed():
    out = run("unresolved.yaml")
    assert any(f["status"] == "REVIEW" for f in out["findings"])
    assert any(f["path"].endswith("Condition") for f in out["findings"])


def test_result_order_deterministic_and_exports():
    first, second = run("insecure.yaml"), run("insecure.yaml")
    assert as_json(first) == as_json(second)
    assert "rule_id,status,severity" in as_csv(first)
    assert json.loads(as_json(first))["rule_version"] == "1.0.0"


def test_literal_fail_precedes_unresolved_unrelated_field():
    template = {"Resources":{"Bad":{"Type":"AWS::EC2::SecurityGroup","Properties":{
        "GroupDescription":"demo","SecurityGroupIngress":[
            {"IpProtocol":"tcp","FromPort":22,"ToPort":22,"CidrIp":"0.0.0.0/0"},
            {"IpProtocol":"tcp","FromPort":22,"ToPort":22,"CidrIp":{"Ref":"Unknown"}},
        ]}}}}
    report = scan_bytes(json.dumps(template).encode(), "a.json")
    assert next(f for f in report["findings"] if f["rule_id"]=="NET-01")["status"] == "FAIL"


def test_s3_public_policy_can_contain_unresolved_resource_identifier():
    report = run("insecure.yaml")
    policy = next(f for f in report["findings"] if f["rule_id"] == "S3-03")
    assert policy["status"] == "FAIL"


def test_conditional_iam_wildcard_requires_review():
    from scanner.service import scan_document
    doc = {"Resources": {"LimitedPolicy": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
        "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                                           "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}}]}}}}}
    result = scan_document(doc)
    checks = [f for f in result["findings"] if f["rule_id"] == "IAM-01"]
    assert len(checks) == 1
    assert checks[0]["status"] == "REVIEW"
