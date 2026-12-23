"""Twelve explainable checks mirroring the proposed thesis rule catalogue.

All checks are *template policy* checks, not deployed-account vulnerability assertions.
Unknown values are REVIEW, not silently PASS. Deliberately conservative and bounded.
"""
import ipaddress
import re
from typing import Any

from scanner.models import Check, Rule, Status
from scanner.parser import is_dynamic

_MISSING = object()


def outcome(status: Status, path: str, evidence: Any, message: str) -> Check:
    return Check(status, path, evidence, message)


def passed(path: str, message: str = "Rule satisfied for supported literal values.") -> Check:
    return outcome(Status.PASS, path, None, message)


def review(path: str, evidence: Any = None, message: str = "Unresolved configuration requires review.") -> Check:
    return outcome(Status.REVIEW, path, evidence, message)


def failed(path: str, evidence: Any, message: str) -> Check:
    return outcome(Status.FAIL, path, evidence, message)


def na(path: str, message: str) -> Check:
    return outcome(Status.NOT_APPLICABLE, path, None, message)


def _ingress(resource: dict):
    props = resource.get("Properties", {})
    if resource["Type"] == "AWS::EC2::SecurityGroupIngress":
        return [(props, "Properties")]
    ing = props.get("SecurityGroupIngress", [])
    if not isinstance(ing, list):
        return None
    return [(entry, f"Properties.SecurityGroupIngress[{idx}]") for idx, entry in enumerate(ing)]


def _world_cidr(entry: dict, family: int):
    key = "CidrIp" if family == 4 else "CidrIpv6"
    value = entry.get(key, _MISSING)
    if value is _MISSING:
        return False
    if is_dynamic(value) or not isinstance(value, str):
        return None
    try:
        network = ipaddress.ip_network(value, strict=False)
        return network.version == family and network.prefixlen == 0
    except ValueError:
        return None


def _port_match(entry: dict, requested: int):
    protocol = entry.get("IpProtocol", _MISSING)
    if is_dynamic(protocol) or protocol is _MISSING:
        return None
    if str(protocol) == "-1":
        return True
    if str(protocol).lower() not in ("tcp", "6"):
        return False
    start, end = entry.get("FromPort", _MISSING), entry.get("ToPort", _MISSING)
    if start is _MISSING or end is _MISSING or is_dynamic(start) or is_dynamic(end):
        return None
    try:
        return int(start) <= requested <= int(end)
    except (ValueError, TypeError):
        return None


def _eval_ingress(resource: dict, family: int, port: int | None = None):
    entries = _ingress(resource)
    path = "Properties.SecurityGroupIngress" if resource["Type"] == "AWS::EC2::SecurityGroup" else "Properties"
    if entries is None:
        return review(path, message="Ingress is dynamic or is not a literal list.")
    uncertain = None
    for entry, ep in entries:
        if not isinstance(entry, dict):
            uncertain = review(ep, entry, "Ingress entry is not a static mapping.")
            continue
        cidr = _world_cidr(entry, family)
        proto = entry.get("IpProtocol", _MISSING)
        if port is None:
            match = None if proto is _MISSING or is_dynamic(proto) else str(proto) == "-1"
        else:
            match = _port_match(entry, port)
        if cidr is True and match is True:
            rule_text = "all protocols" if port is None else f"TCP/{port}"
            return failed(ep, {"cidr": entry.get("CidrIp" if family == 4 else "CidrIpv6"), "protocol": proto,
                               "from": entry.get("FromPort"), "to": entry.get("ToPort")},
                          f"Declared internet-wide ingress allows {rule_text}.")
        if cidr is None and match is not False or match is None and cidr is not False:
            uncertain = review(ep, entry, "CIDR or protocol/port expression cannot be resolved statically.")
    return uncertain or passed(path, "No matching public ingress was declared in literal rules.")


def net01(r): return _eval_ingress(r, 4, 22)
def net02(r): return _eval_ingress(r, 6, 22)
def net03(r):
    a = _eval_ingress(r, 4, 3389)
    b = _eval_ingress(r, 6, 3389)
    return next((x for x in (a, b) if x.status == Status.FAIL), None) or next(
        (x for x in (a, b) if x.status == Status.REVIEW), None
    ) or a

def net04(r):
    a = _eval_ingress(r, 4)
    b = _eval_ingress(r, 6)
    return next((x for x in (a, b) if x.status == Status.FAIL), None) or next(
        (x for x in (a, b) if x.status == Status.REVIEW), None
    ) or a

def net05(r): return _eval_ingress(r, 4, 22)


def _policies(resource: dict):
    props = resource.get("Properties", {})
    kind = resource["Type"]
    if kind in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
        return [(props.get("PolicyDocument", _MISSING), "Properties.PolicyDocument")]
    inline = props.get("Policies", [])
    if not isinstance(inline, list):
        return None
    return [(p.get("PolicyDocument", _MISSING), f"Properties.Policies[{i}].PolicyDocument")
            for i, p in enumerate(inline) if isinstance(p, dict)]


def _statements(document, path):
    if document is _MISSING or not isinstance(document, dict):
        return None
    statements = document.get("Statement", _MISSING)
    if statements is _MISSING or not isinstance(statements, (dict, list)):
        return None
    if isinstance(statements, dict):
        return [(statements, f"{path}.Statement")]
    if isinstance(statements, list):
        return [(stmt, f"{path}.Statement[{i}]") for i, stmt in enumerate(statements)]
    return None


def _as_list(value: Any):
    return value if isinstance(value, list) else [value]


def _iam_rule(resource, broad_service: bool):
    policies = _policies(resource)
    if policies is None:
        return review("Properties.Policies", message="Inline IAM policies could not be read.")
    if not policies:
        return na("Properties.Policies", "No inline policy document is defined on this IAM resource.")
    uncertain = None
    for doc, dp in policies:
        stmts = _statements(doc, dp)
        if stmts is None:
            uncertain = review(dp, message="IAM document or statements cannot be resolved.")
            continue
        for statement, sp in stmts:
            if not isinstance(statement, dict) or any(is_dynamic(statement.get(k)) for k in ("Effect", "Action", "Resource", "NotAction", "NotResource")):
                uncertain = review(sp, statement, "IAM permission fields contain dynamic or unsupported values.")
                continue
            if str(statement.get("Effect", "")).lower() != "allow":
                continue
            if "NotAction" in statement or "NotResource" in statement:
                uncertain = review(sp, statement, "NotAction / NotResource semantics are outside this checker.")
                continue
            actions = _as_list(statement.get("Action", []))
            resources = _as_list(statement.get("Resource", []))
            any_resource = "*" in resources
            if not any_resource:
                continue
            if broad_service:
                matches = [act for act in actions if isinstance(act, str) and
                           re.fullmatch(r"(iam|ec2|s3|kms|lambda|cloudformation|sts):\*", act, re.I)]
            else:
                matches = [act for act in actions if act == "*"]
            if matches:
                if "Condition" in statement:
                    return review(sp, {"Action": matches, "Resource": "*", "Condition": statement["Condition"]},
                                  "Wildcard Allow statement has a Condition; actual policy scope requires review.")
                return failed(sp, {"Action": matches, "Resource": "*"},
                              "IAM Allow statement uses broad actions against every resource.")
    return uncertain or passed("Properties.PolicyDocument", "No matching broad Allow statement found.")


def iam01(r): return _iam_rule(r, False)
def iam02(r): return _iam_rule(r, True)


def s301(resource):
    props = resource.get("Properties", {})
    path = "Properties.PublicAccessBlockConfiguration"
    pab = props.get("PublicAccessBlockConfiguration", _MISSING)
    if pab is _MISSING:
        return failed(path, None, "No bucket-level public access block configuration is declared (policy requirement).")
    if not isinstance(pab, dict):
        return review(path, pab)
    flags = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    missing_or_false = [flag for flag in flags if flag not in pab or pab[flag] is False]
    if missing_or_false:
        return failed(path, {"not_explicitly_true": missing_or_false},
                      "Not all four bucket-level public access guardrails are explicitly true.")
    if any(is_dynamic(pab.get(flag)) or pab.get(flag) is not True for flag in flags):
        return review(path, pab, "A public access block flag cannot be resolved as true or false.")
    return passed(path)


def s302(resource):
    acl = resource.get("Properties", {}).get("AccessControl", _MISSING)
    path = "Properties.AccessControl"
    if acl is _MISSING:
        return passed(path, "No public canned ACL is declared.")
    if is_dynamic(acl) or not isinstance(acl, str):
        return review(path, acl)
    if acl.lower() in ("publicread", "publicreadwrite", "public-read", "public-read-write"):
        return failed(path, acl, "Bucket declares a public canned ACL (other controls may override exposure).")
    return passed(path)


def s303(resource):
    doc = resource.get("Properties", {}).get("PolicyDocument", _MISSING)
    path = "Properties.PolicyDocument"
    statements = _statements(doc, path)
    if statements is None:
        return review(path, message="Bucket policy statements cannot be statically resolved.")
    uncertain = None
    for s, sp in statements:
        if not isinstance(s, dict) or any(is_dynamic(s.get(k)) for k in ("Effect", "Principal", "Action", "Condition")):
            uncertain = review(sp, s, "Dynamic or unsupported bucket policy decision fields.")
            continue
        if str(s.get("Effect", "")).lower() != "allow" or s.get("Condition"):
            continue
        p = s.get("Principal")
        public = p == "*" or (isinstance(p, dict) and "*" in _as_list(p.get("AWS", [])))
        a = _as_list(s.get("Action", []))
        sensitive = any(isinstance(v, str) and v.lower() in (
            "s3:getobject", "s3:putobject", "s3:*", "*"
        ) for v in a)
        if public and sensitive:
            return failed(sp, {"Principal": p, "Action": a},
                          "Unconditional Allow with wildcard principal and sensitive S3 actions.")
    return uncertain or passed(path)


def _trail_bool(resource, key, required):
    path = "Properties." + key
    props = resource.get("Properties", {})
    value = props.get(key, _MISSING)
    if value is _MISSING:
        if required:
            return review(path, message=f"{key} is a required CloudFormation property but is missing.")
        return failed(path, None, f"{key} is not explicitly enabled (CloudFormation default is false).")
    if is_dynamic(value) or not isinstance(value, bool):
        return review(path, None if is_dynamic(value) else value)
    if value is False:
        return failed(path, value, f"{key} is explicitly disabled.")
    return passed(path)


def log01(r): return _trail_bool(r, "IsLogging", True)
def log02(r): return _trail_bool(r, "EnableLogFileValidation", False)

SG = ("AWS::EC2::SecurityGroup",)
INGRESS = ("AWS::EC2::SecurityGroupIngress",)
IAM = ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group")
BUCKET = ("AWS::S3::Bucket",)
POLICY = ("AWS::S3::BucketPolicy",)
TRAIL = ("AWS::CloudTrail::Trail",)

RULES = [
    Rule("NET-01", "Internet-wide IPv4 SSH", "Networking", "HIGH", "Literal security-group ingress permits TCP/22 from 0.0.0.0/0.", "Restrict SSH to approved IP ranges or use an access broker.", SG, net01),
    Rule("NET-02", "Internet-wide IPv6 SSH", "Networking", "HIGH", "Literal security-group ingress permits TCP/22 from ::/0.", "Restrict IPv6 SSH ingress to approved CIDRs.", SG, net02),
    Rule("NET-03", "Internet-wide RDP", "Networking", "HIGH", "Literal security-group ingress permits TCP/3389 from anywhere.", "Limit RDP to trusted source networks or a secure management channel.", SG, net03),
    Rule("NET-04", "Unrestricted all-protocol ingress", "Networking", "CRITICAL", "Literal ingress grants all protocols to a world-wide CIDR.", "Remove public all-protocol ingress and allow only needed ports.", SG, net04),
    Rule("NET-05", "Standalone ingress permits public SSH", "Networking", "HIGH", "AWS::EC2::SecurityGroupIngress allows TCP/22 from 0.0.0.0/0.", "Restrict the standalone ingress rule to authorized networks.", INGRESS, net05),
    Rule("IAM-01", "Full administrative wildcard grant", "IAM", "CRITICAL", "IAM Allow contains Action '*' and Resource '*'.", "Replace broad wildcards with least-privilege actions and resources.", IAM, iam01),
    Rule("IAM-02", "Broad service wildcard grant", "IAM", "HIGH", "IAM Allow contains a high-impact service:* and Resource '*'.", "Scope actions and resources to necessary permissions.", IAM, iam02),
    Rule("S3-01", "Bucket-level public access protections", "Storage", "MEDIUM", "Policy requires all four bucket-level PublicAccessBlock flags be explicitly true.", "Declare and enable all four bucket public-access-block flags.", BUCKET, s301),
    Rule("S3-02", "Public canned S3 ACL", "Storage", "HIGH", "S3 bucket declares PublicRead or PublicReadWrite canned ACL.", "Remove public canned ACL settings and control access through explicit policies.", BUCKET, s302),
    Rule("S3-03", "Unconditional public S3 bucket policy", "Storage", "HIGH", "S3 bucket policy includes wildcard principal with sensitive Allow actions and no Condition.", "Restrict principals, actions, and policy scope; validate public access controls.", POLICY, s303),
    Rule("LOG-01", "CloudTrail logging enabled", "Logging", "HIGH", "IsLogging must be explicitly true; the property is required in CloudFormation.", "Set IsLogging: true in AWS::CloudTrail::Trail.", TRAIL, log01),
    Rule("LOG-02", "CloudTrail log file integrity validation", "Logging", "MEDIUM", "EnableLogFileValidation must be true (default false).", "Set EnableLogFileValidation: true.", TRAIL, log02),
]
RULE_VERSION = "1.0.0"
