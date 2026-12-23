"""Generate reproducible, manually-labelled rule scenarios.

Each of the 12 rules has 3 literal FAIL, 2 literal PASS, and 1 dynamic REVIEW case.
These are transparent *constructed* fixtures, not independent external ground truth.
"""
import json
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIX = ROOT / "fixtures"
FIX.mkdir(exist_ok=True)
REF = {"Ref": "InputValue"}
FNI = {"Fn::If": ["ConditionA", True, False]}


def resource(kind, properties, **extra):
    return {"Type": kind, "Properties": properties, **extra}


def sg(rule):
    return resource("AWS::EC2::SecurityGroup", {"GroupDescription": "fixture", "SecurityGroupIngress": [rule]})


def ingress(proto, start=None, end=None, **other):
    x = {"IpProtocol": proto, **other}
    if start is not None: x["FromPort"] = start
    if end is not None: x["ToPort"] = end
    return x


def managed(action, res="*", role=False):
    document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": res}]}
    if role:
        return resource("AWS::IAM::Role", {"AssumeRolePolicyDocument": {"Statement": []},
                                            "Policies": [{"PolicyName": "demo", "PolicyDocument": document}]})
    return resource("AWS::IAM::ManagedPolicy", {"PolicyDocument": document})


def bucket(pab=None, acl=None):
    props = {}
    if pab is not None: props["PublicAccessBlockConfiguration"] = pab
    if acl is not None: props["AccessControl"] = acl
    return resource("AWS::S3::Bucket", props)


GOOD_PAB = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


def bp(principal="*", action="s3:GetObject", cond=None):
    statement = {"Effect": "Allow", "Principal": principal, "Action": action,
                 "Resource": "arn:aws:s3:::demo/*"}
    if cond is not None: statement["Condition"] = cond
    return resource("AWS::S3::BucketPolicy", {"Bucket": "example",
             "PolicyDocument": {"Version": "2012-10-17", "Statement": [statement]}})


def trail(is_logging=True, validation=True):
    props = {"S3BucketName": "example-logs", "IsLogging": is_logging}
    if validation is not None: props["EnableLogFileValidation"] = validation
    return resource("AWS::CloudTrail::Trail", props)


CASES = {
"NET-01": [
    sg(ingress("tcp",22,22,CidrIp="0.0.0.0/0")), sg(ingress("tcp",20,24,CidrIp="0.0.0.0/0")),
    sg(ingress("-1",CidrIp="0.0.0.0/0")), sg(ingress("tcp",22,22,CidrIp="10.1.0.0/16")),
    sg(ingress("tcp",443,443,CidrIp="0.0.0.0/0")), sg(ingress("tcp",22,22,CidrIp=REF)),
],
"NET-02": [
    sg(ingress("tcp",22,22,CidrIpv6="::/0")), sg(ingress("tcp",20,24,CidrIpv6="::/0")),
    sg(ingress("-1",CidrIpv6="::/0")), sg(ingress("tcp",22,22,CidrIpv6="2001:db8::/64")),
    sg(ingress("tcp",443,443,CidrIpv6="::/0")), sg(ingress("tcp",22,22,CidrIpv6=REF)),
],
"NET-03": [
    sg(ingress("tcp",3389,3389,CidrIp="0.0.0.0/0")), sg(ingress("tcp",3389,3389,CidrIpv6="::/0")),
    sg(ingress("-1",CidrIp="0.0.0.0/0")), sg(ingress("tcp",3389,3389,CidrIp="10.0.0.0/8")),
    sg(ingress("tcp",443,443,CidrIp="0.0.0.0/0")), sg(ingress("tcp",REF,3389,CidrIp="0.0.0.0/0")),
],
"NET-04": [
    sg(ingress("-1",CidrIp="0.0.0.0/0")), sg(ingress("-1",CidrIpv6="::/0")),
    sg(ingress(-1,CidrIp="0.0.0.0/0")), sg(ingress("tcp",22,22,CidrIp="0.0.0.0/0")),
    sg(ingress("-1",CidrIp="10.0.0.0/8")), sg(ingress(REF,CidrIp="0.0.0.0/0")),
],
"NET-05": [
    resource("AWS::EC2::SecurityGroupIngress",ingress("tcp",22,22,CidrIp="0.0.0.0/0")),
    resource("AWS::EC2::SecurityGroupIngress",ingress("tcp",20,24,CidrIp="0.0.0.0/0")),
    resource("AWS::EC2::SecurityGroupIngress",ingress("-1",CidrIp="0.0.0.0/0")),
    resource("AWS::EC2::SecurityGroupIngress",ingress("tcp",22,22,CidrIp="10.0.0.0/8")),
    resource("AWS::EC2::SecurityGroupIngress",ingress("tcp",443,443,CidrIp="0.0.0.0/0")),
    resource("AWS::EC2::SecurityGroupIngress",ingress("tcp",22,22,CidrIp=REF)),
],
"IAM-01": [
    managed("*"), managed(["*", "s3:GetObject"]), managed("*", role=True),
    managed("s3:GetObject"), managed("*", "arn:aws:s3:::limited/*"), managed(REF),
],
"IAM-02": [
    managed("iam:*"), managed("s3:*"), managed(["kms:*", "kms:Decrypt"]),
    managed("s3:GetObject"), managed("s3:*", "arn:aws:s3:::limited/*"), managed(REF),
],
"S3-01": [
    bucket(), bucket({"BlockPublicAcls":True}), bucket({**GOOD_PAB,"RestrictPublicBuckets":False}),
    bucket(GOOD_PAB), bucket({**GOOD_PAB}), bucket({**GOOD_PAB,"RestrictPublicBuckets":REF}),
],
"S3-02": [
    bucket(GOOD_PAB,"PublicRead"), bucket(GOOD_PAB,"PublicReadWrite"), bucket(GOOD_PAB,"public-read"),
    bucket(GOOD_PAB), bucket(GOOD_PAB,"Private"), bucket(GOOD_PAB,REF),
],
"S3-03": [
    bp(), bp({"AWS":"*"},"s3:PutObject"), bp("*","s3:*"),
    bp("arn:aws:iam::123456789012:root"), bp("*", "s3:GetObject",{"StringEquals":{"aws:PrincipalOrgID":"o-example"}}), bp(REF),
],
"LOG-01": [
    trail(False), trail(False,False), trail(False,None), trail(True), trail(True,False), trail(REF),
],
"LOG-02": [
    trail(True,False), trail(True,None), trail(False,None), trail(True,True), trail(False,True), trail(True,REF),
],
}


def main():
    manifest = []
    labels = ["FAIL"] * 3 + ["PASS"] * 2 + ["REVIEW"]
    for rule_id, resources in CASES.items():
        assert len(resources) == 6
        for idx, (res, expected) in enumerate(zip(resources, labels), 1):
            # Include a parameter definition for all dynamic !Ref tests.
            template = {"AWSTemplateFormatVersion":"2010-09-09",
                        "Description": "Constructed rule fixture; not for AWS deployment",
                        "Parameters": {"InputValue": {"Type": "String"}},
                        "Resources": {"Subject": deepcopy(res)}}
            filename = f"{rule_id.lower()}_{idx:02d}.json"
            (FIX / filename).write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
            manifest.append({"file":filename,"rule_id":rule_id,"resource_id":"Subject","expected":expected,
                             "note":"Hand-labelled expected result for the named rule; other applicable rules may also report."})
    (ROOT / "manifest.json").write_text(json.dumps({"description": "72 constructed rule-focused fixtures (3 FAIL, 2 PASS, 1 REVIEW each)",
                                           "label_method": "Rule-predicate-designed fixtures, not an independent real-world dataset",
                                           "cases":manifest}, indent=2)+"\n",encoding="utf-8")
    print(f"Generated {len(manifest)} labelled fixtures.")


if __name__ == "__main__": main()
