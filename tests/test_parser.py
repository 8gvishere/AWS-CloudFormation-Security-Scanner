import json
import pytest

from scanner.parser import MAX_BYTES, TemplateError, parse_template


def parse(text, suffix="yaml"):
    return parse_template(text.encode(), "test." + suffix)


def test_short_form_intrinsics_and_getatt():
    result = parse("Resources:\n  X:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Sub '${AWS::StackName}-data'\n      Tags: !Ref Names\n      Metadata: !GetAtt Abc.Name\n")
    props = result["Resources"]["X"]["Properties"]
    assert props["BucketName"] == {"Fn::Sub": "${AWS::StackName}-data"}
    assert props["Tags"] == {"Ref": "Names"}
    assert props["Metadata"] == {"Fn::GetAtt": ["Abc", "Name"]}


@pytest.mark.parametrize("content", [
    "Resources:\n  A: {Type: AWS::S3::Bucket}\n  A: {Type: AWS::S3::Bucket}\n",
    "Resources:\n  A: {Type: !NotARealTag stuff}\n",
    "Resources:\n  A: {Type: !!python/object/apply:os.system [echo nope]}\n",
    "Resources:\n  A:\n    Type: AWS::S3::Bucket\n    Properties: &ref [*ref]\n",
    "NotCloudFormation: true\n",
])
def test_bad_yaml_rejected(content):
    with pytest.raises(TemplateError): parse(content)


def test_duplicate_json_rejected():
    with pytest.raises(TemplateError): parse('{"Resources":{"A":{"Type":"AWS::S3::Bucket"}},"Resources":{}}', "json")


def test_oversize_and_invalid_extension():
    raw = b"x" * (MAX_BYTES+1)
    with pytest.raises(TemplateError): parse_template(raw,"template.yaml")
    with pytest.raises(TemplateError): parse_template(b"x","template.txt")


def test_json_success():
    data = {"Resources":{"Bucket":{"Type":"AWS::S3::Bucket"}}}
    assert parse(json.dumps(data),"json")["Resources"]["Bucket"]["Type"] == "AWS::S3::Bucket"


def test_unquoted_template_version_is_string():
    doc = parse("AWSTemplateFormatVersion: 2010-09-09\nResources:\n  X: {Type: AWS::S3::Bucket}\n")
    assert doc["AWSTemplateFormatVersion"] == "2010-09-09"


def test_nonstandard_json_constants_rejected():
    for constant in ("NaN", "Infinity", "-Infinity"):
        raw = ('{"Resources":{"A":{"Type":"AWS::S3::Bucket", "Metadata":' + constant + '}}}').encode()
        with pytest.raises(TemplateError):
            parse_template(raw, "example.json")
