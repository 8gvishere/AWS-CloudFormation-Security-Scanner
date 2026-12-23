"""Bounded, non-executing parsing for CloudFormation JSON and a YAML subset.

Known short-form intrinsic tags are normalized to their long-form mapping equivalents.
This module deliberately never evaluates intrinsics, macros, nested stacks or conditions.
"""
import json
from pathlib import Path
from typing import Any

import yaml

MAX_BYTES = 1_048_576
MAX_DEPTH = 48
MAX_NODES = 50_000
ALLOWED_SUFFIXES = {".yaml", ".yml", ".json"}
INTRINSICS = {
    "Ref": "Ref", "Sub": "Fn::Sub", "GetAtt": "Fn::GetAtt",
    "Join": "Fn::Join", "Split": "Fn::Split", "Select": "Fn::Select",
    "If": "Fn::If", "Equals": "Fn::Equals", "And": "Fn::And", "Or": "Fn::Or",
    "Not": "Fn::Not", "FindInMap": "Fn::FindInMap", "ImportValue": "Fn::ImportValue",
    "GetAZs": "Fn::GetAZs", "Base64": "Fn::Base64", "Cidr": "Fn::Cidr",
    "Condition": "Condition", "Transform": "Fn::Transform",
    "Length": "Fn::Length", "ToJsonString": "Fn::ToJsonString",
}


class TemplateError(ValueError):
    """Invalid, unsafe, oversized or unsupported template input."""


class CloudFormationLoader(yaml.SafeLoader):
    """SafeLoader with narrowly registered CloudFormation tags and duplicate checks."""

    # CloudFormation commonly uses AWSTemplateFormatVersion: 2010-09-09.
    # Treat date-looking YAML scalars as strings rather than Python dates.
    yaml_implicit_resolvers = {
        initial: [(tag, pattern) for tag, pattern in matches
                  if tag != "tag:yaml.org,2002:timestamp"]
        for initial, matches in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            raise TemplateError("Expected a YAML mapping.")
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise TemplateError("CloudFormation mapping keys must be strings.")
            if key in result:
                raise TemplateError(f"Duplicate YAML key: {key!r}")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def make_constructor(long_name):
    def construct(loader, node):
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
            if long_name == "Fn::GetAtt" and "." in value:
                value = value.split(".", 1)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        elif isinstance(node, yaml.MappingNode):
            value = loader.construct_mapping(node, deep=True)
        else:
            raise TemplateError("Unsupported intrinsic function data.")
        return {long_name: value}
    return construct


for short, full in INTRINSICS.items():
    CloudFormationLoader.add_constructor("!" + short, make_constructor(full))


def reject_nonstandard_json_constant(value: str):
    """Python's JSON decoder accepts NaN/Infinity by default; CloudFormation JSON must not."""
    raise TemplateError(f"Invalid JSON constant: {value}")


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise TemplateError(f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def validate_tree(node: Any, depth=0, counter=None, ancestors=None) -> None:
    """Limit graph size/depth and reject recursive YAML aliases and strange key types."""
    if counter is None:
        counter = [0]
    if ancestors is None:
        ancestors = set()
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise TemplateError("Template has too many nodes.")
    if depth > MAX_DEPTH:
        raise TemplateError("Template nesting exceeds the supported maximum.")
    if isinstance(node, (dict, list)):
        identity = id(node)
        if identity in ancestors:
            raise TemplateError("Recursive YAML aliases are unsupported.")
        ancestors.add(identity)
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str):
                    raise TemplateError("All CloudFormation mapping keys must be strings.")
                validate_tree(value, depth + 1, counter, ancestors)
        else:
            for child in node:
                validate_tree(child, depth + 1, counter, ancestors)
        ancestors.remove(identity)
    elif not isinstance(node, (str, int, float, bool, type(None))):
        raise TemplateError("Unsupported YAML value type.")


def parse_template(raw: bytes, filename: str) -> dict:
    """Parse a single document into a normalized dictionary. No AWS calls are made."""
    if Path(filename).suffix.lower() not in ALLOWED_SUFFIXES:
        raise TemplateError("Only .yaml, .yml and .json files are supported.")
    if not raw:
        raise TemplateError("Uploaded file is empty.")
    if len(raw) > MAX_BYTES:
        raise TemplateError("Template exceeds the 1 MiB limit.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise TemplateError("Expected a UTF-8 encoded template.") from exc
    try:
        if filename.lower().endswith(".json"):
            data = json.loads(text, object_pairs_hook=reject_duplicates,
                              parse_constant=reject_nonstandard_json_constant)
        else:
            data = yaml.load(text, Loader=CloudFormationLoader)
    except (yaml.YAMLError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise TemplateError(f"Unable to parse template: {exc}") from exc
    validate_tree(data)
    if not isinstance(data, dict):
        raise TemplateError("CloudFormation template root must be a mapping.")
    resources = data.get("Resources")
    if not isinstance(resources, dict) or not resources:
        raise TemplateError("Template must declare a non-empty Resources mapping.")
    for logical_id, resource in resources.items():
        if not isinstance(logical_id, str) or not isinstance(resource, dict):
            raise TemplateError("Each resource must have a logical ID and a mapping value.")
        if not isinstance(resource.get("Type"), str):
            raise TemplateError(f"Resource {logical_id!r} has no literal Type.")
        if "Properties" in resource and not isinstance(resource["Properties"], dict):
            # Intrinsic entire Properties is not evaluated in this subset.
            raise TemplateError(f"Resource {logical_id!r} Properties must be a mapping.")
    return data


def load_path(path: str | Path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise TemplateError(f"File not found: {path}")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    return parse_template(data, path.name)


def is_dynamic(node: Any) -> bool:
    """Return whether a value contains unresolved CloudFormation expressions."""
    if isinstance(node, dict):
        if any(k == "Ref" or k == "Condition" or k.startswith("Fn::") for k in node):
            return True
        return any(is_dynamic(value) for value in node.values())
    if isinstance(node, list):
        return any(is_dynamic(value) for value in node)
    return False
