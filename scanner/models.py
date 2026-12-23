"""Stable result contracts for the CLI, web API and evaluation suite."""
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Callable


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    REVIEW = "REVIEW"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass(frozen=True)
class Check:
    status: Status
    path: str
    evidence: Any
    message: str


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    description: str
    remediation: str
    resource_types: tuple[str, ...]
    check: Callable[[dict], Check]

    def metadata(self) -> dict:
        return {key: getattr(self, key) for key in (
            "id", "title", "category", "severity", "description", "remediation"
        )} | {"resource_types": list(self.resource_types)}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str
    status: Status
    resource_id: str
    resource_type: str
    path: str
    evidence: Any
    message: str
    recommendation: str
    confidence: str

    def to_dict(self) -> dict:
        return asdict(self) | {"status": self.status.value}
