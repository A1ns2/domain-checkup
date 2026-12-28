"""The shapes of data that the checks produce."""

from dataclasses import dataclass, field
from enum import StrEnum


class Status(StrEnum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    UNKNOWN = "unknown"  # could not be checked, so it does not count in the score


@dataclass(frozen=True)
class Finding:
    """The result of one check."""

    key: str
    area: str
    title: str
    status: Status
    detail: str
    fix: str = ""
    points: int = 0
    max_points: int = 0


@dataclass(frozen=True)
class Report:
    domain: str
    findings: list[Finding]
    score: int | None
    points_checked: int
    fixes: list[Finding] = field(default_factory=list)

    @property
    def areas(self) -> dict[str, list[Finding]]:
        """The findings per area, in the order in which they were added."""
        areas: dict[str, list[Finding]] = {}
        for finding in self.findings:
            areas.setdefault(finding.area, []).append(finding)
        return areas
