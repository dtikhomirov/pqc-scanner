from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files
from typing import Any, Literal, TypedDict, cast

Coverage = Literal[
    "Active",
    "Active presentation evidence",
    "Active advertisement",
    "Offline analysis",
    "Not yet implemented",
]


class ProtocolGuidance(TypedDict):
    id: str
    name: str
    coverage: Coverage
    readiness: str
    capability: str
    what_it_means: str
    actions: list[str]


class Overview(TypedDict):
    title: str
    description: str
    readiness_note: str
    score_note: str


class GuidanceContent(TypedDict):
    schema_version: int
    overview: Overview
    protocols: list[ProtocolGuidance]
    findings: dict[str, FindingText]


class FindingText(TypedDict):
    title: str
    comment: str


@lru_cache(maxsize=1)
def load_protocol_guidance() -> GuidanceContent:
    resource = files("pqc_scanner").joinpath("data/protocol_guidance.json")
    with resource.open(encoding="utf-8") as stream:
        value: Any = json.load(stream)
    if value.get("schema_version") != 2:
        raise ValueError("unsupported protocol guidance schema")
    return cast(GuidanceContent, value)
