"""Hermetic unit tests for the single-source capability registry."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, is_dataclass

import pytest

from stigmerig.capabilities import (
    ALL_CAPABILITIES,
    COMPANION_CAPABILITIES,
    COMPACT_ROUTER_CAPABILITIES,
    CORE_CAPABILITIES,
    CapabilitySpec,
    ParamSpec,
    to_compact_descriptions,
    to_compact_router_map,
    to_guide_summary,
    to_mcp_tool_schema,
)
from stigmerig.mcp_companion import list_companion_tool_definitions
from stigmerig.mcp_tools import (
    COMPACT_TOOL_MAP,
    _COMPACT_DESCRIPTIONS,
    list_tool_definitions,
)


def test_capability_surface_counts() -> None:
    assert len(CORE_CAPABILITIES) == 36
    assert len(COMPACT_ROUTER_CAPABILITIES) == 4
    assert len(COMPANION_CAPABILITIES) == 5
    assert len(ALL_CAPABILITIES) == 45
    assert ALL_CAPABILITIES == CORE_CAPABILITIES + COMPACT_ROUTER_CAPABILITIES + COMPANION_CAPABILITIES


@pytest.mark.parametrize(
    ("surface_name", "specs"),
    [
        ("core", CORE_CAPABILITIES),
        ("compact_router", COMPACT_ROUTER_CAPABILITIES),
        ("companion", COMPANION_CAPABILITIES),
        ("all", ALL_CAPABILITIES),
    ],
)
def test_capability_names_unique(surface_name: str, specs: tuple[CapabilitySpec, ...]) -> None:
    names = [spec.name for spec in specs]
    assert len(names) == len(set(names)), f"Duplicate capability names in {surface_name}"


def test_to_mcp_tool_schema_draft_2020_12_structure() -> None:
    for spec in ALL_CAPABILITIES:
        schema = to_mcp_tool_schema(spec)
        assert schema["name"] == spec.name
        assert schema["description"] == spec.description

        input_schema = schema["inputSchema"]
        assert input_schema["type"] == "object"
        assert input_schema["additionalProperties"] is False
        assert isinstance(input_schema["properties"], dict)
        assert set(input_schema["properties"].keys()) == {p.name for p in spec.params}

        expected_required = [p.name for p in spec.params if p.required]
        if expected_required:
            assert input_schema["required"] == expected_required
        else:
            assert "required" not in input_schema

        if spec.title is not None:
            assert schema["title"] == spec.title
        else:
            assert "title" not in schema

        if spec.meta is not None:
            assert schema["_meta"] == spec.meta
        else:
            assert "_meta" not in schema


def test_to_mcp_tool_schema_optional_fields_and_meta_deepcopy() -> None:
    minimal = CapabilitySpec(
        name="sample_minimal",
        surface="mcp_core",
        group="sample",
        description="Minimal spec without required params, title, or meta.",
        params=(ParamSpec(name="opt", json_type="string"),),
    )
    minimal_schema = to_mcp_tool_schema(minimal)
    assert set(minimal_schema.keys()) == {"name", "description", "inputSchema"}
    assert "required" not in minimal_schema["inputSchema"]

    full = CapabilitySpec(
        name="sample_full",
        surface="mcp_companion",
        group="sample",
        description="Full spec with required param, title, and meta.",
        params=(
            ParamSpec(name="req", json_type="string_or_list", required=True, enum=("a", "b")),
            ParamSpec(name="items", json_type="string_list", description="List of items"),
        ),
        title="Sample Full",
        meta={"ui": {"visibility": ["app"]}},
    )
    full_schema = to_mcp_tool_schema(full)
    assert full_schema["title"] == "Sample Full"
    assert full_schema["inputSchema"]["required"] == ["req"]
    assert full_schema["inputSchema"]["properties"]["req"] == {
        "oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}],
        "enum": ["a", "b"],
    }
    assert full_schema["inputSchema"]["properties"]["items"] == {
        "type": "array",
        "items": {"type": "string"},
        "description": "List of items",
    }
    full_schema["_meta"]["ui"]["visibility"].append("mutated")
    assert full.meta == {"ui": {"visibility": ["app"]}}


def test_compact_router_map_and_descriptions_parity() -> None:
    assert to_compact_router_map() == COMPACT_TOOL_MAP
    assert to_compact_descriptions() == _COMPACT_DESCRIPTIONS


def test_to_guide_summary_for_core_capabilities() -> None:
    expected_keys = {"name", "surface", "group", "cli_verb", "required_params", "high_friction"}
    for spec in CORE_CAPABILITIES:
        summary = to_guide_summary(spec)
        assert isinstance(summary, dict)
        assert summary
        assert set(summary.keys()) == expected_keys
        assert summary["name"] == spec.name
        assert summary["surface"] == spec.surface
        assert summary["group"] == spec.group
        assert summary["cli_verb"] == " ".join(spec.cli_verb)
        assert summary["required_params"] == [p.name for p in spec.params if p.required]
        assert summary["high_friction"] is spec.high_friction


def test_mcp_tool_definitions_full_parity() -> None:
    assert [to_mcp_tool_schema(spec) for spec in CORE_CAPABILITIES] == list_tool_definitions()
    assert [to_mcp_tool_schema(spec) for spec in COMPANION_CAPABILITIES] == list_companion_tool_definitions()


def test_capability_and_param_specs_are_frozen() -> None:
    assert is_dataclass(CapabilitySpec)
    assert is_dataclass(ParamSpec)

    cap = CORE_CAPABILITIES[0]
    param = cap.params[0]

    with pytest.raises(FrozenInstanceError):
        cap.name = "mutated"  # type: ignore[misc]

    with pytest.raises(FrozenInstanceError):
        param.name = "mutated"  # type: ignore[misc]
