"""Schema self-checks and golden event fixtures."""

from __future__ import annotations

from pathlib import Path

from jsonschema import Draft202012Validator

from probe_ocsf.ids import is_ulid
from probe_ocsf.validator import validate_event
from support import load_json

CORE_PINS = {
    "zeek.conn",
    "zeek.dns",
    "zeek.http",
    "zeek.ssl",
    "zeek.files",
    "suricata.alert",
}


def _event_type_conditionals(schema):
    conditionals = []
    for entry in schema["allOf"]:
        event_type = (
            entry.get("if", {})
            .get("properties", {})
            .get("event_type", {})
            .get("const")
        )
        if event_type is None:
            continue
        conditionals.append((event_type, entry))
    return conditionals


def test_schema_is_valid_draft_2020_12(contract):
    Draft202012Validator.check_schema(contract.schema)


def test_schema_event_version_matches_contract(contract):
    assert (
        contract.schema["properties"]["event_version"]["const"]
        == contract.event_version
    )


def test_every_event_type_has_a_payload_conditional(contract):
    event_types = {item for item, _ in _event_type_conditionals(contract.schema)}
    assert event_types == CORE_PINS


def test_schema_constants_match_contract_pins(contract):
    for event_type, entry in _event_type_conditionals(contract.schema):
        pin = contract.pin(event_type)
        assert entry["then"]["properties"]["source"]["const"] == pin.source
        one_of = entry["then"]["properties"]["payload"]["oneOf"]
        references = [item["$ref"] for item in one_of if "$ref" in item]
        assert len(references) == 1
        definition = contract.schema["$defs"][references[0].rsplit("/", 1)[-1]]
        constants = {}
        for part in definition["allOf"]:
            for key, value in part.get("properties", {}).items():
                if isinstance(value, dict) and "const" in value:
                    constants[key] = value["const"]
        assert constants["class_uid"] == pin.class_uid
        assert constants["class_name"] == pin.class_name
        assert constants["category_uid"] == pin.category_uid
        assert constants["category_name"] == pin.category_name
        assert constants["type_uid"] == pin.type_uid
        assert constants["activity_id"] == pin.activity_id


def test_golden_event_fixtures_are_valid(fixtures_dir: Path, contract):
    covered = set()
    for path in sorted((fixtures_dir / "events").glob("*.json")):
        event = load_json(path)
        result = validate_event(
            event, topic=contract.topic_for(event["event_type"]), contract=contract
        )
        assert result.ok, f"{path.name}: {result.as_dict()}"
        assert is_ulid(event["event_id"]), path.name
        assert event["event_version"] == contract.event_version, path.name
        covered.add(event["event_type"])
        if path.name != "fallback-raw.json":
            assert event["payload"] is not None, path.name
            assert event["raw"] is None, path.name
    assert CORE_PINS <= covered


def test_six_core_examples_and_fallback_are_present(fixtures_dir: Path):
    names = {path.name for path in (fixtures_dir / "events").glob("*.json")}
    assert {
        "conn.json",
        "dns.json",
        "http.json",
        "ssl.json",
        "files.json",
        "alert.json",
        "fallback-raw.json",
    } <= names


def test_unknown_attributes_and_namespaces_are_audited(fixtures_dir: Path, contract):
    event = load_json(fixtures_dir / "events" / "unknown-attributes.json")
    result = validate_event(event, topic="probe.zeek.v1", contract=contract)
    assert result.ok
    assert "extra_note" in result.unknown_payload_attributes
    assert "custom" in result.unregistered_namespaces
    assert {
        "payload.unknown_attribute",
        "probe.unregistered_namespace",
        "payload.unmapped.present",
    } <= result.codes()


def test_raw_fallback_fixture_is_valid_and_flagged(fixtures_dir: Path, contract):
    event = load_json(fixtures_dir / "events" / "fallback-raw.json")
    result = validate_event(event, topic="probe.zeek.v1", contract=contract)
    assert result.ok
    assert result.raw_fallback
    assert event["payload"] is None
    assert isinstance(event["raw"], dict) and event["raw"]
