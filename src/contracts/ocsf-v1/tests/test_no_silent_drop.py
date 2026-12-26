"""Every source field is mapped or explicitly preserved; nothing vanishes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from probe_ocsf.mapper import map_record, map_zeek
from probe_ocsf.validator import validate_event
from support import (
    EXPECTED_MAPPED,
    EXPECTED_OUTPUT,
    EXPECTED_UNMAPPED,
    FALLBACK_CASE,
    MISSING,
    RAW_FIXTURES,
    fixture_stream,
    flatten,
    is_absent,
    load_json,
    resolve_path,
)


def _leaf_value(document: Any, path: str) -> Any:
    current = document
    for part in path.split("."):
        current = current[part]
    return current


def test_mapping_partitions_every_source_leaf(fixtures_dir: Path):
    for fixture, (raw_rel, event_rel) in RAW_FIXTURES.items():
        stream = fixture_stream(fixture)
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        leaves = {path for path, _ in flatten(raw)}
        unmapped = set((event["payload"] or {}).get("unmapped", {}))
        mapped = leaves - unmapped
        assert unmapped == EXPECTED_UNMAPPED[fixture], fixture
        assert mapped == EXPECTED_MAPPED[fixture], fixture
        assert event["raw"] is None


def test_every_present_source_leaf_reaches_an_output_path(fixtures_dir: Path):
    """Consumed is not enough: a mapped leaf must be visible in the output."""
    for fixture, (raw_rel, event_rel) in RAW_FIXTURES.items():
        stream = fixture_stream(fixture)
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        unmapped = (event["payload"] or {}).get("unmapped", {})
        assert set(EXPECTED_OUTPUT[fixture]) <= EXPECTED_MAPPED[fixture], fixture
        for path, value in flatten(raw):
            if is_absent(value) or path in unmapped:
                continue
            assert path in EXPECTED_OUTPUT[fixture], (
                f"{fixture}:{path} is consumed but has no declared output path"
            )
            for target in EXPECTED_OUTPUT[fixture][path]:
                assert resolve_path(event, target) is not MISSING, (
                    f"{fixture}:{path} is not visible at {target}"
                )


def test_unmapped_values_are_verbatim(fixtures_dir: Path):
    for fixture, (raw_rel, event_rel) in RAW_FIXTURES.items():
        stream = fixture_stream(fixture)
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        unmapped = (event["payload"] or {}).get("unmapped", {})
        for path, value in unmapped.items():
            assert value == _leaf_value(raw, path), f"{fixture}:{path}"


def test_mapped_envelope_fields_are_not_duplicated_in_payload(fixtures_dir: Path):
    for fixture, (raw_rel, event_rel) in RAW_FIXTURES.items():
        stream = fixture_stream(fixture)
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        payload = event["payload"]
        for key in ("community_id", "zeek_uid", "flow_id", "event_id", "probe_id"):
            assert key not in payload, f"{fixture}:{key}"
        connection_info = payload.get("connection_info", {})
        assert "community_id" not in connection_info
        assert "community_uid" not in connection_info
        unmapped = payload.get("unmapped", {})
        assert "uid" not in unmapped
        assert "community_id" not in unmapped
        assert "ts" not in unmapped
        assert "timestamp" not in unmapped


def test_wrong_typed_known_fields_stay_in_unmapped(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    raw["orig_bytes"] = "not-an-integer"
    raw["duration"] = -1
    event = map_record("conn", raw, probe_id="probe-01")
    payload = event["payload"]
    assert payload["unmapped"]["orig_bytes"] == "not-an-integer"
    assert payload["unmapped"]["duration"] == -1
    assert payload["traffic"]["bytes"] is None
    assert "orig_bytes" not in payload["probe"]["zeek"]
    assert "duration" not in payload["probe"]["zeek"]


def test_raw_fallback_preserves_the_whole_record(fixtures_dir: Path):
    stream, raw_rel, event_rel = FALLBACK_CASE
    raw = load_json(fixtures_dir / raw_rel)
    expected = load_json(fixtures_dir / event_rel)
    event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
    assert event["payload"] is None
    assert event["raw"] == raw
    assert event["flow_id"] is None
    assert event["community_id"] == raw["community_id"]
    assert event["zeek_uid"] == raw["uid"]


def test_http_body_length_stays_traceable_without_status_code(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "http.json")
    del raw["status_code"]
    event = map_zeek("http", raw, probe_id="probe-01")
    payload = event["payload"]
    assert "http_response" not in payload
    assert payload["unmapped"]["response_body_len"] == 42
    assert payload["unmapped"]["status_msg"] == "OK"
    assert payload["unmapped"]["content_type"] == "text/plain"
    result = validate_event(event, topic="probe.zeek.v1")
    assert result.ok
    assert "payload.unmapped.present" in result.codes()


def test_http_body_length_stays_traceable_with_out_of_range_status(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "http.json")
    raw["status_code"] = 700
    event = map_zeek("http", raw, probe_id="probe-01")
    payload = event["payload"]
    assert "http_response" not in payload
    assert payload["unmapped"]["status_code"] == 700
    assert payload["unmapped"]["response_body_len"] == 42


def test_http_duplicate_body_length_alias_stays_traceable(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "http.json")
    raw["resp_body_len"] = 99
    event = map_zeek("http", raw, probe_id="probe-01")
    payload = event["payload"]
    assert payload["http_response"]["length"] == 42
    assert payload["unmapped"]["resp_body_len"] == 99


@pytest.mark.parametrize("mime_types", [[], [""], ["-"], [None]])
def test_http_unusable_mime_types_are_preserved(fixtures_dir: Path, mime_types):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "http.json")
    raw["resp_mime_types"] = mime_types
    event = map_zeek("http", raw, probe_id="probe-01")
    payload = event["payload"]
    assert "response_mime_type" not in payload.get("probe", {}).get("http", {})
    assert payload["unmapped"]["resp_mime_types"] == mime_types


@pytest.mark.parametrize("ttls", [[300, 600], ["abc"], [-1], "300"])
def test_dns_unusable_ttls_stay_verbatim(fixtures_dir: Path, ttls):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "dns.json")
    raw["TTLs"] = ttls
    event = map_zeek("dns", raw, probe_id="probe-01")
    payload = event["payload"]
    assert payload["unmapped"]["TTLs"] == ttls
    assert "ttl" not in payload["answers"][0]


def test_non_string_envelope_values_stay_in_unmapped(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    raw["community_id"] = 123
    event = map_zeek("conn", raw, probe_id="probe-01")
    assert event["community_id"] is None
    assert event["payload"]["unmapped"]["community_id"] == 123
