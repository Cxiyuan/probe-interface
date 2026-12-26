"""Golden mapping tests for the executable reference mapper."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from probe_ocsf.ids import is_ulid, ulid_timestamp_ms
from probe_ocsf.mapper import (
    MappingError,
    UnknownStreamError,
    map_record,
    map_suricata_alert,
    map_zeek,
)
from probe_ocsf.validator import validate_event
from support import (
    FALLBACK_CASE,
    FLAT_FIXTURES,
    RAW_FIXTURES,
    fixture_stream,
    load_json,
)

_ID_KEYS = ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")


def test_golden_mapping_matches_checked_in_events(fixtures_dir: Path):
    for fixture, (raw_rel, event_rel) in RAW_FIXTURES.items():
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(
            fixture_stream(fixture),
            raw,
            probe_id="probe-01",
            event_id=expected["event_id"],
        )
        assert event == expected, fixture


def test_fallback_mapping_matches_checked_in_event(fixtures_dir: Path):
    stream, raw_rel, event_rel = FALLBACK_CASE
    raw = load_json(fixtures_dir / raw_rel)
    expected = load_json(fixtures_dir / event_rel)
    event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
    assert event == expected


def test_generated_event_id_uses_observed_time(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    event = map_zeek("conn", raw, probe_id="probe-01")
    assert is_ulid(event["event_id"])
    assert ulid_timestamp_ms(event["event_id"]) == event["payload"]["time"]


def test_mapper_output_validates_for_every_raw_fixture(fixtures_dir: Path, contract):
    fixtures = [
        (fixture_stream(fixture), raw_rel, event_rel)
        for fixture, (raw_rel, event_rel) in RAW_FIXTURES.items()
    ]
    fixtures.append(FALLBACK_CASE)
    for stream, raw_rel, event_rel in fixtures:
        raw = load_json(fixtures_dir / raw_rel)
        expected = load_json(fixtures_dir / event_rel)
        event = map_record(stream, raw, probe_id="probe-01", event_id=expected["event_id"])
        result = validate_event(
            event, topic=contract.topic_for(event["event_type"]), contract=contract
        )
        assert result.ok, f"{stream}: {result.as_dict()}"


def test_unregistered_stream_does_not_invent_an_event_type():
    with pytest.raises(UnknownStreamError):
        map_record("notice", {"ts": 1.0, "uid": "C0"}, probe_id="probe-01")


def test_missing_timestamp_cannot_be_wrapped(fixtures_dir: Path):
    with pytest.raises(MappingError):
        map_zeek("conn", {"uid": "C0"}, probe_id="probe-01")


def test_probe_id_is_required(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    with pytest.raises(ValueError):
        map_zeek("conn", raw, probe_id=" ")


def test_alert_flow_id_is_stringified_and_zeek_uid_is_null(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "suricata" / "alert.json")
    event = map_suricata_alert(raw, probe_id="probe-01", event_id="01J00000000000000000000005")
    assert event["flow_id"] == "123456789"
    assert event["zeek_uid"] is None
    assert event["payload"]["finding_info"]["uid"] == "suricata:123456789:1"


def test_files_keeps_full_host_sets_and_representative_fallback(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "files.json")
    event = map_zeek("files", raw, probe_id="probe-01")
    payload = event["payload"]
    assert payload["initiator_id"] == 0
    assert payload["probe"]["file"]["tx_hosts"] == ["10.0.0.1", "10.0.0.3"]
    assert payload["probe"]["file"]["rx_hosts"] == ["10.0.0.2"]
    assert payload["src_endpoint"]["ip"] == "10.0.0.1"
    assert payload["dst_endpoint"]["ip"] == "10.0.0.2"
    assert "connection_info" not in payload


def test_http_accepts_legacy_resp_body_len_field(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "http.json")
    legacy = copy.deepcopy(raw)
    legacy["resp_body_len"] = legacy.pop("response_body_len")
    event = map_zeek("http", legacy, probe_id="probe-01")
    assert event["payload"]["http_response"]["length"] == 42


def test_dns_numeric_qtype_and_rcode_are_normalized(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "dns.json")
    numeric = copy.deepcopy(raw)
    numeric.pop("qtype_name")
    numeric.pop("rcode_name")
    event = map_zeek("dns", numeric, probe_id="probe-01")
    assert event["payload"]["query"] == {"hostname": "example.test", "type": "A"}
    assert event["payload"]["rcode"] == "NOERROR"


def test_unknown_protocol_is_preserved_in_extension(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "conn.json")
    icmp = copy.deepcopy(raw)
    icmp["proto"] = "icmp"
    event = map_zeek("conn", icmp, probe_id="probe-01")
    payload = event["payload"]
    assert payload["connection_info"]["protocol_num"] is None
    assert payload["probe"]["zeek"]["proto"] == "icmp"
    assert "proto" not in payload["unmapped"]


# -- flat Zeek 9.0.2 JSON shape ------------------------------------------------


def _nest_zeek_id(record: dict) -> dict:
    """Turn the real flat ``id.*`` keys into the legacy nested ``id`` object."""
    nested = dict(record)
    id_object: dict[str, object] = {}
    for key in _ID_KEYS:
        if key in nested:
            id_object[key.split(".", 1)[1]] = nested.pop(key)
    if id_object:
        nested["id"] = id_object
    return nested


@pytest.mark.parametrize("fixture", FLAT_FIXTURES)
def test_flat_fixtures_use_the_real_zeek_json_shape(
    fixtures_dir: Path, fixture: str
):
    raw = load_json(fixtures_dir / RAW_FIXTURES[fixture][0])
    assert "id" not in raw
    for key in _ID_KEYS:
        assert key in raw


@pytest.mark.parametrize("fixture", FLAT_FIXTURES)
def test_flat_and_nested_id_shapes_map_identically(
    fixtures_dir: Path, fixture: str
):
    stream = fixture_stream(fixture)
    raw = load_json(fixtures_dir / RAW_FIXTURES[fixture][0])
    expected = load_json(fixtures_dir / RAW_FIXTURES[fixture][1])
    flat_event = map_zeek(
        stream,
        raw,
        probe_id="probe-01",
        event_id=expected["event_id"],
    )
    nested_event = map_zeek(
        stream,
        _nest_zeek_id(raw),
        probe_id="probe-01",
        event_id=expected["event_id"],
    )
    assert flat_event == nested_event == expected


# -- URL normalization --------------------------------------------------------


def _http_record(**overrides):
    record = {
        "ts": 1798202096.789,
        "uid": "C9",
        "id.orig_h": "10.0.0.1",
        "id.orig_p": 51515,
        "id.resp_h": "10.0.0.2",
        "id.resp_p": 80,
        "method": "GET",
        "host": "example.test",
        "uri": "/x",
    }
    record.update(overrides)
    return record


def _mapped_url(record):
    event = map_zeek("http", record, probe_id="probe-01")
    return event, event["payload"]["http_request"]["url"]


def test_url_normalizes_host_case_and_splits_path_query():
    _, url = _mapped_url(_http_record(host="Example.TEST", uri="/Path/To?A=1&B=2"))
    assert url == {
        "url_string": "http://example.test/Path/To?A=1&B=2",
        "scheme": "http",
        "hostname": "example.test",
        "port": None,
        "path": "/Path/To",
        "query_string": "A=1&B=2",
    }


def test_url_removes_default_ports():
    _, url = _mapped_url(_http_record(host="Example.TEST:80"))
    assert url == {
        "url_string": "http://example.test/x",
        "scheme": "http",
        "hostname": "example.test",
        "port": None,
        "path": "/x",
        "query_string": None,
    }
    _, secure = _mapped_url(_http_record(host=None, uri="HTTPS://Example.TEST:443/x"))
    assert secure == {
        "url_string": "https://example.test/x",
        "scheme": "https",
        "hostname": "example.test",
        "port": None,
        "path": "/x",
        "query_string": None,
    }
    _, custom = _mapped_url(
        _http_record(host=None, uri="https://Example.TEST:8443/x")
    )
    assert custom == {
        "url_string": "https://example.test:8443/x",
        "scheme": "https",
        "hostname": "example.test",
        "port": 8443,
        "path": "/x",
        "query_string": None,
    }


def test_url_without_a_path_uses_the_root_path():
    _, url = _mapped_url(_http_record(uri=None))
    assert url == {
        "url_string": "http://example.test/",
        "scheme": "http",
        "hostname": "example.test",
        "port": None,
        "path": "/",
        "query_string": None,
    }
    _, absolute = _mapped_url(_http_record(host=None, uri="http://Example.TEST"))
    assert absolute == {
        "url_string": "http://example.test/",
        "scheme": "http",
        "hostname": "example.test",
        "port": None,
        "path": "/",
        "query_string": None,
    }


def test_url_percent_decodes_one_layer_and_keeps_url_string_encoded():
    event, url = _mapped_url(_http_record(uri="/a%20b?x=%7E&y=a+b"))
    assert url == {
        "url_string": "http://example.test/a%20b?x=%7E&y=a+b",
        "scheme": "http",
        "hostname": "example.test",
        "port": None,
        "path": "/a b",
        "query_string": "x=~&y=a+b",
    }
    assert "unmapped" not in event["payload"]


@pytest.mark.parametrize("uri", ["/bad%zz?q=%", "/bad%FF", "/bad%4"])
def test_url_illegal_percent_encoding_stays_raw_and_auditable(uri: str):
    event, url = _mapped_url(_http_record(uri=uri))
    payload = event["payload"]
    assert payload["unmapped"]["uri"] == uri
    assert url["url_string"].startswith("http://example.test/")
    assert url["path"] == uri.split("?", 1)[0]
    result = validate_event(event, topic="probe.zeek.v1")
    assert result.ok
    assert "payload.unmapped.present" in result.codes()


def test_url_ipv6_host_keeps_brackets_in_url_string_only():
    _, url = _mapped_url(_http_record(host="[2001:DB8::1]:8080"))
    assert url == {
        "url_string": "http://[2001:db8::1]:8080/x",
        "scheme": "http",
        "hostname": "2001:db8::1",
        "port": 8080,
        "path": "/x",
        "query_string": None,
    }


def test_url_unbracketed_ipv6_host_is_treated_as_hostname():
    _, url = _mapped_url(_http_record(host="2001:DB8::1"))
    assert url == {
        "url_string": "http://[2001:db8::1]/x",
        "scheme": "http",
        "hostname": "2001:db8::1",
        "port": None,
        "path": "/x",
        "query_string": None,
    }


def test_absolute_uri_conflicting_host_header_stays_auditable():
    event, url = _mapped_url(
        _http_record(host="other.test", uri="http://example.test/x")
    )
    assert url["hostname"] == "example.test"
    assert event["payload"]["unmapped"]["host"] == "other.test"


# -- HTTP field coverage ------------------------------------------------------


def test_http_maps_auth_version_status_fuids_content_type_and_headers():
    record = _http_record(
        version="1.1",
        username="alice",
        status_code=201,
        status_msg="Created",
        content_type="application/json",
        orig_fuids=["FREQ1"],
        resp_fuids=["FRESP1"],
        headers={"X-Test": "1"},
    )
    payload = map_zeek("http", record, probe_id="probe-01")["payload"]
    assert payload["http_request"]["version"] == "1.1"
    assert payload["http_request"]["http_headers"] == [
        {"name": "X-Test", "value": "1"}
    ]
    assert payload["http_response"] == {
        "code": 201,
        "status": "Created",
        "content_type": "application/json",
    }
    assert payload["probe"]["http"] == {
        "username": "alice",
        "orig_fuids": ["FREQ1"],
        "resp_fuids": ["FRESP1"],
    }


def test_http_accepts_ocsf_shaped_http_headers_array():
    record = _http_record(
        http_headers=[{"name": "Accept", "value": "*/*"}],
    )
    payload = map_zeek("http", record, probe_id="probe-01")["payload"]
    assert payload["http_request"]["http_headers"] == [
        {"name": "Accept", "value": "*/*"}
    ]


def test_http_status_alias_is_used_when_status_msg_is_absent():
    record = _http_record(status_code=418, status="I'm a teapot")
    payload = map_zeek("http", record, probe_id="probe-01")["payload"]
    assert payload["http_response"]["status"] == "I'm a teapot"


def test_http_response_only_fields_stay_auditable_without_a_status_code():
    record = _http_record(
        status_msg="Not Found",
        content_type="text/html",
        response_body_len=42,
    )
    payload = map_zeek("http", record, probe_id="probe-01")["payload"]
    assert "http_response" not in payload
    assert payload["unmapped"]["status_msg"] == "Not Found"
    assert payload["unmapped"]["content_type"] == "text/html"
    assert payload["unmapped"]["response_body_len"] == 42


# -- TLS field coverage -------------------------------------------------------


def test_ssl_maps_tls_parameters_and_sha256_chain_fingerprints(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "ssl-flat.json")
    payload = map_zeek("ssl", raw, probe_id="probe-01")["payload"]
    assert payload["probe"]["tls"] == {
        "curve": "x25519",
        "resumed": False,
        "established": True,
        "next_protocol": "h2",
        "cert_chain_fps_sha256": raw["cert_chain_fps"],
    }
    assert "ja3_hash" not in payload["tls"]
    assert "ja3s_hash" not in payload["tls"]


def test_ssl_does_not_fabricate_ja3_hashes(fixtures_dir: Path):
    raw = load_json(fixtures_dir / "raw" / "zeek" / "ssl.json")
    raw["ja3"] = "e7d705a3286e19ea42f587b344ee6865"
    raw["ja3s"] = "f4febc55ea12b31ae17cfb7e614afda8"
    payload = map_zeek("ssl", raw, probe_id="probe-01")["payload"]
    assert "ja3_hash" not in payload["tls"]
    assert "ja3s_hash" not in payload["tls"]
    assert payload["unmapped"]["ja3"] == raw["ja3"]
    assert payload["unmapped"]["ja3s"] == raw["ja3s"]
