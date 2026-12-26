"""The pinned values are the contract; any change needs a contract version."""

from __future__ import annotations

from pathlib import Path

EXPECTED_PINS = {
    "zeek.conn": (4001, "Network Activity", 4, "Network Activity", 400100),
    "zeek.dns": (4003, "DNS Activity", 4, "Network Activity", 400300),
    "zeek.http": (4002, "HTTP Activity", 4, "Network Activity", 400200),
    "zeek.ssl": (4001, "Network Activity", 4, "Network Activity", 400100),
    "zeek.files": (4001, "Network Activity", 4, "Network Activity", 400100),
    "suricata.alert": (2004, "Detection Finding", 2, "Findings", 200400),
}


def test_versions(contract):
    assert contract.contract_version == "1.1.0"
    assert contract.event_version == "1.1.0"
    assert contract.ocsf_version == "1.10.0"


def test_event_type_pins(contract):
    assert set(contract.pins) == set(EXPECTED_PINS)
    for event_type, expected in EXPECTED_PINS.items():
        pin = contract.pin(event_type)
        actual = (
            pin.class_uid,
            pin.class_name,
            pin.category_uid,
            pin.category_name,
            pin.type_uid,
        )
        assert actual == expected
        assert pin.activity_id == 0
        assert pin.type_uid == pin.class_uid * 100 + pin.activity_id
        assert pin.source in {"zeek", "suricata"}
    for event_type in EXPECTED_PINS:
        if event_type == "suricata.alert":
            continue
        assert contract.pin(event_type).severity_id == 0
    assert contract.pin("suricata.alert").severity_id is None


def test_topic_mapping(contract):
    for event_type in ("zeek.conn", "zeek.dns", "zeek.http", "zeek.ssl", "zeek.files"):
        assert contract.pin(event_type).source == "zeek"
        assert contract.topic_for(event_type) == "probe.zeek.v1"
    assert contract.pin("suricata.alert").source == "suricata"
    assert contract.topic_for("suricata.alert") == "probe.suricata.alert.v1"
    assert contract.topic_accepts("probe.zeek.v1", "zeek.conn")
    assert not contract.topic_accepts("probe.zeek.v1", "suricata.alert")
    assert not contract.topic_accepts("probe.suricata.alert.v1", "zeek.conn")


def test_metadata_is_a_fresh_probe_owned_object(contract):
    metadata = contract.metadata()
    assert metadata == {
        "version": "1.10.0",
        "product": {"name": "probe", "vendor_name": "probe"},
        "profiles": [],
    }
    metadata["profiles"].append("security_control")
    assert contract.metadata()["profiles"] == []


def test_extension_namespaces_keep_oracle_and_es_reserved(contract):
    namespaces = contract.extension_namespaces()
    for domain in ("probe.zeek", "probe.http", "probe.tls", "probe.file", "probe.suricata"):
        assert namespaces[domain]["status"] == "active"
    for domain in ("probe.oracle", "probe.es"):
        assert namespaces[domain]["status"] == "reserved"
    assert contract.namespace_status("oracle") == "reserved"
    assert contract.namespace_status("custom") is None


def test_partition_key_priority(contract):
    with_community = {
        "probe_id": "probe-01",
        "event_id": "01J00000000000000000000000",
        "community_id": "1:abcdef",
    }
    assert contract.partition_key(with_community) == "1:abcdef"
    without_community = {
        "probe_id": "probe-01",
        "event_id": "01J00000000000000000000000",
        "community_id": None,
    }
    assert contract.partition_key(without_community) == "probe-01:01J00000000000000000000000"
    assert contract.partition_key({"community_id": None, "probe_id": None, "event_id": None}) == ""


def test_design_document_is_still_the_frozen_reference(base_dir: Path):
    design = (base_dir / "DESIGN.md").read_text(encoding="utf-8")
    for anchor in (
        "1.10.0",
        "probe.zeek.v1",
        "probe.suricata.alert.v1",
        "contract_version",
        "probe.oracle.*",
        "probe.es.*",
    ):
        assert anchor in design
