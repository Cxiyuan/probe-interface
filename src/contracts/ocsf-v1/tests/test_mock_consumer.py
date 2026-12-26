"""Mock consumer tests for both contract topics (no real Kafka)."""

from __future__ import annotations

from pathlib import Path

import pytest

from probe_ocsf.mock_consumer import (
    MockBroker,
    MockConsumer,
    consume_topic_dir,
    load_ndjson,
    reports_ok,
)
from support import load_json

ZEEK_TOPIC = "probe.zeek.v1"
ALERT_TOPIC = "probe.suricata.alert.v1"


def test_consume_both_topics(fixtures_dir: Path, contract):
    reports = consume_topic_dir(fixtures_dir / "topics", contract=contract)
    assert [report.topic for report in reports] == [ZEEK_TOPIC, ALERT_TOPIC]
    assert reports_ok(reports)
    zeek, alert = reports

    assert zeek.produced == 11
    assert zeek.consumed == 11
    assert zeek.errors == 0
    assert zeek.warnings == 11
    assert zeek.raw_fallback == 1
    assert zeek.event_types == {
        "zeek.conn": 4,
        "zeek.dns": 2,
        "zeek.http": 2,
        "zeek.ssl": 2,
        "zeek.files": 1,
    }

    assert alert.produced == 1
    assert alert.consumed == 1
    assert alert.errors == 0
    assert alert.warnings == 1
    assert alert.event_types == {"suricata.alert": 1}


def test_topic_streams_match_event_fixtures(fixtures_dir: Path, contract):
    events = {
        load_json(path)["event_id"]: load_json(path)
        for path in (fixtures_dir / "events").glob("*.json")
    }
    seen: set[str] = set()
    for topic in contract.data["topics"]:
        for event in load_ndjson(fixtures_dir / "topics" / f"{topic}.ndjson"):
            event_id = event["event_id"]
            assert event_id in events
            assert event == events[event_id]
            assert contract.topic_accepts(topic, event["event_type"])
            seen.add(event_id)
    assert seen == set(events)


def test_wrong_topic_is_rejected(fixtures_dir: Path, contract):
    broker = MockBroker()
    consumer = MockConsumer(broker, contract=contract)
    alert = load_json(fixtures_dir / "events" / "alert.json")
    broker.publish(ZEEK_TOPIC, alert, contract)
    report = consumer.consume(ZEEK_TOPIC)
    assert not report.ok
    assert any(
        finding["code"] == "topic.event_type.mismatch" for finding in report.findings
    )


def test_duplicate_event_id_is_deduplicated_with_warning(fixtures_dir: Path, contract):
    broker = MockBroker()
    consumer = MockConsumer(broker, contract=contract)
    conn = load_json(fixtures_dir / "events" / "conn.json")
    broker.publish(ZEEK_TOPIC, conn, contract)
    broker.publish(ZEEK_TOPIC, conn, contract)
    report = consumer.consume(ZEEK_TOPIC)
    assert report.ok
    assert report.consumed == 2
    assert report.duplicates == 1
    assert any(
        finding["code"] == "event.duplicate_id" for finding in report.findings
    )


def test_partitioning_groups_same_community_id(fixtures_dir: Path, contract):
    broker = MockBroker()
    conn = load_json(fixtures_dir / "events" / "conn.json")
    alert = load_json(fixtures_dir / "events" / "alert.json")
    first = broker.publish(ZEEK_TOPIC, conn, contract)
    second = broker.publish(ALERT_TOPIC, alert, contract)
    assert first[0] == second[0]
    assert contract.partition_key(conn) == "1:abcdef"
    assert contract.partition_key(alert) == "1:abcdef"


def test_missing_topic_fixture_is_an_error(tmp_path: Path, contract):
    with pytest.raises(FileNotFoundError):
        consume_topic_dir(tmp_path, contract=contract)
