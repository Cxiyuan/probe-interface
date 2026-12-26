"""Load the pinned probe OCSF v1 contract.

The JSON files under ``src/contracts/ocsf-v1`` are the single source of truth:
``contract.json`` for pins/topics/extension registry and
``schema/event.schema.json`` for the executable JSON Schema.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

CONTRACT_DIR = Path(__file__).resolve().parents[2]
CONTRACT_VERSION = "1.1.0"
OCSF_VERSION = "1.10.0"
EVENT_VERSION = "1.1.0"

ZEEK_TOPIC = "probe.zeek.v1"
SURICATA_TOPIC = "probe.suricata.alert.v1"
TOPICS = (ZEEK_TOPIC, SURICATA_TOPIC)


@dataclass(frozen=True)
class EventTypePin:
    """Pinned OCSF identity for one probe ``event_type``."""

    event_type: str
    source: str
    stream: str
    class_uid: int
    class_name: str
    category_uid: int
    category_name: str
    type_uid: int
    activity_id: int
    severity_id: int | None


class Contract:
    """Read-only view over the tracked contract artifacts."""

    def __init__(self, contract_dir: Path | str = CONTRACT_DIR) -> None:
        self.dir = Path(contract_dir)
        self.data: dict[str, Any] = json.loads(
            (self.dir / "contract.json").read_text(encoding="utf-8")
        )
        self.schema: dict[str, Any] = json.loads(
            (self.dir / "schema" / "event.schema.json").read_text(encoding="utf-8")
        )
        self.pins: dict[str, EventTypePin] = {
            name: EventTypePin(event_type=name, **values)
            for name, values in self.data["event_types"].items()
        }
        self._stream_to_event_type = {
            pin.stream: pin.event_type for pin in self.pins.values()
        }
        self._event_type_to_topics = {
            topic: frozenset(values["event_types"])
            for topic, values in self.data["topics"].items()
        }
        self._known_attributes = self._build_known_attributes()

    # -- versions and envelope -------------------------------------------------
    @property
    def contract_version(self) -> str:
        return self.data["contract_version"]

    @property
    def ocsf_version(self) -> str:
        return self.data["ocsf_version"]

    @property
    def event_version(self) -> str:
        return self.data["event_version"]

    @property
    def envelope_keys(self) -> frozenset[str]:
        return frozenset(self.data["envelope_required"]) | frozenset(
            self.data["envelope_nullable_required"]
        )

    @property
    def raw_max_bytes(self) -> int:
        return int(self.data["raw"]["max_bytes"])

    @property
    def truncation_marker(self) -> str:
        return str(self.data["raw"]["truncation_marker"])

    def metadata(self) -> dict[str, Any]:
        """Return a fresh OCSF ``metadata`` object for one payload."""
        product = self.data["product"]
        return {
            "version": self.ocsf_version,
            "product": {
                "name": product["name"],
                "vendor_name": product["vendor_name"],
            },
            "profiles": [],
        }

    # -- event types, streams, topics -----------------------------------------
    def pin(self, event_type: str) -> EventTypePin:
        try:
            return self.pins[event_type]
        except KeyError as exc:
            raise KeyError(f"unregistered event_type: {event_type}") from exc

    def zeek_event_type(self, stream: str) -> str:
        """Map a registered Zeek stream name to its event_type.

        Unregistered streams (for example ``notice``) must not be turned into a
        new ``event_type``; the connector audits/drops them per SPK-03 section 3.
        """
        event_type = self._stream_to_event_type.get(stream)
        if event_type is None or self.pins[event_type].source != "zeek":
            raise KeyError(f"unregistered zeek stream: {stream}")
        return event_type

    def topic_for(self, event_type: str) -> str:
        for topic, event_types in self._event_type_to_topics.items():
            if event_type in event_types:
                return topic
        raise KeyError(f"no topic registered for event_type: {event_type}")

    def topic_accepts(self, topic: str, event_type: str) -> bool:
        return event_type in self._event_type_to_topics.get(topic, frozenset())

    def partition_key(self, event: Mapping[str, Any]) -> str:
        """Partition key priority from SPK-03 section 3.

        ``probe_id`` and ``event_id`` are mandatory in the envelope, so the
        third (empty) fallback is unreachable for a valid v1 event. It is kept
        for forward compatibility with older/partial producers.
        """
        community_id = event.get("community_id")
        if isinstance(community_id, str) and community_id:
            return community_id
        probe_id = event.get("probe_id")
        event_id = event.get("event_id")
        if isinstance(probe_id, str) and probe_id and isinstance(event_id, str) and event_id:
            separator = self.data["partition_key"]["probe_event_separator"]
            return f"{probe_id}{separator}{event_id}"
        return ""

    def dedupe_key(self, event: Mapping[str, Any]) -> str:
        probe_id = event.get("probe_id")
        event_id = event.get("event_id")
        return f"{probe_id}:{event_id}"

    # -- extensions and audit whitelist ---------------------------------------
    def is_registered_namespace(self, domain: str) -> bool:
        return f"probe.{domain}" in self.data["extension_namespaces"]

    def namespace_status(self, domain: str) -> str | None:
        entry = self.data["extension_namespaces"].get(f"probe.{domain}")
        return None if entry is None else str(entry["status"])

    def known_payload_attributes(self, event_type: str) -> frozenset[str]:
        return self._known_attributes.get(event_type, frozenset())

    def _build_known_attributes(self) -> dict[str, frozenset[str]]:
        groups = self.data["known_payload_attributes"]
        result: dict[str, frozenset[str]] = {}
        for event_type, group_names in self.data["event_type_attribute_groups"].items():
            names: set[str] = set(groups["probe"])
            for group_name in group_names:
                names.update(groups[group_name])
            result[event_type] = frozenset(names)
        return result

    def extension_namespaces(self) -> dict[str, Any]:
        return copy.deepcopy(self.data["extension_namespaces"])

    def topics(self) -> dict[str, Any]:
        return copy.deepcopy(self.data["topics"])


CONTRACT = Contract()
