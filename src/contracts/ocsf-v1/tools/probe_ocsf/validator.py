"""Executable validator for the probe OCSF v1 contract.

Two layers are enforced:

1. JSON Schema (``event.schema.json``): envelope shape, required fields,
   pinned class/type enums, metadata, time/event_id formats, fallback rule.
2. Contract semantics that JSON Schema cannot express: ``observed_at`` versus
   ``payload.time``, envelope/metadata ownership, community_id duplication,
   files.log representative endpoints, conn start/end consistency, unknown
   attribute audit and topic coupling.

Unknown fields never fail validation (SPK-03 section 5); they are reported as
warnings so the caller can audit them.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Mapping

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .contract import CONTRACT, Contract

ERROR = "error"
WARNING = "warning"

_OBSERVED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_OBSERVED_AT_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ENVELOPE_ONLY = (
    "probe_id",
    "source",
    "event_type",
    "event_version",
    "event_id",
    "observed_at",
    "community_id",
    "zeek_uid",
    "flow_id",
)
_ENVELOPE_ONLY_METADATA = (
    "probe_id",
    "source",
    "event_type",
    "event_version",
    "event_id",
    "observed_at",
    "community_id",
    "zeek_uid",
    "flow_id",
)


@dataclass(frozen=True)
class Finding:
    code: str
    path: str
    message: str
    severity: str = ERROR

    def as_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
            "severity": self.severity,
        }


@dataclass
class ValidationResult:
    findings: list[Finding] = field(default_factory=list)
    unknown_envelope_fields: list[str] = field(default_factory=list)
    unknown_payload_attributes: list[str] = field(default_factory=list)
    unregistered_namespaces: list[str] = field(default_factory=list)
    unmapped_fields: list[str] = field(default_factory=list)
    raw_fallback: bool = False

    def add(
        self, code: str, path: str, message: str, severity: str = ERROR
    ) -> None:
        self.findings.append(Finding(code, path, message, severity))

    @property
    def errors(self) -> list[Finding]:
        return [item for item in self.findings if item.severity == ERROR]

    @property
    def warnings(self) -> list[Finding]:
        return [item for item in self.findings if item.severity == WARNING]

    @property
    def ok(self) -> bool:
        return not self.errors

    def codes(self) -> set[str]:
        return {item.code for item in self.findings}

    def audit(self) -> dict[str, Any]:
        return {
            "raw_fallback": self.raw_fallback,
            "unknown_envelope_fields": list(self.unknown_envelope_fields),
            "unknown_payload_attributes": list(self.unknown_payload_attributes),
            "unregistered_namespaces": list(self.unregistered_namespaces),
            "unmapped_fields": list(self.unmapped_fields),
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "findings": [item.as_dict() for item in self.findings],
            "audit": self.audit(),
        }


def validate_event(
    event: Any, *, topic: str | None = None, contract: Contract = CONTRACT
) -> ValidationResult:
    """Validate one envelope event; optionally enforce its Kafka topic."""
    result = ValidationResult()
    if not isinstance(event, Mapping):
        result.add("event.not_object", "$", "event must be a JSON object")
        return result
    _validate_schema(event, contract, result)
    _validate_semantics(event, contract, result)
    if topic is not None:
        _validate_topic(event, topic, contract, result)
    return result


def _validate_schema(
    event: Mapping[str, Any], contract: Contract, result: ValidationResult
) -> None:
    validator = Draft202012Validator(contract.schema)
    seen: set[tuple[str, str, str]] = set()
    for error in _walk_errors(validator.iter_errors(event)):
        path = "/".join(str(part) for part in error.absolute_path) or "$"
        code = f"schema.{error.validator}"
        key = (code, path, error.message)
        if key in seen:
            continue
        seen.add(key)
        result.add(code, path, error.message)


def _walk_errors(errors: Iterable[ValidationError]) -> Iterator[ValidationError]:
    for error in errors:
        yield error
        yield from _walk_errors(error.context)


def _validate_semantics(
    event: Mapping[str, Any], contract: Contract, result: ValidationResult
) -> None:
    observed_ms = _observed_ms(event.get("observed_at"), result)

    for key in event:
        if key not in contract.envelope_keys:
            result.unknown_envelope_fields.append(key)
            result.add(
                "envelope.unknown_field",
                key,
                "envelope key is not part of contract "
                f"v{contract.contract_version}; ignored after audit",
                WARNING,
            )

    raw = event.get("raw")
    if isinstance(raw, Mapping):
        try:
            serialized = json.dumps(
                raw, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        except (TypeError, ValueError):
            serialized = None
        if serialized is not None and len(serialized) > contract.raw_max_bytes:
            result.add(
                "raw.oversize",
                "raw",
                f"raw exceeds {contract.raw_max_bytes} bytes; truncate audibly",
            )
        if raw.get(contract.truncation_marker):
            result.add(
                "raw.truncated",
                "raw",
                "raw was truncated by the producer; audit the original size",
                WARNING,
            )

    payload = event.get("payload")
    if payload is not None and raw is not None:
        result.add(
            "payload_raw_conflict",
            "raw",
            "payload and raw are mutually exclusive; raw must be null when payload is present",
        )
    if payload is None:
        result.raw_fallback = True
        return
    if not isinstance(payload, Mapping):
        return

    event_type = event.get("event_type")
    if not isinstance(event_type, str) or event_type not in contract.pins:
        return

    for key in payload:
        if key in _ENVELOPE_ONLY:
            result.add(
                "payload.reserved_field",
                key,
                "probe envelope fields belong to the envelope, not payload",
            )
        elif key not in contract.known_payload_attributes(event_type):
            result.unknown_payload_attributes.append(key)
            result.add(
                "payload.unknown_attribute",
                key,
                "attribute is not registered in contract "
                f"v{contract.contract_version}; preserved for audit",
                WARNING,
            )

    metadata = payload.get("metadata")
    if isinstance(metadata, Mapping):
        for key in _ENVELOPE_ONLY_METADATA:
            if key in metadata:
                result.add(
                    "metadata.reserved_field",
                    f"metadata.{key}",
                    "probe envelope fields must not be duplicated in metadata",
                )

    payload_time = payload.get("time")
    if (
        observed_ms is not None
        and isinstance(payload_time, int)
        and not isinstance(payload_time, bool)
        and payload_time != observed_ms
    ):
        result.add(
            "payload.time.mismatch",
            "payload.time",
            "payload.time must equal observed_at in epoch milliseconds",
        )

    connection_info = payload.get("connection_info")
    if isinstance(connection_info, Mapping):
        for key in ("community_id", "community_uid"):
            if key in connection_info:
                result.add(
                    "connection_info.community.duplicated",
                    f"connection_info.{key}",
                    "community id lives only in the envelope (no duplicate)",
                )

    if event_type == "zeek.conn":
        _check_conn(payload, result)
    elif event_type == "zeek.files":
        _check_files(payload, result)

    probe = payload.get("probe")
    if isinstance(probe, Mapping):
        for domain in probe:
            if not contract.is_registered_namespace(str(domain)):
                result.unregistered_namespaces.append(str(domain))
                result.add(
                    "probe.unregistered_namespace",
                    f"probe.{domain}",
                    "extension namespace is not registered in contract "
                    f"v{contract.contract_version}",
                    WARNING,
                )

    unmapped = payload.get("unmapped")
    if isinstance(unmapped, Mapping) and unmapped:
        result.unmapped_fields = sorted(str(key) for key in unmapped)
        result.add(
            "payload.unmapped.present",
            "unmapped",
            f"{len(unmapped)} source field(s) preserved under unmapped; audit only",
            WARNING,
        )


def _observed_ms(value: Any, result: ValidationResult) -> int | None:
    if not isinstance(value, str) or not _OBSERVED_AT_RE.fullmatch(value):
        return None
    try:
        parsed = datetime.strptime(value, _OBSERVED_AT_FORMAT).replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        result.add(
            "envelope.observed_at.invalid",
            "observed_at",
            "observed_at is not a real RFC3339 UTC timestamp with milliseconds",
        )
        return None
    delta = parsed - _EPOCH
    return delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds // 1000


def _check_conn(payload: Mapping[str, Any], result: ValidationResult) -> None:
    start = payload.get("start_time")
    time_value = payload.get("time")
    if (
        isinstance(start, int)
        and not isinstance(start, bool)
        and isinstance(time_value, int)
        and not isinstance(time_value, bool)
        and start != time_value
    ):
        result.add(
            "conn.start_time.mismatch",
            "payload.start_time",
            "zeek.conn start_time must equal payload.time (both epoch ms of ts)",
        )
    end = payload.get("end_time")
    if (
        isinstance(end, int)
        and not isinstance(end, bool)
        and isinstance(start, int)
        and not isinstance(start, bool)
        and end < start
    ):
        result.add(
            "conn.end_time.before_start",
            "payload.end_time",
            "end_time must not precede start_time",
        )


def _check_files(payload: Mapping[str, Any], result: ValidationResult) -> None:
    initiator = payload.get("initiator_id")
    if initiator != 0:
        result.add(
            "files.initiator_id.unknown_required",
            "payload.initiator_id",
            "zeek.files must not claim an initiator; initiator_id=0 (Unknown)",
        )
    probe = payload.get("probe")
    file_extension = probe.get("file") if isinstance(probe, Mapping) else None
    if not isinstance(file_extension, Mapping):
        return
    tx_hosts = file_extension.get("tx_hosts")
    rx_hosts = file_extension.get("rx_hosts")
    if (
        isinstance(tx_hosts, list)
        and isinstance(rx_hosts, list)
        and not tx_hosts
        and not rx_hosts
    ):
        result.add(
            "files.hosts.empty",
            "payload.probe.file",
            "tx_hosts/rx_hosts must contain at least one host",
        )
    _check_representative(payload, "src_endpoint", tx_hosts, result)
    _check_representative(payload, "dst_endpoint", rx_hosts, result)


def _check_representative(
    payload: Mapping[str, Any], endpoint_name: str, hosts: Any, result: ValidationResult
) -> None:
    endpoint = payload.get(endpoint_name)
    if not isinstance(endpoint, Mapping) or not isinstance(hosts, list) or not hosts:
        return
    representative = hosts[0]
    ip = endpoint.get("ip")
    if isinstance(ip, str) and isinstance(representative, str) and ip != representative:
        result.add(
            "files.representative.mismatch",
            f"payload.{endpoint_name}.ip",
            f"{endpoint_name}.ip must equal the representative host {representative!r}",
        )


def _validate_topic(
    event: Mapping[str, Any], topic: str, contract: Contract, result: ValidationResult
) -> None:
    if topic not in contract.data["topics"]:
        result.add("topic.unknown", "topic", f"unregistered Kafka topic: {topic}")
        return
    event_type = event.get("event_type")
    if isinstance(event_type, str) and not contract.topic_accepts(topic, event_type):
        expected_source = contract.data["topics"][topic]["source"]
        result.add(
            "topic.event_type.mismatch",
            "topic",
            f"{event_type} is not registered on {topic} (source {expected_source})",
        )
