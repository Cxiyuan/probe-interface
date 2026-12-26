"""Shared helpers and mapping expectations for the contract tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Iterator, Mapping

RAW_FIXTURES = {
    "conn": ("raw/zeek/conn.json", "events/conn.json"),
    "dns": ("raw/zeek/dns.json", "events/dns.json"),
    "http": ("raw/zeek/http.json", "events/http.json"),
    "ssl": ("raw/zeek/ssl.json", "events/ssl.json"),
    "files": ("raw/zeek/files.json", "events/files.json"),
    "alert": ("raw/suricata/alert.json", "events/alert.json"),
    # Real-shaped Zeek 9.0.2 JSON fixtures: the JSON formatter flattens
    # nested records into dotted keys (``id.orig_h``).
    "conn-flat": ("raw/zeek/conn-flat.json", "events/conn-flat.json"),
    "dns-flat": ("raw/zeek/dns-flat.json", "events/dns-flat.json"),
    "http-flat": ("raw/zeek/http-flat.json", "events/http-flat.json"),
    "ssl-flat": ("raw/zeek/ssl-flat.json", "events/ssl-flat.json"),
}

FLAT_FIXTURES = ("conn-flat", "dns-flat", "http-flat", "ssl-flat")

FALLBACK_CASE = ("conn", "raw/zeek/conn-missing-id.json", "events/fallback-raw.json")


def fixture_stream(fixture_key: str) -> str:
    """Map a fixture key to the Zeek/Suricata stream the mapper dispatches on."""
    return fixture_key[:-5] if fixture_key.endswith("-flat") else fixture_key


# Source leaf paths intentionally preserved under the OCSF unmapped object.
EXPECTED_UNMAPPED = {
    "conn": {"history", "missed_bytes"},
    "dns": {"qclass", "qclass_name", "rejected"},
    "http": {"trans_depth"},
    "ssl": set(),
    "files": {"source", "depth", "analyzers", "seen_bytes"},
    "alert": {"proto", "alert.gid"},
    "conn-flat": {
        "service",
        "conn_state",
        "local_orig",
        "local_resp",
        "missed_bytes",
        "history",
        "orig_ip_bytes",
        "resp_ip_bytes",
        "ip_proto",
    },
    "dns-flat": {
        "rtt",
        "qclass",
        "qclass_name",
        "AA",
        "TC",
        "RD",
        "RA",
        "Z",
        "rejected",
    },
    "http-flat": {"trans_depth", "tags", "resp_filenames"},
    "ssl-flat": {"client_cert_chain_fps", "sni_matches_cert"},
}

# Source leaf paths the mapper consumes into the envelope/OCSF/probe fields.
EXPECTED_MAPPED = {
    "conn": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "community_id",
    },
    "dns": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "trans_id",
        "query",
        "qtype",
        "qtype_name",
        "rcode",
        "rcode_name",
        "answers",
        "TTLs",
        "community_id",
    },
    "http": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "method",
        "host",
        "uri",
        "version",
        "referrer",
        "user_agent",
        "request_body_len",
        "response_body_len",
        "status_code",
        "status_msg",
        "username",
        "orig_fuids",
        "resp_fuids",
        "headers.Host",
        "headers.User-Agent",
        "content_type",
        "resp_mime_types",
        "community_id",
    },
    "ssl": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "version",
        "cipher",
        "curve",
        "server_name",
        "resumed",
        "next_protocol",
        "established",
        "subject",
        "issuer",
        "validation_status",
        "cert_chain_fps",
        "community_id",
    },
    "files": {
        "ts",
        "fuid",
        "uid",
        "tx_hosts",
        "rx_hosts",
        "conn_uids",
        "mime_type",
        "filename",
        "total_bytes",
        "md5",
        "sha1",
        "sha256",
        "community_id",
    },
    "alert": {
        "timestamp",
        "flow_id",
        "event_type",
        "src_ip",
        "src_port",
        "dest_ip",
        "dest_port",
        "community_id",
        "alert.action",
        "alert.signature_id",
        "alert.rev",
        "alert.signature",
        "alert.category",
        "alert.severity",
    },
    "conn-flat": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "community_id",
    },
    "dns-flat": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "trans_id",
        "query",
        "qtype",
        "qtype_name",
        "rcode",
        "rcode_name",
        "answers",
        "TTLs",
    },
    "http-flat": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "method",
        "host",
        "uri",
        "version",
        "user_agent",
        "request_body_len",
        "response_body_len",
        "status_code",
        "status_msg",
        "username",
        "orig_fuids",
        "resp_fuids",
        "resp_mime_types",
    },
    "ssl-flat": {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "version",
        "cipher",
        "curve",
        "server_name",
        "resumed",
        "next_protocol",
        "established",
        "cert_chain_fps",
    },
}


MISSING = object()

# Source leaf path -> final output path(s) on the mapped event. Every present
# source leaf that is not preserved under payload.unmapped must resolve here:
# "consumed" only counts when the value is visible in the final output.
# Paths may index arrays ("payload.answers.0.ttl").
EXPECTED_OUTPUT = {
    "conn": {
        "ts": ("observed_at", "payload.time", "payload.start_time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "proto": ("payload.connection_info.protocol_num",),
        "duration": ("payload.probe.zeek.duration",),
        "orig_bytes": ("payload.probe.zeek.orig_bytes",),
        "resp_bytes": ("payload.probe.zeek.resp_bytes",),
        "orig_pkts": ("payload.probe.zeek.orig_pkts",),
        "resp_pkts": ("payload.probe.zeek.resp_pkts",),
        "community_id": ("community_id",),
    },
    "dns": {
        "ts": ("observed_at", "payload.time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "proto": ("payload.connection_info.protocol_num",),
        "trans_id": ("payload.transaction_id",),
        "query": ("payload.query.hostname",),
        "qtype": ("payload.query.type",),
        "qtype_name": ("payload.query.type",),
        "rcode": ("payload.rcode",),
        "rcode_name": ("payload.rcode",),
        "answers": ("payload.answers",),
        "TTLs": ("payload.answers.0.ttl",),
        "community_id": ("community_id",),
    },
    "http": {
        "ts": ("observed_at", "payload.time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "proto": ("payload.connection_info.protocol_num",),
        "method": ("payload.http_request.http_method",),
        "host": (
            "payload.http_request.url.hostname",
            "payload.http_request.url.url_string",
        ),
        "uri": ("payload.http_request.url.url_string",),
        "version": ("payload.http_request.version",),
        "user_agent": ("payload.http_request.user_agent",),
        "request_body_len": ("payload.http_request.body_length",),
        "response_body_len": ("payload.http_response.length",),
        "status_code": ("payload.http_response.code",),
        "status_msg": ("payload.http_response.status",),
        "username": ("payload.probe.http.username",),
        "orig_fuids": ("payload.probe.http.orig_fuids",),
        "resp_fuids": ("payload.probe.http.resp_fuids",),
        "headers.Host": ("payload.http_request.http_headers",),
        "headers.User-Agent": ("payload.http_request.http_headers",),
        "content_type": ("payload.http_response.content_type",),
        "resp_mime_types": ("payload.probe.http.response_mime_type",),
        "community_id": ("community_id",),
    },
    "ssl": {
        "ts": ("observed_at", "payload.time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "server_name": ("payload.tls.sni",),
        "version": ("payload.tls.version",),
        "cipher": ("payload.tls.cipher",),
        "curve": ("payload.probe.tls.curve",),
        "resumed": ("payload.probe.tls.resumed",),
        "next_protocol": ("payload.probe.tls.next_protocol",),
        "established": ("payload.probe.tls.established",),
        "cert_chain_fps": ("payload.probe.tls.cert_chain_fps_sha256",),
        "subject": ("payload.tls.certificate.subject",),
        "issuer": ("payload.tls.certificate.issuer",),
        "validation_status": ("payload.probe.tls.validation_status",),
        "community_id": ("community_id",),
    },
    "files": {
        "ts": ("observed_at", "payload.time"),
        "uid": ("zeek_uid",),
        "fuid": ("payload.probe.file.fuid",),
        "tx_hosts": ("payload.probe.file.tx_hosts",),
        "rx_hosts": ("payload.probe.file.rx_hosts",),
        "conn_uids": ("payload.probe.file.conn_uids",),
        "mime_type": ("payload.probe.file.mime_type",),
        "filename": ("payload.probe.file.name",),
        "total_bytes": ("payload.probe.file.size",),
        "md5": ("payload.probe.file.hashes.md5",),
        "sha1": ("payload.probe.file.hashes.sha1",),
        "sha256": ("payload.probe.file.hashes.sha256",),
        "community_id": ("community_id",),
    },
    "alert": {
        "timestamp": ("observed_at", "payload.time"),
        "flow_id": ("flow_id",),
        "event_type": ("event_type",),
        "src_ip": ("payload.src_endpoint.ip",),
        "src_port": ("payload.src_endpoint.port",),
        "dest_ip": ("payload.dst_endpoint.ip",),
        "dest_port": ("payload.dst_endpoint.port",),
        "community_id": ("community_id",),
        "alert.action": ("payload.probe.suricata.action",),
        "alert.signature_id": ("payload.probe.suricata.signature_id",),
        "alert.rev": ("payload.probe.suricata.rev",),
        "alert.signature": ("payload.finding_info.title",),
        "alert.category": ("payload.probe.suricata.category",),
        "alert.severity": ("payload.severity_id",),
    },
    "conn-flat": {
        "ts": ("observed_at", "payload.time", "payload.start_time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "proto": ("payload.connection_info.protocol_num",),
        "duration": ("payload.probe.zeek.duration",),
        "orig_bytes": ("payload.probe.zeek.orig_bytes",),
        "resp_bytes": ("payload.probe.zeek.resp_bytes",),
        "orig_pkts": ("payload.probe.zeek.orig_pkts",),
        "resp_pkts": ("payload.probe.zeek.resp_pkts",),
        "community_id": ("community_id",),
    },
    "dns-flat": {
        "ts": ("observed_at", "payload.time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "proto": ("payload.connection_info.protocol_num",),
        "trans_id": ("payload.transaction_id",),
        "query": ("payload.query.hostname",),
        "qtype": ("payload.query.type",),
        "qtype_name": ("payload.query.type",),
        "rcode": ("payload.rcode",),
        "rcode_name": ("payload.rcode",),
        "answers": ("payload.answers",),
        "TTLs": ("payload.answers.0.ttl",),
    },
    "http-flat": {
        "ts": ("observed_at", "payload.time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "method": ("payload.http_request.http_method",),
        "host": (
            "payload.http_request.url.hostname",
            "payload.http_request.url.url_string",
        ),
        "uri": ("payload.http_request.url.url_string",),
        "version": ("payload.http_request.version",),
        "user_agent": ("payload.http_request.user_agent",),
        "request_body_len": ("payload.http_request.body_length",),
        "response_body_len": ("payload.http_response.length",),
        "status_code": ("payload.http_response.code",),
        "status_msg": ("payload.http_response.status",),
        "username": ("payload.probe.http.username",),
        "orig_fuids": ("payload.probe.http.orig_fuids",),
        "resp_fuids": ("payload.probe.http.resp_fuids",),
        "resp_mime_types": ("payload.probe.http.response_mime_type",),
    },
    "ssl-flat": {
        "ts": ("observed_at", "payload.time"),
        "uid": ("zeek_uid",),
        "id.orig_h": ("payload.src_endpoint.ip",),
        "id.orig_p": ("payload.src_endpoint.port",),
        "id.resp_h": ("payload.dst_endpoint.ip",),
        "id.resp_p": ("payload.dst_endpoint.port",),
        "server_name": ("payload.tls.sni",),
        "version": ("payload.tls.version",),
        "cipher": ("payload.tls.cipher",),
        "curve": ("payload.probe.tls.curve",),
        "resumed": ("payload.probe.tls.resumed",),
        "next_protocol": ("payload.probe.tls.next_protocol",),
        "established": ("payload.probe.tls.established",),
        "cert_chain_fps": ("payload.probe.tls.cert_chain_fps_sha256",),
    },
}


def is_absent(value: Any) -> bool:
    """Zeek unset markers (null, empty string, '-') carry no value to keep."""
    return value is None or (
        isinstance(value, str) and value.strip() in ("", "-")
    )


def resolve_path(document: Any, path: str) -> Any:
    """Resolve a dotted path with optional list indexes; MISSING if absent."""
    current = document
    for part in path.split("."):
        if isinstance(current, Mapping):
            if part not in current:
                return MISSING
            current = current[part]
        elif isinstance(current, list):
            try:
                index = int(part)
            except ValueError:
                return MISSING
            if index < 0 or index >= len(current):
                return MISSING
            current = current[index]
        else:
            return MISSING
    return current


def load_json(path: Path | str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def flatten(value: Mapping[str, Any], prefix: str = "") -> Iterator[tuple[str, Any]]:
    for key, item in value.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, Mapping):
            yield from flatten(item, path)
        else:
            yield path, item


def set_path(document: Any, path: str, value: Any) -> None:
    parts = path.split(".")
    current = document
    for part in parts[:-1]:
        current = current[part]
    current[parts[-1]] = value


def remove_path(document: Any, path: str) -> None:
    parts = path.split(".")
    current = document
    for part in parts[:-1]:
        current = current[part]
    del current[parts[-1]]


def apply_case(base_event: Mapping[str, Any], case: Mapping[str, Any]) -> dict[str, Any]:
    event = copy.deepcopy(dict(base_event))
    for path in case.get("remove", []):
        remove_path(event, path)
    for path, value in case.get("set", {}).items():
        set_path(event, path, copy.deepcopy(value))
    return event
