"""Reference mapper: raw Zeek/Suricata records -> probe OCSF v1 envelope.

This module is the executable form of ``../MAPPING.md``. It is deliberately a
library, not a connector: FEAT-04 owns the process, Kafka producer, retries and
caching. The reference mapper pins the semantics so the connector can be tested
against the same golden fixtures.

Rules implemented here (SPK-03 section 4/5):

* known fields map to their pinned OCSF attribute;
* known fields without a stable OCSF position map to ``probe.<domain>.*``;
* source fields outside the mapping table are preserved verbatim under the
  OCSF base-event ``unmapped`` object (never dropped silently);
* a registered stream whose record cannot be mapped yields ``payload=null``
  and ``raw=<original record>``;
* an unregistered stream raises ``UnknownStreamError`` instead of inventing a
  new ``event_type`` (SPK-03 section 3).
"""

from __future__ import annotations

import calendar
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any, Mapping

from .contract import CONTRACT, Contract, EventTypePin
from .ids import generate_event_id

ZEEK_STREAMS = ("conn", "dns", "http", "ssl", "files")
SURICATA_STREAM = "alert"

_PROTOCOL_NUMBERS = {"tcp": 6, "udp": 17}
_QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    13: "HINFO",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}
_RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_MISSING = object()
_DEFAULT_PORTS = {"http": 80, "https": 443}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class MappingError(ValueError):
    """A registered-stream record could not be mapped; emit the raw fallback."""


class UnknownStreamError(MappingError):
    """The stream is not registered in the contract, so no event_type exists."""


def map_record(
    stream: str,
    record: Mapping[str, Any],
    *,
    probe_id: str,
    event_id: str | None = None,
    contract: Contract = CONTRACT,
) -> dict[str, Any]:
    """Map one raw record from a registered stream."""
    if stream in ZEEK_STREAMS:
        return map_zeek(
            stream, record, probe_id=probe_id, event_id=event_id, contract=contract
        )
    if stream == SURICATA_STREAM:
        return map_suricata_alert(
            record, probe_id=probe_id, event_id=event_id, contract=contract
        )
    raise UnknownStreamError(f"unregistered stream: {stream}")


def map_zeek(
    stream: str,
    record: Mapping[str, Any],
    *,
    probe_id: str,
    event_id: str | None = None,
    contract: Contract = CONTRACT,
) -> dict[str, Any]:
    if stream not in ZEEK_STREAMS:
        raise UnknownStreamError(f"unregistered zeek stream: {stream}")
    if not isinstance(record, Mapping):
        raise TypeError("record must be a mapping")
    _require_probe_id(probe_id)
    event_type = contract.zeek_event_type(stream)
    pin = contract.pin(event_type)
    observed_ms = _zeek_ms(record)
    resolved_event_id = event_id or generate_event_id(observed_ms)
    community_id = _clean_str(_get(record, "community_id"))
    zeek_uid = _clean_str(_get(record, "uid")) or _first_host(_get(record, "conn_uids"))
    consumed: set[str] = set()
    try:
        payload = _ZEEK_MAPPERS[stream](record, pin, contract, consumed)
    except MappingError:
        return _envelope(
            contract,
            pin,
            probe_id,
            resolved_event_id,
            observed_ms,
            community_id,
            zeek_uid,
            None,
            None,
            record,
        )
    _attach_unmapped(payload, record, consumed)
    return _envelope(
        contract,
        pin,
        probe_id,
        resolved_event_id,
        observed_ms,
        community_id,
        zeek_uid,
        None,
        payload,
        None,
    )


def map_suricata_alert(
    record: Mapping[str, Any],
    *,
    probe_id: str,
    event_id: str | None = None,
    contract: Contract = CONTRACT,
) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        raise TypeError("record must be a mapping")
    _require_probe_id(probe_id)
    event_type = contract.pin("suricata.alert").event_type
    pin = contract.pin(event_type)
    observed_ms = _eve_ms(record)
    resolved_event_id = event_id or generate_event_id(observed_ms)
    community_id = _clean_str(_get(record, "community_id"))
    flow_id = _flow_string(_get(record, "flow_id"))
    consumed: set[str] = set()
    try:
        payload = _map_alert(record, pin, contract, consumed, flow_id)
    except MappingError:
        return _envelope(
            contract,
            pin,
            probe_id,
            resolved_event_id,
            observed_ms,
            community_id,
            None,
            flow_id,
            None,
            record,
        )
    _attach_unmapped(payload, record, consumed)
    return _envelope(
        contract,
        pin,
        probe_id,
        resolved_event_id,
        observed_ms,
        community_id,
        None,
        flow_id,
        payload,
        None,
    )


# -- envelope ----------------------------------------------------------------


def _require_probe_id(probe_id: str) -> None:
    if not isinstance(probe_id, str) or not probe_id.strip():
        raise ValueError("probe_id must be a non-empty string")


def _envelope(
    contract: Contract,
    pin: EventTypePin,
    probe_id: str,
    event_id: str,
    observed_ms: int,
    community_id: str | None,
    zeek_uid: str | None,
    flow_id: str | None,
    payload: dict[str, Any] | None,
    raw: Mapping[str, Any] | None,
) -> dict[str, Any]:
    return {
        "probe_id": probe_id,
        "source": pin.source,
        "event_type": pin.event_type,
        "event_version": contract.event_version,
        "event_id": event_id,
        "observed_at": _observed_at(observed_ms),
        "community_id": community_id,
        "zeek_uid": zeek_uid,
        "flow_id": flow_id,
        "payload": payload,
        "raw": None if raw is None else dict(raw),
    }


def _common_payload(
    contract: Contract,
    pin: EventTypePin,
    time_ms: int,
    severity_id: int | None = None,
) -> dict[str, Any]:
    severity = pin.severity_id if severity_id is None else severity_id
    return {
        "class_uid": pin.class_uid,
        "class_name": pin.class_name,
        "category_uid": pin.category_uid,
        "category_name": pin.category_name,
        "type_uid": pin.type_uid,
        "activity_id": pin.activity_id,
        "severity_id": 0 if severity is None else severity,
        "time": time_ms,
        "metadata": contract.metadata(),
    }


# -- Zeek mappers ------------------------------------------------------------


def _map_conn(
    record: Mapping[str, Any],
    pin: EventTypePin,
    contract: Contract,
    consumed: set[str],
) -> dict[str, Any]:
    ts = _zeek_ts(record)
    observed_ms = _ms_from_zeek(ts)
    _consume_envelope_fields(record, consumed)
    src, dst = _id_endpoints(record, consumed)
    proto = _take_clean(record, "proto", consumed)
    protocol_num = _PROTOCOL_NUMBERS.get(proto.lower()) if proto else None
    duration = _take_number(record, "duration", consumed)
    if duration is not None and duration < 0:
        consumed.discard("duration")
        duration = None
    orig_bytes = _take_count(record, "orig_bytes", consumed)
    resp_bytes = _take_count(record, "resp_bytes", consumed)
    orig_pkts = _take_count(record, "orig_pkts", consumed)
    resp_pkts = _take_count(record, "resp_pkts", consumed)

    payload = _common_payload(contract, pin, observed_ms)
    payload["src_endpoint"] = src
    payload["dst_endpoint"] = dst
    payload["connection_info"] = {"protocol_num": protocol_num}
    payload["traffic"] = {
        "bytes": _sum_counts(orig_bytes, resp_bytes),
        "packets": _sum_counts(orig_pkts, resp_pkts),
    }
    payload["start_time"] = observed_ms
    if duration is not None and duration >= 0:
        payload["end_time"] = int(round((ts + duration) * 1000.0))
    probe: dict[str, Any] = {
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
        "duration": duration,
    }
    if protocol_num is None and proto is not None:
        probe["proto"] = proto
    _put_probe(payload, "zeek", probe)
    return payload


def _map_dns(
    record: Mapping[str, Any],
    pin: EventTypePin,
    contract: Contract,
    consumed: set[str],
) -> dict[str, Any]:
    observed_ms = _ms_from_zeek(_zeek_ts(record))
    _consume_envelope_fields(record, consumed)
    src, dst = _id_endpoints(record, consumed)
    proto = _take_clean(record, "proto", consumed)
    protocol_num = _PROTOCOL_NUMBERS.get(proto.lower()) if proto else None
    transaction_raw = _take(record, "trans_id", consumed)
    transaction_id = _int_like(transaction_raw)
    if transaction_raw is not None and (transaction_id is None or transaction_id < 0):
        consumed.discard("trans_id")
        transaction_id = None
    query = _take_clean(record, "query", consumed)
    qtype_name = _take_clean(record, "qtype_name", consumed)
    qtype_raw = _take(record, "qtype", consumed)
    qtype_from_raw = _QTYPE_NAMES.get(_int_like(qtype_raw)) or _clean_str(qtype_raw)
    if qtype_raw is not None and qtype_from_raw is None:
        consumed.discard("qtype")
    rcode_name = _take_clean(record, "rcode_name", consumed)
    rcode_raw = _take(record, "rcode", consumed)
    rcode_from_raw = _RCODE_NAMES.get(_int_like(rcode_raw)) or _clean_str(rcode_raw)
    if rcode_raw is not None and rcode_from_raw is None:
        consumed.discard("rcode")
    answers_raw = _take(record, "answers", consumed)
    ttls_raw = (
        _take(record, "TTLs", consumed)
        if answers_raw
        else _get(record, "TTLs")
    )
    # TTLs are consumed only when every entry can be placed on an answer;
    # extra, non-list, or malformed TTL values stay verbatim in ``unmapped``.
    ttls_for_answers = ttls_raw
    if ttls_raw is not None and _aligned_ttls(answers_raw, ttls_raw) is None:
        ttls_for_answers = None
        consumed.discard("TTLs")

    query_type = qtype_name or qtype_from_raw
    rcode = rcode_name or rcode_from_raw
    if not query or not query_type or not rcode:
        raise MappingError("dns record lacks query/type/rcode")

    payload = _common_payload(contract, pin, observed_ms)
    payload["src_endpoint"] = src
    payload["dst_endpoint"] = dst
    payload["connection_info"] = {"protocol_num": protocol_num}
    payload["query"] = {"hostname": query, "type": query_type}
    payload["rcode"] = rcode
    if transaction_id is not None and transaction_id >= 0:
        payload["transaction_id"] = transaction_id
    answers = _dns_answers(answers_raw, ttls_for_answers)
    if answers is not None:
        payload["answers"] = answers
    if protocol_num is None and proto is not None:
        _put_probe(payload, "zeek", {"proto": proto})
    return payload


def _map_http(
    record: Mapping[str, Any],
    pin: EventTypePin,
    contract: Contract,
    consumed: set[str],
) -> dict[str, Any]:
    observed_ms = _ms_from_zeek(_zeek_ts(record))
    _consume_envelope_fields(record, consumed)
    src, dst = _id_endpoints(record, consumed)
    proto = _take_clean(record, "proto", consumed)
    protocol_num = _PROTOCOL_NUMBERS.get(proto.lower()) if proto else None

    method = _take_clean(record, "method", consumed)
    host = _take_clean(record, "host", consumed)
    uri = _take_clean(record, "uri", consumed)
    version = _take_clean(record, "version", consumed)
    username = _take_clean(record, "username", consumed)
    user_agent = _take_clean(record, "user_agent", consumed)
    referrer = _take_clean(record, "referrer", consumed)
    headers = _take(record, "headers", consumed)
    extra_headers = _take(record, "http_headers", consumed)
    request_body_len = _take_count(record, "request_body_len", consumed)
    response_body_len = _take_count(record, "response_body_len", consumed)
    response_body_len_legacy = _take_count(record, "resp_body_len", consumed)
    status_code = _take_int_like(record, "status_code", consumed)
    status_msg = _take_clean(record, "status_msg", consumed)
    status_alias_raw = _take(record, "status", consumed)
    status_alias = _clean_str(status_alias_raw)
    if status_alias_raw is not None and status_alias is None:
        # A non-string ``status`` cannot become the OCSF reason phrase.
        consumed.discard("status")
    content_type = _take_clean(record, "content_type", consumed)
    mime_types = _take(record, "resp_mime_types", consumed)
    orig_fuids = _take_str_list(record, "orig_fuids", consumed)
    resp_fuids = _take_str_list(record, "resp_fuids", consumed)
    request_body = _take_clean(record, "request_body", consumed)
    response_body = _take_clean(record, "response_body", consumed)

    url, url_audit = _normalize_http_url(host, uri)
    for path in url_audit:
        # The URL could not be normalized losslessly; keep the raw source
        # field auditable under ``unmapped`` while still emitting the
        # conservative (undecoded / absolute-URI) view.
        consumed.discard(path)
    if not method or url is None:
        raise MappingError("http record lacks method/url")

    status_reason = status_msg or status_alias
    if status_alias is not None and status_msg is not None and status_alias != status_msg:
        # Zeek's ``status_msg`` wins; the differing alias stays auditable.
        consumed.discard("status")

    request_headers: list[dict[str, Any]] | None = None
    if headers is not None:
        request_headers = _http_headers(headers)
        if extra_headers is not None:
            # The legacy ``headers`` object wins; keep the second copy
            # auditable rather than silently dropping it.
            consumed.discard("http_headers")
    elif extra_headers is not None:
        request_headers = _http_headers(extra_headers)

    payload = _common_payload(contract, pin, observed_ms)
    payload["src_endpoint"] = src
    payload["dst_endpoint"] = dst
    payload["connection_info"] = {"protocol_num": protocol_num}
    request: dict[str, Any] = {
        "http_method": method,
        "url": url,
    }
    if version:
        request["version"] = version
    if user_agent:
        request["user_agent"] = user_agent
    if referrer:
        request["referrer"] = referrer
    if request_body_len is not None:
        request["body_length"] = request_body_len
    if request_headers is not None:
        request["http_headers"] = request_headers
    payload["http_request"] = request

    if status_code is not None and 100 <= status_code <= 599:
        response: dict[str, Any] = {"code": status_code}
        if response_body_len is not None:
            response["length"] = response_body_len
            if response_body_len_legacy is not None:
                # OCSF holds one length; keep the conflicting alias auditable.
                consumed.discard("resp_body_len")
        elif response_body_len_legacy is not None:
            response["length"] = response_body_len_legacy
        if status_reason:
            response["status"] = status_reason
        if content_type:
            response["content_type"] = content_type
        payload["http_response"] = response
    else:
        # No usable OCSF status code: neither the code (when out of range) nor
        # the response-only fields may disappear; leave them verbatim in
        # ``unmapped``.
        consumed.discard("status_code")
        if response_body_len is not None:
            consumed.discard("response_body_len")
        if response_body_len_legacy is not None:
            consumed.discard("resp_body_len")
        _keep_in_unmapped(record, "status_msg", consumed)
        _keep_in_unmapped(record, "status", consumed)
        _keep_in_unmapped(record, "content_type", consumed)

    probe: dict[str, Any] = {}
    mime_type = _first_mime_type(mime_types)
    if mime_type:
        probe["response_mime_type"] = mime_type
    elif mime_types is not None:
        # Empty or unusable MIME values are preserved verbatim for audit.
        consumed.discard("resp_mime_types")
    if username:
        probe["username"] = username
    if orig_fuids is not None:
        probe["orig_fuids"] = orig_fuids
    if resp_fuids is not None:
        probe["resp_fuids"] = resp_fuids
    if request_body:
        probe["request_body"] = request_body
    if response_body:
        probe["response_body"] = response_body
    _put_probe(payload, "http", probe)
    if protocol_num is None and proto is not None:
        _put_probe(payload, "zeek", {"proto": proto})
    return payload


def _map_ssl(
    record: Mapping[str, Any],
    pin: EventTypePin,
    contract: Contract,
    consumed: set[str],
) -> dict[str, Any]:
    observed_ms = _ms_from_zeek(_zeek_ts(record))
    _consume_envelope_fields(record, consumed)
    src, dst = _id_endpoints(record, consumed)
    server_name = _take_clean(record, "server_name", consumed)
    version = _take_clean(record, "version", consumed)
    cipher = _take_clean(record, "cipher", consumed)
    curve = _take_clean(record, "curve", consumed)
    resumed = _take_bool(record, "resumed", consumed)
    established = _take_bool(record, "established", consumed)
    next_protocol = _take_clean(record, "next_protocol", consumed)
    cert_chain_fps = _take_str_list(record, "cert_chain_fps", consumed)
    subject = _take_clean(record, "subject", consumed)
    issuer = _take_clean(record, "issuer", consumed)
    validation_status = _take_clean(record, "validation_status", consumed)
    if not version:
        raise MappingError("ssl record lacks the OCSF-required tls version")

    payload = _common_payload(contract, pin, observed_ms)
    payload["src_endpoint"] = src
    payload["dst_endpoint"] = dst
    payload["connection_info"] = {"protocol_num": 6}

    tls: dict[str, Any] = {}
    if server_name:
        tls["sni"] = server_name
    if version:
        tls["version"] = version
    if cipher:
        tls["cipher"] = cipher
    certificate: dict[str, Any] = {}
    if subject:
        certificate["subject"] = subject
    if issuer:
        certificate["issuer"] = issuer
    if certificate:
        tls["certificate"] = certificate
    if tls:
        payload["tls"] = tls

    # OCSF 1.10.0 has no position for these raw TLS parameters. Zeek's
    # ``ja3``/``ja3s`` have no source in the pinned 9.0.2 default logs, so the
    # reference mapper deliberately does not fabricate ``tls.ja3_hash``.
    probe_tls: dict[str, Any] = {}
    if validation_status:
        probe_tls["validation_status"] = validation_status
    if curve:
        probe_tls["curve"] = curve
    if resumed is not None:
        probe_tls["resumed"] = resumed
    if established is not None:
        probe_tls["established"] = established
    if next_protocol:
        probe_tls["next_protocol"] = next_protocol
    if cert_chain_fps is not None:
        # Zeek logs SHA-256 fingerprints in this vector; the extension field
        # name states the algorithm explicitly.
        probe_tls["cert_chain_fps_sha256"] = cert_chain_fps
    _put_probe(payload, "tls", probe_tls)
    return payload


def _map_files(
    record: Mapping[str, Any],
    pin: EventTypePin,
    contract: Contract,
    consumed: set[str],
) -> dict[str, Any]:
    observed_ms = _ms_from_zeek(_zeek_ts(record))
    _consume_envelope_fields(record, consumed)
    tx_hosts = _host_list(_take(record, "tx_hosts", consumed), "tx_hosts")
    rx_hosts = _host_list(_take(record, "rx_hosts", consumed), "rx_hosts")
    if not tx_hosts and not rx_hosts:
        raise MappingError("files record has no tx_hosts/rx_hosts")
    fuid = _take_clean(record, "fuid", consumed)
    name = _take_clean(record, "filename", consumed)
    mime_type = _take_clean(record, "mime_type", consumed)
    size = _take_count(record, "total_bytes", consumed)
    conn_uids_raw = _take(record, "conn_uids", consumed)
    conn_uids = _host_list(conn_uids_raw, "conn_uids")

    payload = _common_payload(contract, pin, observed_ms)
    if tx_hosts:
        payload["src_endpoint"] = {"ip": tx_hosts[0]}
    if rx_hosts:
        payload["dst_endpoint"] = {"ip": rx_hosts[0]}
    payload["initiator_id"] = 0

    file_extension: dict[str, Any] = {
        "tx_hosts": tx_hosts,
        "rx_hosts": rx_hosts,
    }
    if fuid:
        file_extension["fuid"] = fuid
    if name:
        file_extension["name"] = name
    if mime_type:
        file_extension["mime_type"] = mime_type
    if size is not None:
        file_extension["size"] = size
    if conn_uids_raw is not None:
        file_extension["conn_uids"] = conn_uids
    hashes: dict[str, Any] = {}
    for algorithm in ("md5", "sha1", "sha256"):
        digest = _take_clean(record, algorithm, consumed)
        if digest:
            hashes[algorithm] = digest
    if hashes:
        file_extension["hashes"] = hashes
    payload["probe"] = {"file": file_extension}
    return payload


_ZEEK_MAPPERS = {
    "conn": _map_conn,
    "dns": _map_dns,
    "http": _map_http,
    "ssl": _map_ssl,
    "files": _map_files,
}


# -- Suricata mapper ---------------------------------------------------------


def _map_alert(
    record: Mapping[str, Any],
    pin: EventTypePin,
    contract: Contract,
    consumed: set[str],
    flow_id: str | None,
) -> dict[str, Any]:
    observed_ms = _eve_ms(record)
    _consume(record, "timestamp", consumed)
    _consume_envelope_value(record, "community_id", consumed)
    _consume(record, "flow_id", consumed)
    _consume(record, "event_type", consumed)
    alert = _get(record, "alert")
    if not isinstance(alert, Mapping):
        raise MappingError("EVE alert record lacks alert object")
    signature_id = _int_like(alert.get("signature_id"))
    signature = _clean_str(alert.get("signature"))
    if signature_id is None or signature_id < 0:
        raise MappingError("EVE alert lacks signature_id")
    if not signature:
        raise MappingError("EVE alert lacks signature")
    if not flow_id:
        raise MappingError("EVE alert lacks flow_id")
    consumed.add("alert.signature")
    consumed.add("alert.signature_id")

    payload = _common_payload(
        contract, pin, observed_ms, severity_id=_alert_severity(alert, consumed)
    )
    payload["finding_info"] = {
        "uid": f"suricata:{flow_id}:{signature_id}",
        "title": signature,
    }

    src_ip = _clean_str(_get(record, "src_ip"))
    dst_ip = _clean_str(_get(record, "dest_ip"))
    src_port = _endpoint_port(record, "src_port", consumed)
    dst_port = _endpoint_port(record, "dest_port", consumed)
    if src_ip:
        _consume(record, "src_ip", consumed)
        payload["src_endpoint"] = _endpoint(src_ip, src_port)
    elif src_port is not None:
        raise MappingError("EVE alert has src_port without src_ip")
    if dst_ip:
        _consume(record, "dest_ip", consumed)
        payload["dst_endpoint"] = _endpoint(dst_ip, dst_port)
    elif dst_port is not None:
        raise MappingError("EVE alert has dest_port without dest_ip")

    probe: dict[str, Any] = {"signature_id": signature_id}
    rev = _int_like(alert.get("rev"))
    if rev is not None and rev >= 0:
        probe["rev"] = rev
        consumed.add("alert.rev")
    category = _clean_str(alert.get("category"))
    if category:
        probe["category"] = category
        consumed.add("alert.category")
    action = _clean_str(alert.get("action"))
    if action:
        probe["action"] = action
        consumed.add("alert.action")
    alert_payload = alert.get("payload")
    if isinstance(alert_payload, str) and alert_payload not in ("", "-"):
        probe["payload"] = alert_payload
        consumed.add("alert.payload")
    _put_probe(payload, "suricata", probe)
    return payload


def _alert_severity(alert: Mapping[str, Any], consumed: set[str]) -> int:
    raw = alert.get("severity")
    value = _int_like(raw)
    if value is not None and 0 <= value <= 5:
        consumed.add("alert.severity")
        return value
    return 0


def _endpoint_port(
    record: Mapping[str, Any], field: str, consumed: set[str]
) -> int | None:
    raw = record.get(field)
    if raw is None:
        return None
    port = _port(raw)
    if port is not None:
        consumed.add(field)
    return port


# -- helpers -----------------------------------------------------------------


def _get(record: Mapping[str, Any], path: str, default: Any = None) -> Any:
    current: Any = record
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return default
        current = current[part]
    return current


def _take(record: Mapping[str, Any], path: str, consumed: set[str]) -> Any:
    value = _get(record, path, _MISSING)
    if value is _MISSING:
        return None
    consumed.add(path)
    return value


def _take_clean(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> str | None:
    """Take a string field; a wrong-typed value stays auditable in ``unmapped``."""
    value = _take(record, path, consumed)
    text = _clean_str(value)
    if value is not None and not isinstance(value, str):
        consumed.discard(path)
    return text


def _take_number(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> float | int | None:
    value = _take(record, path, consumed)
    number = _number(value)
    if value is not None and number is None:
        consumed.discard(path)
    return number


def _take_count(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> int | None:
    value = _take(record, path, consumed)
    count = _count(value)
    if value is not None and count is None:
        consumed.discard(path)
    return count


def _take_int_like(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> int | None:
    value = _take(record, path, consumed)
    parsed = _int_like(value)
    if value is not None and parsed is None:
        consumed.discard(path)
    return parsed


def _take_bool(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> bool | None:
    value = _take(record, path, consumed)
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    consumed.discard(path)
    return None


def _take_str_list(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> list[str] | None:
    """Take a vector of strings; a malformed list stays auditable in ``unmapped``."""
    value = _take(record, path, consumed)
    if value is None:
        return None
    if not isinstance(value, list):
        consumed.discard(path)
        return None
    result: list[str] = []
    for item in value:
        text = _clean_str(item)
        if text is None:
            consumed.discard(path)
            return None
        result.append(text)
    return result


def _keep_in_unmapped(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> None:
    """Leave a real value in ``unmapped`` when its OCSF slot is unavailable.

    Zeek unset markers (``null``/``""``/``"-"``) are consumed without output
    and never appear in ``unmapped``; every other value must stay auditable.
    """
    value = _get(record, path, _MISSING)
    if value is _MISSING:
        consumed.discard(path)
        return
    if value is None:
        return
    if isinstance(value, str) and value.strip() in ("", "-"):
        return
    consumed.discard(path)


def _consume(record: Mapping[str, Any], path: str, consumed: set[str]) -> None:
    if _get(record, path, _MISSING) is not _MISSING:
        consumed.add(path)


def _consume_envelope_fields(
    record: Mapping[str, Any], consumed: set[str]
) -> None:
    _consume(record, "ts", consumed)
    _consume_envelope_value(record, "uid", consumed)
    _consume_envelope_value(record, "community_id", consumed)


def _consume_envelope_value(
    record: Mapping[str, Any], path: str, consumed: set[str]
) -> None:
    """Consume an envelope field only when the envelope can represent it.

    ``null``/``""``/``"-"`` are Zeek unset markers and count as consumed;
    a non-string value cannot be placed in the envelope, so it stays in
    ``unmapped`` for audit instead of being dropped silently.
    """
    value = _get(record, path, _MISSING)
    if value is _MISSING:
        return
    if value is None or isinstance(value, str):
        consumed.add(path)


def _flatten(
    record: Mapping[str, Any], prefix: str = ""
) -> Iterator[tuple[str, Any]]:
    for key, value in record.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, Mapping):
            yield from _flatten(value, path)
        else:
            yield path, value


def _is_consumed(path: str, consumed: set[str]) -> bool:
    if path in consumed:
        return True
    parts = path.split(".")
    return any(".".join(parts[:index]) in consumed for index in range(1, len(parts)))


def _attach_unmapped(
    payload: dict[str, Any], record: Mapping[str, Any], consumed: set[str]
) -> None:
    unmapped = {
        path: value
        for path, value in _flatten(record)
        if not _is_consumed(path, consumed)
    }
    if unmapped:
        payload["unmapped"] = unmapped


def _put_probe(
    payload: dict[str, Any], domain: str, fields: Mapping[str, Any]
) -> None:
    present = {key: value for key, value in fields.items() if value is not None}
    if not present:
        return
    payload.setdefault("probe", {}).setdefault(domain, {}).update(present)


def _clean_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text in ("", "-"):
        return None
    return text


def _number(value: Any) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def _int_value(
    value: Any, *, minimum: int = 0, maximum: int | None = None
) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < minimum:
        return None
    if maximum is not None and value > maximum:
        return None
    return value


def _count(value: Any) -> int | None:
    return _int_value(value, minimum=0)


def _port(value: Any) -> int | None:
    return _int_value(value, minimum=0, maximum=65535)


def _int_like(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        try:
            return int(value, 10)
        except ValueError:
            return None
    return None


def _sum_counts(first: int | None, second: int | None) -> int | None:
    if first is None or second is None:
        return None
    return first + second


def _first_host(value: Any) -> str | None:
    if isinstance(value, list):
        for item in value:
            host = _clean_str(item)
            if host:
                return host
    return None


def _flow_string(value: Any) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return _clean_str(value)


def _host_list(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise MappingError(f"{label} is not an array")
    hosts: list[str] = []
    for item in value:
        host = _clean_str(item)
        if host is None:
            raise MappingError(f"{label} contains an empty host")
        hosts.append(host)
    return hosts


def _id_endpoints(
    record: Mapping[str, Any], consumed: set[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Extract the Zeek ``id`` 4-tuple from either JSON shape.

    Zeek's JSON formatter flattens nested records into dotted keys
    (``"id.orig_h"``), while the older checked-in fixtures use a nested
    ``"id"`` object. Both shapes flatten to the same source paths, so the
    same ``consumed`` bookkeeping works for either.
    """
    nested = record.get("id")
    id_object = nested if isinstance(nested, Mapping) else None

    def take(name: str) -> Any:
        path = f"id.{name}"
        if id_object is not None and name in id_object:
            consumed.add(path)
            return id_object[name]
        if path in record:
            consumed.add(path)
            return record[path]
        return _MISSING

    src_ip = _clean_str(take("orig_h"))
    dst_ip = _clean_str(take("resp_h"))
    if not src_ip or not dst_ip:
        raise MappingError("record lacks endpoint ip")
    orig_p = take("orig_p")
    resp_p = take("resp_p")
    src_port = None if orig_p is _MISSING else _port(orig_p)
    dst_port = None if resp_p is _MISSING else _port(resp_p)
    # Unset markers are consumed; a wrong-typed/out-of-range port stays in
    # ``unmapped`` instead of being silently dropped.
    if orig_p is not _MISSING and orig_p is not None and src_port is None:
        consumed.discard("id.orig_p")
    if resp_p is not _MISSING and resp_p is not None and dst_port is None:
        consumed.discard("id.resp_p")
    return _endpoint(src_ip, src_port), _endpoint(dst_ip, dst_port)


def _endpoint(ip: str, port: int | None = None) -> dict[str, Any]:
    endpoint: dict[str, Any] = {"ip": ip}
    if port is not None:
        endpoint["port"] = port
    return endpoint


def _normalize_http_url(
    host: str | None, uri: str | None
) -> tuple[dict[str, Any] | None, set[str]]:
    """Build the normalized OCSF ``url`` object from Zeek host/uri.

    Normalization is deliberately conservative and one layer deep:

    * hostnames are lower-cased and IPv6 literals lose their brackets in
      ``hostname`` (``url_string`` keeps them);
    * the default port for the scheme (http 80 / https 443) is removed from
      both ``url_string`` and ``port``;
    * ``path``/``query_string`` are percent-decoded exactly once; a malformed
      escape or invalid UTF-8 leaves the raw component untouched and puts the
      source field into the audit set so the caller preserves it in
      ``unmapped``;
    * ``url_string`` keeps the original percent-encoding (a valid URL) while
      the decoded components stay available for matching.

    The second return value lists source field names that could not be
    normalized losslessly (``uri`` for illegal escapes, ``host`` when an
    absolute URI and the Host header disagree).
    """
    audit: set[str] = set()
    if not host and not uri:
        return None, audit

    scheme = "http"
    authority = host
    remainder = uri
    if uri:
        lowered = uri.lower()
        if lowered.startswith("http://") or lowered.startswith("https://"):
            scheme = lowered.split("://", 1)[0]
            rest = uri[len(scheme) + 3 :]
            cut = len(rest)
            for index, char in enumerate(rest):
                if char in "/?#":
                    cut = index
                    break
            authority = rest[:cut]
            remainder = rest[cut:]
            if host and _authority_key(host, scheme) != _authority_key(
                authority, scheme
            ):
                # The absolute request target wins; the disagreeing Host
                # header must stay auditable.
                audit.add("host")
    if not authority:
        return None, audit

    userinfo, hostname, port = _split_authority(authority)
    hostname = hostname.lower()
    if port is not None and port == _DEFAULT_PORTS.get(scheme):
        port = None

    fragment = ""
    if remainder:
        if "#" in remainder:
            remainder, raw_fragment = remainder.split("#", 1)
            fragment = f"#{raw_fragment}"
        if "?" in remainder:
            path_raw, query_raw = remainder.split("?", 1)
        else:
            path_raw, query_raw = remainder, None
        if not path_raw:
            path_raw = "/"
        elif not path_raw.startswith("/"):
            path_raw = "/" + path_raw
    else:
        path_raw, query_raw = "/", None

    decoded_path = _percent_decode_once(path_raw)
    decoded_query = None if query_raw is None else _percent_decode_once(query_raw)
    if decoded_path is None or (query_raw is not None and decoded_query is None):
        # Illegal escape: keep the raw components and flag the source field.
        audit.add("uri")
    path = path_raw if decoded_path is None else decoded_path
    query = query_raw if decoded_query is None else decoded_query

    displayed_host = f"[{hostname}]" if ":" in hostname else hostname
    prefix = f"{userinfo}@" if userinfo else ""
    netloc = f"{prefix}{displayed_host}"
    if port is not None:
        netloc = f"{netloc}:{port}"
    url_string = f"{scheme}://{netloc}{path_raw}"
    if query_raw is not None:
        url_string = f"{url_string}?{query_raw}"
    url_string = f"{url_string}{fragment}"

    url: dict[str, Any] = {
        "url_string": url_string,
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "path": path,
        "query_string": query,
    }
    return url, audit


def _split_authority(authority: str) -> tuple[str, str, int | None]:
    userinfo, separator, hostport = authority.rpartition("@")
    if not separator:
        userinfo = ""
        hostport = authority
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            raise MappingError("http host has an unterminated IPv6 literal")
        hostname = hostport[1:end]
        rest = hostport[end + 1 :]
        if not rest:
            port = None
        elif rest.startswith(":"):
            port = _authority_port(rest[1:])
        else:
            raise MappingError("http host has data after the IPv6 literal")
    else:
        hostname = hostport
        port = None
        if hostport.count(":") == 1:
            head, tail = hostport.rsplit(":", 1)
            if not tail.isdigit():
                raise MappingError("http host has a non-numeric port")
            hostname = head
            port = _authority_port(tail)
        elif ":" in hostport:
            # Unbracketed IPv6 literal (technically invalid in a Host header,
            # but seen from hand-written clients): no port can be parsed
            # unambiguously, so keep the whole literal as the hostname.
            hostname = hostport
    if not hostname:
        raise MappingError("http host is empty")
    return userinfo, hostname, port


def _authority_port(text: str) -> int:
    if not text or not text.isdigit():
        raise MappingError("http host port is not numeric")
    port = int(text, 10)
    if port > 65535:
        raise MappingError("http host port is out of range")
    return port


def _authority_key(authority: str, scheme: str) -> str:
    try:
        userinfo, hostname, port = _split_authority(authority)
    except MappingError:
        return authority.lower()
    if port is not None and port == _DEFAULT_PORTS.get(scheme):
        port = None
    displayed = f"[{hostname.lower()}]" if ":" in hostname else hostname.lower()
    netloc = f"{displayed}:{port}" if port is not None else displayed
    return f"{userinfo}@{netloc}" if userinfo else netloc


def _percent_decode_once(text: str) -> str | None:
    """Decode one layer of valid ``%HH`` escapes; ``None`` on illegal input.

    ``+`` is not treated as a space (that is form encoding, not URI
    encoding), and escapes are not decoded recursively. UTF-8 byte runs are
    decoded strictly so the result is lossless; invalid escapes or invalid
    UTF-8 return ``None`` and the caller keeps the raw text.
    """
    if "%" not in text:
        return text
    result: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char != "%":
            result.append(char)
            index += 1
            continue
        buffer = bytearray()
        cursor = index
        while cursor < length and text[cursor] == "%":
            if cursor + 2 >= length:
                return None
            pair = text[cursor + 1 : cursor + 3]
            if pair[0] not in _HEX_DIGITS or pair[1] not in _HEX_DIGITS:
                return None
            buffer.append(int(pair, 16))
            cursor += 3
        try:
            result.append(buffer.decode("utf-8"))
        except UnicodeDecodeError:
            return None
        index = cursor
    return "".join(result)


def _http_headers(headers: Any) -> list[dict[str, Any]]:
    """Render raw headers as the OCSF ``http_headers`` array.

    Accepts either an object (legacy writer shape) or an already-OCSF-shaped
    array of ``{"name", "value"}`` objects. Anything else fails the record so
    the raw fallback preserves it instead of dropping it silently.
    """
    if isinstance(headers, Mapping):
        return [_header_entry(name, value) for name, value in headers.items()]
    if isinstance(headers, list):
        result: list[dict[str, Any]] = []
        for item in headers:
            if not isinstance(item, Mapping):
                raise MappingError("http headers array item is not an object")
            if "name" not in item or set(item) - {"name", "value"}:
                raise MappingError(
                    "http headers array item must contain only name/value"
                )
            result.append(_header_entry(item.get("name"), item.get("value")))
        return result
    raise MappingError("http headers is neither an object nor an array")


def _header_entry(name: Any, value: Any) -> dict[str, Any]:
    if not isinstance(name, str) or not name.strip():
        raise MappingError("http header name is not a non-empty string")
    if value is None:
        rendered = None
    elif isinstance(value, str):
        rendered = value
    else:
        rendered = str(value)
    return {"name": name, "value": rendered}


def _first_mime_type(value: Any) -> str | None:
    if isinstance(value, str):
        return _clean_str(value)
    if isinstance(value, list):
        for item in value:
            mime = _clean_str(item)
            if mime:
                return mime
        return None
    if value is None:
        return None
    raise MappingError("resp_mime_types is neither string nor array")


def _dns_answers(answers: Any, ttls: Any) -> list[dict[str, Any]] | None:
    if answers is None:
        return None
    if not isinstance(answers, list):
        raise MappingError("dns answers is not an array")
    ttl_values = ttls if isinstance(ttls, list) else []
    result: list[dict[str, Any]] = []
    for index, item in enumerate(answers):
        rdata = _clean_str(item)
        if rdata is None:
            raise MappingError("dns answer is empty")
        entry: dict[str, Any] = {"rdata": rdata}
        if index < len(ttl_values):
            ttl = _int_like(ttl_values[index])
            if ttl is not None and ttl >= 0:
                entry["ttl"] = ttl
        result.append(entry)
    return result


def _aligned_ttls(answers: Any, ttls: Any) -> list[Any] | None:
    """Return TTLs only when every value maps cleanly onto an answer.

    ``None`` means the whole array must stay in ``unmapped``: a partially
    mapped TTL list would silently drop the values that do not fit.
    """
    if not isinstance(ttls, list) or not isinstance(answers, list):
        return None
    if len(ttls) > len(answers):
        return None
    for value in ttls:
        parsed = _int_like(value)
        if parsed is None or parsed < 0:
            return None
    return ttls


def _zeek_ts(record: Mapping[str, Any]) -> float:
    ts = _number(_get(record, "ts"))
    if ts is None:
        raise MappingError("record lacks numeric ts")
    return float(ts)


def _ms_from_zeek(ts: float) -> int:
    return int(round(ts * 1000.0))


def _zeek_ms(record: Mapping[str, Any]) -> int:
    return _ms_from_zeek(_zeek_ts(record))


def _eve_ms(record: Mapping[str, Any]) -> int:
    raw = _get(record, "timestamp")
    if not isinstance(raw, str) or not raw:
        raise MappingError("EVE record lacks timestamp")
    parsed: datetime | None = None
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
    ):
        try:
            parsed = datetime.strptime(raw, fmt)
            break
        except ValueError:
            continue
    if parsed is None:
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise MappingError("EVE timestamp is not RFC3339") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return _datetime_to_ms(parsed)


def _datetime_to_ms(value: datetime) -> int:
    utc = value.astimezone(timezone.utc)
    return calendar.timegm(utc.timetuple()) * 1000 + utc.microsecond // 1000


def _observed_at(epoch_ms: int) -> str:
    seconds, millis = divmod(epoch_ms, 1000)
    moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + f".{millis:03d}Z"
