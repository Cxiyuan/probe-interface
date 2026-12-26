#!/usr/bin/env python3
"""Assert the nDPI columns written by the Zeek M1/M2a regression captures.

``m1`` is the long-standing capture: its connection set and the five original
columns must not change (the writer e2e counts exactly 31 envelopes from it).
``m2a`` is a separate capture with a TLS handshake carrying a deterministic
self-issued certificate, so the certificate columns gain real evidence without
touching the M1 envelope count.
"""

import sys

BASE_FIELDS = [
    "ndpi_master",
    "ndpi_app",
    "ndpi_category",
    "ndpi_confidence",
    "ndpi_guessed",
]

METADATA_FIELDS = [
    "ndpi_risk",
    "ndpi_risk_score",
    "ndpi_risk_names",
    "ndpi_risk_info",
    "ndpi_tls_version",
    "ndpi_tls_cipher",
    "ndpi_sni",
    "ndpi_tls_subject",
    "ndpi_tls_issuer",
    "ndpi_tls_not_before",
    "ndpi_tls_not_after",
    "ndpi_quic_version",
]

FIELDS = BASE_FIELDS + METADATA_FIELDS

STRING_FIELDS = [
    "ndpi_master",
    "ndpi_app",
    "ndpi_category",
    "ndpi_confidence",
    "ndpi_risk_names",
    "ndpi_risk_info",
    "ndpi_tls_version",
    "ndpi_tls_cipher",
    "ndpi_sni",
    "ndpi_tls_subject",
    "ndpi_tls_issuer",
    "ndpi_quic_version",
]

MAX_STRING_BYTES = 512

M1_CASES = {
    40001: {"master": "TLS", "app": "Google"},
    40002: {"master": "TLS", "app": "Cloudflare"},
    40003: {"app": "HTTP"},
    40004: {"app": "DNS"},
    41001: {"master": "TLS", "app": "Google"},
    41002: {"master": "TLS", "app": "Cloudflare"},
    41003: {"master": "Unknown", "app": "TLS"},
    41004: {
        "master": "Unknown",
        "app": "SMBv23",
        "category": "System",
        "confidence": "Match by port",
        "guessed": "T",
    },
    41005: {"master": "Unknown", "app": "DTLS"},
    41006: {"app": "QUIC"},
    41007: {
        "master": "Unknown",
        "app": "TLS",
        "confidence": "Match by port",
        "guessed": "T",
    },
    41008: {"app": "HTTP"},
    41009: {"app": "DNS"},
    41010: {"app": "HTTP"},
    41011: {"master": "TLS", "app": "Google"},
    41012: {
        "master": "Unknown",
        "app": "Unknown",
        "category": "Unspecified",
        "confidence": "Unknown",
        "guessed": "F",
    },
    41013: {"app": "HTTP"},
}

TLS12_EXPECTED = {
    "tls_version": "TLSv1.2",
    "tls_cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
}

# Metadata on the existing m1 flows. None means the optional column must be
# absent (Zeek prints "-" for an unset &optional &log field).
M1_METADATA = {
    40001: dict(
        TLS12_EXPECTED,
        sni="www.google.com",
        quic_version=None,
        tls_subject=None,
        tls_issuer=None,
        tls_not_before=None,
        tls_not_after=None,
        # app=Google on the TEST-NET server IP: nDPI's IP-list check flags
        # NDPI_MISMATCHING_PROTOCOL_WITH_IP (bit 21). The frozen m1 fixture also
        # uses option-less SYNs, which nDPI treats as a scanner fingerprint
        # (NDPI_MALICIOUS_FINGERPRINT, bit 28). Only bit membership is asserted
        # here; the exact mask/score/names are covered by the m2a self-signed
        # certificate flow, whose SYN carries normal TCP options.
        risk_bits=[21],
    ),
    40002: {
        "tls_version": "TLSv1.3",
        "tls_cipher": "TLS_AES_128_GCM_SHA256",
        "sni": "www.cloudflare.com",
        "quic_version": None,
        "tls_subject": None,
    },
    41001: dict(TLS12_EXPECTED, sni="www.google.com"),
    41002: dict(TLS12_EXPECTED, sni="www.cloudflare.com"),
    41003: dict(TLS12_EXPECTED, sni=None, risk_bits=[24]),
    41005: {
        "tls_version": "DTLSv1.2",
        "tls_cipher": None,
        "sni": None,
        "quic_version": None,
    },
    41006: {
        "quic_version": "V-1",
        "tls_version": None,
        "tls_cipher": None,
        "sni": None,
    },
}

M2A_CASES = {
    42001: {
        "master": "TLS",
        "app": "Cloudflare",
        "category": "Web",
        "confidence": "DPI",
        "guessed": "F",
    },
}

M2A_SUBJECT = "C=US, O=ndpi-zeek, CN=www.cloudflare.com"

M2A_METADATA = {
    42001: {
        "tls_version": "TLSv1.2",
        "tls_cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "sni": "www.cloudflare.com",
        "tls_subject": M2A_SUBJECT,
        "tls_issuer": M2A_SUBJECT,
        # pcap epoch 1700000000 is inside the certificate validity window; the
        # fixture uses 2023-01-01 .. 2024-01-01 so no expired/about-to-expire
        # risk can appear as wall-clock time advances.
        "tls_not_before": 1672531200,
        "tls_not_after": 1704067200,
        "quic_version": None,
        # NDPI_TLS_SELFSIGNED_CERTIFICATE is bit 6. HIGH severity scores 100.
        # The SAN matches the SNI, Cloudflare is not covered by nDPI's
        # known-service/unknown-IP check, and the SYN carries TCP options (so
        # the scanner-fingerprint risk does not fire): no other risk bit applies.
        "risk": 64,
        "risk_score": 100,
        "risk_names": "Self-signed Cert",
        "risk_info": M2A_SUBJECT,
    },
}


def read_rows(path):
    fields = None
    rows = []
    with open(path, encoding="utf-8") as log:
        for line in log:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#"):
                continue
            elif line:
                rows.append(dict(zip(fields, line.split("\t"))))
    if fields is None:
        raise SystemExit("conn.log has no #fields line")

    missing = [field for field in FIELDS if field not in fields]
    if missing:
        raise SystemExit(
            f"conn.log missing nDPI fields {missing}; fields={fields}"
        )
    return rows


def check_string_bounds(rows, errors):
    for row in rows:
        port = row.get("id.orig_p", "?")
        for field in STRING_FIELDS:
            value = row.get(field, "-")
            if value in ("-", ""):
                continue
            if len(value.encode("utf-8")) > MAX_STRING_BYTES:
                errors.append(
                    f"client port {port}: {field} exceeds "
                    f"{MAX_STRING_BYTES} bytes"
                )
            if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
                errors.append(
                    f"client port {port}: {field} contains control characters"
                )


def check_metadata(port, values, expected, errors):
    for field, want in expected.items():
        if field in ("risk_bits", "risk_exact"):
            continue

        actual = values[f"ndpi_{field}"]
        if want is None:
            if actual != "-":
                errors.append(
                    f"client port {port}: ndpi_{field}={actual!r}, expected unset"
                )
        elif isinstance(want, int):
            try:
                parsed = int(float(actual))
            except ValueError:
                parsed = None
            if parsed != want:
                errors.append(
                    f"client port {port}: ndpi_{field}={actual!r}, "
                    f"expected {want}"
                )
        elif actual != want:
            errors.append(
                f"client port {port}: ndpi_{field}={actual!r}, "
                f"expected {want!r}"
            )

    try:
        risk = int(values["ndpi_risk"])
    except ValueError:
        risk = -1

    if "risk_exact" in expected and risk != expected["risk_exact"]:
        errors.append(
            f"client port {port}: ndpi_risk={risk}, "
            f"expected {expected['risk_exact']}"
        )

    for bit in expected.get("risk_bits", []):
        if risk < 0 or not risk & (1 << bit):
            errors.append(
                f"client port {port}: ndpi_risk={risk} misses risk bit {bit}"
            )


def validate(rows, cases, metadata):
    errors = []
    by_client_port = {}
    for row in rows:
        try:
            port = int(row["id.orig_p"])
        except (KeyError, ValueError):
            continue
        if port in by_client_port:
            raise SystemExit(f"duplicate conn.log row for client port {port}")
        by_client_port[port] = row

    expected_ports = set(cases)
    actual_ports = set(by_client_port)
    if actual_ports != expected_ports:
        missing = sorted(expected_ports - actual_ports)
        extra = sorted(actual_ports - expected_ports)
        raise SystemExit(
            f"unexpected connection set: missing={missing} extra={extra}"
        )

    check_string_bounds(rows, errors)

    for port, expected in cases.items():
        row = by_client_port[port]
        values = {field: row.get(field, "-") for field in FIELDS}
        print(f"conn.log client_port={port} {values}")

        for field in ("master", "app", "category", "confidence", "guessed"):
            if field in expected and values[f"ndpi_{field}"] != expected[field]:
                errors.append(
                    f"client port {port}: ndpi_{field}="
                    f"{values[f'ndpi_{field}']!r}, expected {expected[field]!r}"
                )

        expected_category = expected.get("category", "classified")
        if (
            expected_category != "Unspecified"
            and values["ndpi_category"] in ("-", "", "Unspecified")
        ):
            errors.append(f"client port {port}: missing nDPI category")

        expected_confidence = expected.get("confidence", "classified")
        if (
            expected_confidence != "Unknown"
            and values["ndpi_confidence"] in ("-", "", "Unknown")
        ):
            errors.append(f"client port {port}: missing nDPI confidence")

        expected_guessed = expected.get("guessed", "F")
        if values["ndpi_guessed"] != expected_guessed:
            errors.append(
                f"client port {port}: ndpi_guessed="
                f"{values['ndpi_guessed']!r}, expected {expected_guessed!r}"
            )

        check_metadata(port, values, metadata.get(port, {}), errors)

    if errors:
        raise SystemExit("\n".join(errors))


def main(path, suite):
    rows = read_rows(path)

    if suite == "m2a":
        if len(rows) != len(M2A_CASES):
            raise SystemExit(
                f"expected {len(M2A_CASES)} connections, got {len(rows)}"
            )
        validate(rows, M2A_CASES, M2A_METADATA)
        print("NDPI::Zeek M2a metadata assertions passed")
        return

    if suite != "m1":
        raise SystemExit(f"unknown suite {suite!r}; use m1 or m2a")

    if len(rows) != len(M1_CASES):
        raise SystemExit(
            f"expected {len(M1_CASES)} connections, got {len(rows)}"
        )
    validate(rows, M1_CASES, M1_METADATA)
    print("NDPI::Zeek M1 pcap assertions passed")


if __name__ == "__main__":
    main(
        sys.argv[1] if len(sys.argv) > 1 else "conn.log",
        sys.argv[2] if len(sys.argv) > 2 else "m1",
    )
