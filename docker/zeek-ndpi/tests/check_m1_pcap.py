#!/usr/bin/env python3
"""Assert the nDPI columns written by the Zeek M1/M2a regression captures.

``m1`` is the long-standing capture: its connection set and the five original
columns must not change (the writer e2e counts exactly 31 envelopes from it).
``m2a`` is a separate capture with a TLS handshake carrying a deterministic
self-issued certificate, so the certificate columns gain real evidence without
touching the M1 envelope count. It also negotiates ALPN so both ALPN columns
are observable.

The W34 fingerprint columns (``ndpi_ja3s``/``ndpi_ja3c``/``ndpi_ja4c``/
``ndpi_tls_cert_sha1``/``ndpi_tls_alpn``/``ndpi_tls_alpn_offered``) are checked
for format on every row: when a value is exported it must be a real
fingerprint, never an empty string or an all-zero placeholder.
"""

import re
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

FINGERPRINT_FIELDS = [
    "ndpi_ja3s",
    "ndpi_ja3c",
    "ndpi_ja4c",
    "ndpi_tls_cert_sha1",
    "ndpi_tls_alpn",
    "ndpi_tls_alpn_offered",
]

FIELDS = BASE_FIELDS + METADATA_FIELDS + FINGERPRINT_FIELDS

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
] + FINGERPRINT_FIELDS

MAX_STRING_BYTES = 512

# Fingerprints are exported as lowercase hex: JA3S/JA3C are MD5 (32 digits),
# the certificate digest is SHA-1 (40 digits). ndpi_ja4c carries the JA4 client
# string exactly as nDPI renders it (ja4_client[37]): 36 characters made of the
# JA4_a prefix (protocol, 2-char version, SNI flag, cipher/extension counts,
# first/last ALPN character) plus two 12-hex truncated SHA-256 sections.
HEX32 = re.compile(r"^[0-9a-f]{32}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
JA4_CLIENT = re.compile(
    r"^[tdq](?:13|12|11|10|s3|s2|d1|d2|d3|00)[di][0-9]{2}[0-9]{2}"
    r"[A-Za-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$"
)

FINGERPRINT_FORMATS = {
    "ndpi_ja3s": HEX32,
    "ndpi_ja3c": HEX32,
    "ndpi_ja4c": JA4_CLIENT,
    "ndpi_tls_cert_sha1": HEX40,
}

# nDPI keeps these digests in zero-filled buffers until it observes the
# handshake, so an all-zero value means "not parsed" and must be exported as
# unset instead of as a fake fingerprint.
NONZERO_FINGERPRINTS = ("ndpi_ja3s", "ndpi_ja3c", "ndpi_tls_cert_sha1")

# Shorthand used by the per-flow expectations below.
FORMAT_TOKENS = {"hex32": HEX32, "hex40": HEX40, "ja4": JA4_CLIENT}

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

# W34 fingerprint expectations for the m2a flow. The ServerHello negotiates
# ALPN "h2" and the ClientHello offers "h2,http/1.1"; the handshake also
# carries a certificate, so every column in this table must be populated.
# Only formats are pinned, not the digest values: nDPI sorts the cipher and
# extension lists while computing JA4, so the JA3C pre-image is not the
# canonical ClientHello order and a golden MD5 would freeze that internal
# detail (see src/egress/zeek-ndpi/DESIGN.md).
M2A_FINGERPRINTS = {
    42001: {
        "ja3s": "hex32",
        "ja3c": "hex32",
        "ja4c": "ja4",
        "tls_cert_sha1": "hex40",
        "tls_alpn": "h2",
        "tls_alpn_offered": "h2,http/1.1",
    },
}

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


def check_fingerprints(rows, expected_by_port, errors):
    """Check the W34 TLS fingerprint / ALPN columns.

    Every row goes through the format gate: a value that is present must be a
    real fingerprint in the documented encoding. "Unset" is the only allowed
    way to say "not observed" — never an empty string and never a zero hash
    (the C++ side refuses to assign all-zero digests). The m2a flow then
    asserts the exact ALPN values and that every fingerprint column is present.
    """
    for row in rows:
        port = row.get("id.orig_p", "?")

        for field, pattern in FINGERPRINT_FORMATS.items():
            value = row.get(field, "-")
            if value == "-":
                continue
            if not value:
                errors.append(
                    f"client port {port}: {field} is an empty string, "
                    "expected unset or a fingerprint"
                )
            elif not pattern.match(value):
                errors.append(
                    f"client port {port}: {field}={value!r} is not a valid "
                    f"fingerprint ({pattern.pattern})"
                )
            elif field in NONZERO_FINGERPRINTS and set(value) == {"0"}:
                errors.append(
                    f"client port {port}: {field} is an all-zero placeholder, "
                    "expected unset"
                )

        for field in ("ndpi_tls_alpn", "ndpi_tls_alpn_offered"):
            value = row.get(field, "-")
            if value == "-":
                continue
            if not value or not value.isprintable() or " " in value:
                errors.append(
                    f"client port {port}: {field}={value!r} is not a "
                    "printable protocol name list"
                )

    for port, expected in expected_by_port.items():
        row = next(
            (
                candidate
                for candidate in rows
                if candidate.get("id.orig_p") == str(port)
            ),
            None,
        )
        if row is None:
            # The per-port loop in validate() already reports a missing flow.
            continue

        for field, want in expected.items():
            value = row.get(f"ndpi_{field}", "-")
            if value == "-":
                errors.append(
                    f"client port {port}: ndpi_{field} is unset, "
                    f"expected {want!r}"
                )
                continue

            pattern = FORMAT_TOKENS.get(want)
            if pattern is not None:
                if not pattern.match(value):
                    errors.append(
                        f"client port {port}: ndpi_{field}={value!r} does "
                        f"not match {pattern.pattern}"
                    )
            elif value != want:
                errors.append(
                    f"client port {port}: ndpi_{field}={value!r}, "
                    f"expected {want!r}"
                )


def validate(rows, cases, metadata, fingerprints):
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
    check_fingerprints(rows, fingerprints, errors)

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
        validate(rows, M2A_CASES, M2A_METADATA, M2A_FINGERPRINTS)
        print("NDPI::Zeek M2a metadata assertions passed")
        return

    if suite != "m1":
        raise SystemExit(f"unknown suite {suite!r}; use m1 or m2a")

    if len(rows) != len(M1_CASES):
        raise SystemExit(
            f"expected {len(M1_CASES)} connections, got {len(rows)}"
        )
    validate(rows, M1_CASES, M1_METADATA, {})
    print("NDPI::Zeek M1 pcap assertions passed")


if __name__ == "__main__":
    main(
        sys.argv[1] if len(sys.argv) > 1 else "conn.log",
        sys.argv[2] if len(sys.argv) > 2 else "m1",
    )
