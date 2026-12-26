#!/usr/bin/env python3
"""Generate a deterministic TLS 1.2 capture with a real certificate chain.

The capture is synthesized entirely by this file. No packet capture, key or
certificate material comes from a third party, so the generated pcap and
manifest are covered by this repository's license.

Provenance and determinism:

- The two X.509 certificates are built as DER below from fixed distinguished
  names, serials, validity and RSA public-key bytes. The writer e2e does not
  load Zeek's validate-certs policy, so the deterministic signature bytes only
  have to be well-formed; they are never verified.
- Every packet field that can affect an assertion is fixed (timestamps,
  TCP seq/ack, TLS random/session id, ciphertext filler). Running this script
  twice produces byte-identical output.
- The flow is TLS 1.2 on purpose: TLS 1.3 encrypts the Certificate message, so
  subject/issuer/cert_chain_fps cannot be observed in ssl.log. The writer e2e
  also checks that certificate-less TLS flows keep those columns absent
  instead of fabricating them.

Outputs (in the directory given on the command line):

- cert-tls12.pcap: one TCP flow, client port 42001 -> 443, a full TLS 1.2
  handshake whose server Certificate message carries a leaf + intermediate
  CA chain, followed by one request/response and a clean close.
- cert-tls12.manifest.json: the expected ssl.log values (RFC 2253
  subject/issuer, SHA256 fingerprint chain order, timestamp range) read by
  writer_e2e.py.
"""

import hashlib
import json
import os
import struct
import sys

from make_m1_pcap import PcapWriter, TcpFlow, tls_client_hello

CLIENT_PORT = 42001
SERVER_PORT = 443
SERVER_NAME = "cert-e2e.probe.test"
BASE_TS = 1700000200
TS_RANGE = [float(BASE_TS), float(BASE_TS + 100)]

ORG = "Probe E2E"
COUNTRY = "US"
LEAF_CN = "cert-e2e.probe.test"
CA_CN = "Probe P0-5 Test CA"

OID_COUNTRY = "2.5.4.6"
OID_ORGANIZATION = "2.5.4.10"
OID_COMMON_NAME = "2.5.4.3"
OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"

NOT_BEFORE = b"250101000000Z"
NOT_AFTER = b"350101000000Z"

# Deterministic 2048-bit RSA public key material (test-only, not used for any
# real signature). The high bit of the first byte exercises DER's positive
# INTEGER padding rule.
RSA_MODULUS = bytes([0xC1]) + bytes(
    (index * 7 + 3) & 0xFF for index in range(254)
) + b"\x01"
RSA_EXPONENT = 65537


def _der_length(length):
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _tag(tag, content):
    return bytes([tag]) + _der_length(len(content)) + content


def _sequence(*parts):
    return _tag(0x30, b"".join(parts))


def _set(*parts):
    return _tag(0x31, b"".join(parts))


def _integer(value):
    if isinstance(value, int):
        value = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    value = value.lstrip(b"\x00") or b"\x00"
    if value[0] & 0x80:
        value = b"\x00" + value
    return _tag(0x02, value)


def _oid(dotted):
    parts = [int(part) for part in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body.extend(reversed(chunk))
    return _tag(0x06, bytes(body))


def _utf8(value):
    return _tag(0x0C, value.encode("utf-8"))


def _printable(value):
    return _tag(0x13, value.encode("ascii"))


def _utc_time(value):
    return _tag(0x17, value)


def _null():
    return b"\x05\x00"


def _bit_string(data):
    return _tag(0x03, b"\x00" + data)


def _explicit(number, content):
    return _tag(0xA0 | number, content)


def _rdn(oid, value):
    return _set(_sequence(_oid(oid), value))


def _name(common_name):
    # DER order C, O, CN; RFC 2253 prints the reverse, i.e. "CN=...,O=...,C=US".
    return _sequence(
        _rdn(OID_COUNTRY, _printable(COUNTRY)),
        _rdn(OID_ORGANIZATION, _utf8(ORG)),
        _rdn(OID_COMMON_NAME, _utf8(common_name)),
    )


def _subject_public_key_info():
    rsa_public_key = _sequence(_integer(RSA_MODULUS), _integer(RSA_EXPONENT))
    return _sequence(
        _sequence(_oid(OID_RSA_ENCRYPTION), _null()),
        _bit_string(rsa_public_key),
    )


def _certificate(subject_cn, issuer_cn, serial, signature_label):
    signature_algorithm = _sequence(_oid(OID_SHA256_WITH_RSA), _null())
    tbs_certificate = _sequence(
        _explicit(0, _integer(2)),  # version v3
        _integer(serial),
        signature_algorithm,
        _name(issuer_cn),
        _sequence(_utc_time(NOT_BEFORE), _utc_time(NOT_AFTER)),
        _name(subject_cn),
        _subject_public_key_info(),
    )
    signature = hashlib.sha256(signature_label.encode("ascii")).digest() * 8
    return _sequence(tbs_certificate, signature_algorithm, _bit_string(signature))


LEAF_DER = _certificate(LEAF_CN, CA_CN, 0x1001, "probe-p0-5-leaf")
CA_DER = _certificate(CA_CN, CA_CN, 0x1000, "probe-p0-5-ca")
CERTIFICATES = [LEAF_DER, CA_DER]


def _tls_handshake(message_type, body):
    return bytes([message_type]) + len(body).to_bytes(3, "big") + body


def _tls_record(content_type, body):
    return bytes([content_type]) + struct.pack("!HH", 0x0303, len(body)) + body


def _server_hello():
    body = (
        struct.pack("!H", 0x0303)  # TLS 1.2
        + bytes(range(32, 64))  # server random
        + b"\x00"  # empty session id
        + struct.pack("!H", 0xC02F)  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        + b"\x00"  # null compression
        + struct.pack("!H", 0)  # no extensions
    )
    return _tls_record(0x16, _tls_handshake(2, body))


def _certificate_message(certificates):
    entries = b"".join(
        len(certificate).to_bytes(3, "big") + certificate
        for certificate in certificates
    )
    body = len(entries).to_bytes(3, "big") + entries
    return _tls_record(0x16, _tls_handshake(11, body))


def _server_hello_done():
    return _tls_record(0x16, _tls_handshake(14, b""))


def _client_key_exchange():
    # ECDHE ClientKeyExchange: the point is opaque to the analyzer.
    return _tls_record(0x16, _tls_handshake(16, b"\x04" + bytes(range(32))))


def _change_cipher_spec():
    return _tls_record(20, b"\x01")


def _ciphertext(length, seed):
    return bytes((seed + index * 17) & 0xFF for index in range(length))


def _finished():
    return _tls_record(22, _ciphertext(40, 5))


def _application_data(seed):
    return _tls_record(23, _ciphertext(48, seed))


def write_cert_flow(writer):
    flow = TcpFlow(writer, CLIENT_PORT, SERVER_PORT)
    flow.handshake()
    flow.client_data(tls_client_hello(SERVER_NAME, tls13=False))
    flow.server_data(_server_hello())
    flow.server_data(_certificate_message(CERTIFICATES))
    flow.server_data(_server_hello_done())
    flow.client_data(_client_key_exchange())
    # ChangeCipherSpec + Finished in both directions: Zeek raises
    # ssl_established as soon as both sides are encrypted and logs ssl.log
    # there (not only at connection teardown).
    flow.client_data(_change_cipher_spec())
    flow.client_data(_finished())
    flow.server_data(_change_cipher_spec())
    flow.server_data(_finished())
    flow.client_data(_application_data(7))
    flow.server_data(_application_data(9))
    flow.close()


def manifest():
    return {
        "client_port": CLIENT_PORT,
        "server_port": SERVER_PORT,
        "server_name": SERVER_NAME,
        "tls_version": "TLSv12",
        "ts_range": TS_RANGE,
        "cert_chain_length": len(CERTIFICATES),
        "subject": f"CN={LEAF_CN},O={ORG},C={COUNTRY}",
        "issuer": f"CN={CA_CN},O={ORG},C={COUNTRY}",
        "cert_chain_fps_sha256": [
            hashlib.sha256(certificate).hexdigest()
            for certificate in CERTIFICATES
        ],
    }


def main(output_dir):
    os.makedirs(output_dir, exist_ok=True)
    writer = PcapWriter(
        os.path.join(output_dir, "cert-tls12.pcap"),
        start_seconds=BASE_TS,
    )
    write_cert_flow(writer)
    writer.close()

    path = os.path.join(output_dir, "cert-tls12.manifest.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(manifest(), handle, indent=2, sort_keys=True)
        handle.write("\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
