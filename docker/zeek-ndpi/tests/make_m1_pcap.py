#!/usr/bin/env python3
"""Generate deterministic M1 nDPI/Zeek regression captures."""

import hashlib
import os
import struct
import sys

CLIENT_IP = bytes([192, 0, 2, 10])
SERVER_IP = bytes([198, 51, 100, 20])
CLIENT_IP6 = bytes.fromhex("20010db8000000000000000000000010")
SERVER_IP6 = bytes.fromhex("20010db8000000000000000000000020")
CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


class PcapWriter:
    def __init__(self, path):
        self._output = open(path, "wb")  # noqa: SIM115
        self._output.write(
            struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        )
        self._seconds = 1700000000
        self._microseconds = 0
        self._ident = 1

    def close(self):
        self._output.close()

    def write(self, frame):
        self._output.write(
            struct.pack(
                "<IIII",
                self._seconds,
                self._microseconds,
                len(frame),
                len(frame),
            )
        )
        self._output.write(frame)
        self._microseconds += 1000
        if self._microseconds >= 1000000:
            self._microseconds -= 1000000
            self._seconds += 1

    def next_ident(self):
        ident = self._ident
        self._ident = (self._ident + 1) & 0xFFFF
        return ident


def ipv4_packet(writer, src_ip, dst_ip, protocol, payload, total_len=None,
                fragment_field=0x4000, ident=None):
    if total_len is None:
        total_len = 20 + len(payload)
    if ident is None:
        ident = writer.next_ident()
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident,
        fragment_field,
        64,
        protocol,
        0,
        src_ip,
        dst_ip,
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ipv6_packet(src_ip, dst_ip, protocol, payload):
    header = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(payload),
        protocol,
        64,
        src_ip,
        dst_ip,
    )
    return header + payload


def ethernet_frame(src_ip, payload, ethertype, vlan=None, trailer=b""):
    src_mac, dst_mac = (
        (CLIENT_MAC, SERVER_MAC)
        if src_ip in (CLIENT_IP, CLIENT_IP6)
        else (SERVER_MAC, CLIENT_MAC)
    )
    vlan_header = b""
    if vlan is not None:
        vlan_header = struct.pack("!HH", 0x8100, vlan)
    return (
        dst_mac
        + src_mac
        + vlan_header
        + struct.pack("!H", ethertype)
        + payload
        + trailer
    )


def network_frame(writer, src_ip, dst_ip, protocol, payload, vlan=None,
                  ipv4_total_len=None, fragment_field=0x4000, ident=None,
                  trailer=b""):
    if len(src_ip) == 16:
        ip = ipv6_packet(src_ip, dst_ip, protocol, payload)
        ethertype = 0x86DD
    else:
        ip = ipv4_packet(
            writer,
            src_ip,
            dst_ip,
            protocol,
            payload,
            total_len=ipv4_total_len,
            fragment_field=fragment_field,
            ident=ident,
        )
        ethertype = 0x0800
    return ethernet_frame(src_ip, ip, ethertype, vlan=vlan, trailer=trailer)


def tcp_segment(src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b"",
                options=b""):
    if len(options) % 4:
        raise ValueError("TCP options must be a multiple of 4 bytes")
    data_offset = ((5 + len(options) // 4) << 4)
    tcp = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset,
        flags,
        65535,
        0,
        0,
    ) + options + payload
    tcp_checksum = checksum(
        l4_pseudo_header(src_ip, dst_ip, 6, len(tcp)) + tcp
    )
    tcp = tcp[:16] + struct.pack("!H", tcp_checksum) + tcp[18:]
    return tcp


def tcp_frame(writer, src_ip, dst_ip, sport, dport, seq, ack, flags,
              payload=b"", vlan=None, ipv4_total_len=None, trailer=b"",
              options=b""):
    tcp = tcp_segment(
        src_ip, dst_ip, sport, dport, seq, ack, flags, payload, options
    )
    return network_frame(
        writer,
        src_ip,
        dst_ip,
        6,
        tcp,
        vlan=vlan,
        ipv4_total_len=ipv4_total_len,
        trailer=trailer,
    )


def udp_frame(writer, src_ip, dst_ip, sport, dport, payload, vlan=None):
    udp = struct.pack("!HHHH", sport, dport, len(payload) + 8, 0) + payload
    udp_checksum = checksum(
        l4_pseudo_header(src_ip, dst_ip, 17, len(udp)) + udp
    )
    if udp_checksum == 0:
        udp_checksum = 0xFFFF
    udp = udp[:6] + struct.pack("!H", udp_checksum) + udp[8:]
    return network_frame(writer, src_ip, dst_ip, 17, udp, vlan=vlan)


def l4_pseudo_header(src_ip, dst_ip, protocol, length):
    if len(src_ip) == 16:
        return src_ip + dst_ip + struct.pack("!I3xB", length, protocol)
    return src_ip + dst_ip + struct.pack("!BBH", 0, protocol, length)


def write_ipv4_fragments(writer, src_ip, dst_ip, protocol, payload,
                         reverse=False):
    ident = writer.next_ident()
    frames = []
    for offset in range(0, len(payload), 16):
        fragment = payload[offset:offset + 16]
        more_fragments = offset + len(fragment) < len(payload)
        if more_fragments and len(fragment) % 8:
            raise ValueError("non-final IPv4 fragment is not 8-byte aligned")
        fragment_field = (0x2000 if more_fragments else 0) | (offset // 8)
        frames.append(
            network_frame(
                writer,
                src_ip,
                dst_ip,
                protocol,
                fragment,
                fragment_field=fragment_field,
                ident=ident,
            )
        )
    if reverse:
        frames.reverse()
    for frame in frames:
        writer.write(frame)


class TcpFlow:
    def __init__(self, writer, client_port, server_port, client_ip=CLIENT_IP,
                 server_ip=SERVER_IP, vlan=None, ipv4_total_len=None,
                 trailer=b"", syn_options=b""):
        self._writer = writer
        self._client_port = client_port
        self._server_port = server_port
        self._client_ip = client_ip
        self._server_ip = server_ip
        self._vlan = vlan
        self._ipv4_total_len = ipv4_total_len
        self._trailer = trailer
        self._syn_options = syn_options
        self._client_seq = 1000 + client_port
        self._server_seq = 5000 + server_port

    def _emit(self, from_client, flags, payload=b"", ack=None, seq=None,
              advance=True, options=b""):
        if from_client:
            src_ip, dst_ip = self._client_ip, self._server_ip
            sport, dport = self._client_port, self._server_port
            sequence = self._client_seq if seq is None else seq
            ack_value = self._server_seq if ack is None else ack
        else:
            src_ip, dst_ip = self._server_ip, self._client_ip
            sport, dport = self._server_port, self._client_port
            sequence = self._server_seq if seq is None else seq
            ack_value = self._client_seq if ack is None else ack

        frame = tcp_frame(
            self._writer,
            src_ip,
            dst_ip,
            sport,
            dport,
            sequence,
            ack_value,
            flags,
            payload,
            vlan=self._vlan,
            ipv4_total_len=self._ipv4_total_len,
            trailer=self._trailer,
            options=options,
        )
        self._writer.write(frame)

        if advance:
            consumed = len(payload) + (1 if flags & 0x03 else 0)
            if from_client:
                self._client_seq = (self._client_seq + consumed) & 0xFFFFFFFF
            else:
                self._server_seq = (self._server_seq + consumed) & 0xFFFFFFFF

    def handshake(self, retransmit_syn=False):
        syn_seq = self._client_seq
        self._emit(True, 0x02, ack=0, options=self._syn_options)
        if retransmit_syn:
            self._emit(
                True, 0x02, ack=0, seq=syn_seq, advance=False,
                options=self._syn_options,
            )
        self._emit(False, 0x12)
        self._emit(True, 0x10)

    def next_client_seq(self):
        return self._client_seq

    def next_server_seq(self):
        return self._server_seq

    def client_data(self, payload, sequence=None, advance=True):
        if sequence is None:
            sequence = self._client_seq
        self._emit(True, 0x18, payload, seq=sequence, advance=advance)

    def server_data(self, payload):
        self._emit(False, 0x18, payload)

    def server_data_at(self, sequence, payload):
        self._emit(False, 0x18, payload, seq=sequence)

    def set_server_seq(self, sequence):
        self._server_seq = sequence & 0xFFFFFFFF

    def close(self):
        self._emit(True, 0x11)
        self._emit(False, 0x10)
        self._emit(False, 0x11)
        self._emit(True, 0x10)


def tls_extension(extension_type, data):
    return struct.pack("!HH", extension_type, len(data)) + data


def tls_client_hello_body(hostname, tls13, dtls=False):
    extensions = []
    if hostname is not None:
        name = hostname.encode("ascii")
        sni_data = (
            struct.pack("!H", len(name) + 3)
            + b"\x00"
            + struct.pack("!H", len(name))
            + name
        )
        extensions.append(tls_extension(0x0000, sni_data))

    if not dtls:
        alpn_protocols = b"\x02h2\x08http/1.1"
        alpn_data = struct.pack("!H", len(alpn_protocols)) + alpn_protocols
        extensions.append(tls_extension(0x0010, alpn_data))

    groups = [0x001D, 0x0017, 0x0018]
    group_data = struct.pack("!H", len(groups) * 2)
    group_data += b"".join(struct.pack("!H", group) for group in groups)
    extensions.append(tls_extension(0x000A, group_data))
    extensions.append(tls_extension(0x000B, b"\x01\x00"))

    signature_algorithms = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501]
    signature_data = struct.pack("!H", len(signature_algorithms) * 2)
    signature_data += b"".join(
        struct.pack("!H", algorithm) for algorithm in signature_algorithms
    )
    extensions.append(tls_extension(0x000D, signature_data))

    if dtls:
        versions = [0xFEFD, 0xFEFF]
    elif tls13:
        versions = [0x0304, 0x0303]
    else:
        versions = [0x0303, 0x0302, 0x0301]
    version_data = bytes([len(versions) * 2]) + b"".join(
        struct.pack("!H", version) for version in versions
    )
    extensions.append(tls_extension(0x002B, version_data))

    cipher_suites = (
        [0x1301, 0x1302, 0x1303, 0xC02F]
        if tls13
        else [0xC02F, 0xC030, 0x009C, 0x009D]
    )
    extension_bytes = b"".join(extensions)
    cipher_bytes = b"".join(
        struct.pack("!H", cipher) for cipher in cipher_suites
    )
    hello_version = 0xFEFD if dtls else 0x0303
    return (
        struct.pack("!H", hello_version)
        + bytes(range(32))
        + b"\x00"
        + struct.pack("!H", len(cipher_bytes))
        + cipher_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(extension_bytes))
        + extension_bytes
    )


def tls_client_hello(hostname, tls13):
    body = tls_client_hello_body(hostname, tls13)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_server_hello(tls13, alpn=None):
    extensions = b""
    cipher = 0x1301 if tls13 else 0xC02F
    session_id = b""
    if tls13:
        extensions = tls_extension(0x002B, struct.pack("!H", 0x0304))
    if alpn is not None:
        # application_layer_protocol_negotiation: one ProtocolName entry.
        # Only the m2a capture asks for it, so m1.pcap stays byte-identical.
        protocol = alpn.encode("ascii")
        name_list = bytes([len(protocol)]) + protocol
        extensions += tls_extension(
            0x0010, struct.pack("!H", len(name_list)) + name_list
        )
    body = (
        struct.pack("!H", 0x0303)
        + bytes(range(32, 64))
        + bytes([len(session_id)])
        + session_id
        + struct.pack("!H", cipher)
        + b"\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


# M2a certificate fixture. nDPI's TLS dissector extracts issuer/subject/validity
# by scanning the DER certificate for its OID and UTCTime patterns; the DER
# below is structurally valid X.509 but its signature bytes are deterministic
# placeholders: neither nDPI nor this regression verifies signatures.
#
# The hostname is www.cloudflare.com (and the flow uses TEST-NET server IP
# 198.51.100.20). nDPI 6.0 adds "Mismatching protocol with server IP address"
# for a Google/Apple/Microsoft/Meta app seen on an IP outside that provider's
# ranges; Cloudflare is not in that check, so the only risk on this flow is the
# self-signed certificate, which keeps the assertion focused and deterministic.
M2A_CERT_COMMON_NAME = "www.cloudflare.com"
M2A_CERT_VALIDITY = (b"230101000000Z", b"240101000000Z")

# A real client's SYN carries TCP options. Beyond realism, nDPI 6.0 flags a SYN
# without options as a mass scanner (NDPI_MALICIOUS_FINGERPRINT, "Massive
# scanner detected (probably zmap)"), which would add risk bit 28 to this flow
# and drown out the self-signed-certificate assertion.
M2A_SYN_OPTIONS = (
    b"\x02\x04\x05\xb4"  # MSS 1460
    b"\x04\x02"  # SACK permitted
    b"\x08\x0a\x00\x00\x00\x00\x00\x00\x00\x00"  # timestamps (tsval/tsecr 0)
    b"\x01"  # NOP
    b"\x03\x03\x07"  # window scale 7
)


def der_length(length):
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def der(tag, content):
    return bytes([tag]) + der_length(len(content)) + content


def der_integer(value):
    encoded = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return der(0x02, encoded)


def der_positive_integer(raw_bytes):
    raw_bytes = raw_bytes.lstrip(b"\x00") or b"\x00"
    if raw_bytes[0] & 0x80:
        raw_bytes = b"\x00" + raw_bytes
    return der(0x02, raw_bytes)


def der_oid(dotted):
    parts = [int(part) for part in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = bytearray([part & 0x7F])
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunk))
    return der(0x06, bytes(body))


def x509_name(common_name):
    attributes = (
        ("2.5.4.6", "US"),
        ("2.5.4.10", "ndpi-zeek"),
        ("2.5.4.3", common_name),
    )
    rdns = b"".join(
        der(0x31, der(0x30, der_oid(oid) + der(0x13, value.encode("ascii"))))
        for oid, value in attributes
    )
    return der(0x30, rdns)


def sha256_rsa_algorithm():
    return der(0x30, der_oid("1.2.840.113549.1.1.11") + der(0x05, b""))


def rsa_public_key_info():
    modulus = hashlib.sha256(b"ndpi-zeek-m2a-cert").digest() * 8
    rsa_key = der(
        0x30,
        der_positive_integer(modulus) + der_integer(65537),
    )
    return der(
        0x30,
        der(0x30, der_oid("1.2.840.113549.1.1.1") + der(0x05, b""))
        + der(0x03, b"\x00" + rsa_key),
    )


def subject_alt_name_extension(hostname):
    general_names = der(0x30, der(0x82, hostname.encode("ascii")))
    extension = der(0x30, der_oid("2.5.29.17") + der(0x04, general_names))
    return der(0xA3, der(0x30, extension))


def self_signed_certificate_der(common_name=M2A_CERT_COMMON_NAME):
    not_before, not_after = M2A_CERT_VALIDITY
    algorithm = sha256_rsa_algorithm()
    name = x509_name(common_name)
    tbs = der(
        0x30,
        der(0xA0, der_integer(2))
        + der_positive_integer(b"\x01")
        + algorithm
        + name
        + der(0x30, der(0x17, not_before) + der(0x17, not_after))
        + name
        + rsa_public_key_info()
        + subject_alt_name_extension(common_name),
    )
    signature = hashlib.sha256(tbs).digest() * 8
    return der(0x30, tbs + algorithm + der(0x03, b"\x00" + signature))


def tls_certificate(certificate_der):
    certificate_list = (
        len(certificate_der).to_bytes(3, "big") + certificate_der
    )
    body = len(certificate_list).to_bytes(3, "big") + certificate_list
    handshake = b"\x0b" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def dtls_client_hello():
    body = tls_client_hello_body(None, tls13=False, dtls=True)
    handshake = (
        b"\x01"
        + len(body).to_bytes(3, "big")
        + b"\x00\x00"
        + b"\x00\x00\x00"
        + len(body).to_bytes(3, "big")
        + body
    )
    return (
        b"\x16\xfe\xfd"
        + b"\x00\x00"
        + b"\x00" * 6
        + struct.pack("!H", len(handshake))
        + handshake
    )


def quic_initial():
    dcid = bytes(range(8))
    scid = bytes(range(8, 16))
    prefix = b"\xC0" + struct.pack("!I", 1)
    prefix += bytes([len(dcid)]) + dcid
    prefix += bytes([len(scid)]) + scid
    prefix += b"\x00"
    remaining = 1200 - len(prefix) - 2
    length = struct.pack("!H", 0x4000 | remaining)
    return prefix + length + b"\x00" * remaining


def smb1_message(command):
    body = bytearray(64)
    body[0:4] = b"\xffSMB"
    struct.pack_into("<H", body, 4, 64)
    body[4] = command
    return len(body).to_bytes(3, "big") + bytes(body)


def dns_query():
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    return header + question


def dns_response():
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    answer = (
        b"\xC0\x0C"
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + bytes([93, 184, 216, 34])
    )
    return header + question + answer


def write_baseline(writer):
    tls12 = TcpFlow(writer, 40001, 443)
    tls12.handshake()
    tls12.client_data(tls_client_hello("www.google.com", tls13=False))
    tls12.server_data(tls_server_hello(tls13=False))
    tls12.close()

    tls13 = TcpFlow(writer, 40002, 443)
    tls13.handshake()
    tls13.client_data(tls_client_hello("www.cloudflare.com", tls13=True))
    tls13.server_data(tls_server_hello(tls13=True))
    tls13.close()

    http = TcpFlow(writer, 40003, 80)
    http.handshake()
    http.client_data(
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: ndpi-zeek-m1\r\n"
        b"Accept: */*\r\n"
        b"\r\n"
    )
    http.server_data(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 2\r\n"
        b"Content-Type: text/plain\r\n"
        b"Connection: close\r\n"
        b"\r\n"
        b"OK"
    )
    http.close()

    writer.write(
        udp_frame(writer, CLIENT_IP, SERVER_IP, 40004, 53, dns_query())
    )
    writer.write(
        udp_frame(writer, SERVER_IP, CLIENT_IP, 53, 40004, dns_response())
    )


def write_edge_cases(writer):
    ipv6_tls = TcpFlow(
        writer,
        41001,
        443,
        client_ip=CLIENT_IP6,
        server_ip=SERVER_IP6,
    )
    ipv6_tls.handshake()
    ipv6_tls.client_data(tls_client_hello("www.google.com", tls13=False))
    ipv6_tls.server_data(tls_server_hello(tls13=False))
    ipv6_tls.close()

    vlan_tls = TcpFlow(writer, 41002, 443, vlan=100)
    vlan_tls.handshake()
    vlan_tls.client_data(tls_client_hello("www.cloudflare.com", tls13=False))
    vlan_tls.server_data(tls_server_hello(tls13=False))
    vlan_tls.close()

    empty_sni = TcpFlow(writer, 41003, 443)
    empty_sni.handshake()
    empty_sni.client_data(tls_client_hello(None, tls13=False))
    empty_sni.server_data(tls_server_hello(tls13=False))
    empty_sni.close()

    smb = TcpFlow(writer, 41004, 445)
    smb.client_data(smb1_message(0x72))
    smb.client_data(smb1_message(0x73))
    smb.client_data(smb1_message(0x75))
    smb.server_data(smb1_message(0x73))
    smb.close()

    writer.write(
        udp_frame(writer, CLIENT_IP, SERVER_IP, 41005, 4443, dtls_client_hello())
    )
    writer.write(
        udp_frame(writer, CLIENT_IP, SERVER_IP, 41006, 443, quic_initial())
    )

    half_open = TcpFlow(writer, 41007, 443)
    half_open._emit(True, 0x02, ack=0)

    long_http = TcpFlow(writer, 41008, 80)
    long_http.handshake(retransmit_syn=True)
    request = (
        b"GET /large HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: ndpi-zeek-long-flow\r\n"
        b"\r\n"
    )
    request_seq = long_http.next_client_seq()
    long_http.client_data(request)
    long_http.client_data(request, sequence=request_seq, advance=False)
    response_a = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 49152\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"\r\n"
        + b"A" * 400
    )
    response_b = b"B" * 400
    response_base = long_http.next_server_seq()
    long_http.server_data_at(response_base + len(response_a), response_b)
    long_http.server_data_at(response_base, response_a)
    long_http.set_server_seq(response_base + len(response_a) + len(response_b))
    for _ in range(96):
        long_http.server_data(b"C" * 512)
    long_http.close()

    write_ipv4_fragments(
        writer,
        CLIENT_IP,
        SERVER_IP,
        17,
        struct.pack("!HHHH", 41009, 53, len(dns_query()) + 8, 0) + dns_query(),
        reverse=True,
    )
    writer.write(
        udp_frame(writer, SERVER_IP, CLIENT_IP, 53, 41009, dns_response())
    )

    tso_http = TcpFlow(writer, 41010, 80, ipv4_total_len=0)
    tso_http.handshake()
    tso_http.client_data(b"GET /tso HTTP/1.1\r\nHost: example.com\r\n\r\n")
    tso_http.server_data(
        b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
    )
    tso_http.close()

    trailing_tls = TcpFlow(writer, 41011, 443, trailer=b"\x00" * 64)
    trailing_tls.handshake()
    trailing_tls.client_data(tls_client_hello("www.google.com", tls13=False))
    trailing_tls.server_data(tls_server_hello(tls13=False))
    trailing_tls.close()

    writer.write(
        udp_frame(writer, CLIENT_IP, SERVER_IP, 41012, 53535, b"\x00" * 12)
    )

    fragmented_http = tcp_segment(
        CLIENT_IP,
        SERVER_IP,
        41013,
        80,
        900000,
        1,
        0x18,
        b"GET /fragmented HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    write_ipv4_fragments(
        writer,
        CLIENT_IP,
        SERVER_IP,
        6,
        fragmented_http,
        reverse=True,
    )


def write_m2a_metadata(writer):
    """TLS 1.2 handshake carrying a self-issued certificate.

    Kept in its own capture so the long-standing m1.pcap stays byte-for-byte
    identical: the writer e2e asserts exactly 31 envelopes from m1.pcap.

    The ServerHello negotiates ALPN "h2" so ndpi_tls_alpn (the negotiated
    value) is observable; the ClientHello offers "h2,http/1.1", which is what
    ndpi_tls_alpn_offered reports. Both are ordinary protocol behaviour on a
    real TLS 1.2 connection and add no risk bit.
    """
    cert_flow = TcpFlow(writer, 42001, 443, syn_options=M2A_SYN_OPTIONS)
    cert_flow.handshake()
    cert_flow.client_data(tls_client_hello(M2A_CERT_COMMON_NAME, tls13=False))
    cert_flow.server_data(tls_server_hello(tls13=False, alpn="h2"))
    cert_flow.server_data(tls_certificate(self_signed_certificate_der()))
    cert_flow.close()


def main(output_dir):
    os.makedirs(output_dir, exist_ok=True)
    empty = PcapWriter(os.path.join(output_dir, "empty.pcap"))
    empty.close()

    writer = PcapWriter(os.path.join(output_dir, "m1.pcap"))
    write_baseline(writer)
    write_edge_cases(writer)
    writer.close()

    m2a = PcapWriter(os.path.join(output_dir, "m2a.pcap"))
    write_m2a_metadata(m2a)
    m2a.close()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
