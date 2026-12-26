#!/usr/bin/env python3
"""SPK-01 writer end-to-end test. CI only: .github/workflows/zeek-writer.yml.

Real data path under test:

    Zeek 9.0.2 image (nDPI + PROBE_UDS plugins)
      -> PROBE_UDS WriterBackend -> probe-connector UDS -> mock Kafka sink

Scenarios:
  1. Plugin discovery and non-root use of the image: `zeek -N` (as the
     unprivileged CI user) lists NDPI::Zeek and PROBE::UDSWriter.
  2. nDPI M1 pcap regression via the image's run_m1_pcap.sh, unchanged.
  3. Healthy pcap: real Zeek reads m1.pcap as a non-root container user and
     routes conn/http/dns/ssl/files to the connector. The connector publishes
     valid envelopes to the mock Kafka sink; no ASCII conn/http/dns/ssl/files
     logs exist; observed_at is computed from the original Zeek `ts` (epoch
     seconds); the five ndpi_* fields survive writer -> connector -> sink.
     community_id is Zeek Community ID v1 (seed 0, base64 default) on every
     conn envelope; ssl/http/dns envelopes of the same uid carry the exact
     same value and use it as the partition key. files.log has no flow of its
     own: its envelopes must stay community_id=null with the fallback key (no
     fabricated value). The timer stream without a Community ID is checked the
     same way. QUIC: the quic.log header must expose the wired community_id
     column; a row, if the synthetic Initial produces one, must match its conn
     envelope. A real QUIC handshake capture is deferred to P1-2.
  4. Suricata alert path: a real EVE alert reaches the second topic, so both
     Kafka topics have valid envelopes.
  5. Connector restart: a long-lived Zeek timer keeps producing records while
     the connector is down; the bounded in-memory queue retains them and every
     timer seq arrives after reconnect (duplicates are allowed by design).
  6. KAFKA_UNAVAILABLE: the connector's mock probe file forces C; the writer
     stops writing, audits event=kafka_unavailable / c_state_drop_new, nothing
     new reaches Kafka, then recovers from the control state file and resumes
     with a deliberate seq gap (no disk cache, SPK-04 deferred).
  7. notice.log stays on the ASCII writer: a real notice is raised by the
     timer script but is never attached to PROBE_UDS or published.

Delivery is at-least-once (DESIGN §11.3): a payload the connector already
published but did not ACK is resent on the next connection, and the connector
assigns a new event_id to every frame. The e2e therefore asserts delivery,
ordering and payload content, never event_id uniqueness or dedupe.

The script never builds or runs anything locally; it is the CI orchestrator.
"""

import argparse
import base64
import calendar
import hashlib
import ipaddress
import itertools
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime

ZEEK_TOPIC = "probe.zeek.v1"
ALERT_TOPIC = "probe.suricata.alert.v1"
PROBE_ID = "probe-writer-e2e"
ROUTED_STREAMS = ("conn", "http", "dns", "ssl", "files")
ROUTED_ASCII_LOGS = tuple(stream + ".log" for stream in ROUTED_STREAMS)
NDPI_FIELDS = (
    "ndpi_master",
    "ndpi_app",
    "ndpi_category",
    "ndpi_confidence",
    "ndpi_guessed",
)
NDPI_EXPECTED = {
    40001: {
        "ndpi_master": "TLS",
        "ndpi_app": "Google",
        "ndpi_category": "Web",
        "ndpi_confidence": "DPI",
    },
    40002: {
        "ndpi_master": "TLS",
        "ndpi_app": "Cloudflare",
        "ndpi_category": "Web",
        "ndpi_confidence": "DPI",
    },
    40003: {
        "ndpi_master": "Unknown",
        "ndpi_app": "HTTP",
        "ndpi_category": "Web",
        "ndpi_confidence": "DPI",
    },
    40004: {
        "ndpi_master": "Unknown",
        "ndpi_app": "DNS",
        "ndpi_category": "Network",
        "ndpi_confidence": "DPI",
    },
}
TIMER_NOTICE = "writer e2e notice must stay on the ASCII notice.log"
RFC3339_MS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d{3})Z$")
# Zeek Community ID v1 with the default base64 pass over the SHA1 digest.
COMMUNITY_ID_RE = re.compile(r"^1:[A-Za-z0-9+/]{27}=$")
PROTO_NUMBERS = {"tcp": 6, "udp": 17}
# Fixed distribution of the deterministic M1 pcap (see check_pcap_records).
STREAM_ENVELOPES = {
    "zeek.conn": 17,
    "zeek.ssl": 7,
    "zeek.http": 3,
    "zeek.dns": 2,
    "zeek.files": 2,
}
FLOW_STREAMS = ("zeek.ssl", "zeek.http", "zeek.dns")


class E2EFailure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise E2EFailure(message)


def log(message):
    print(message, flush=True)


def run(cmd, timeout=300):
    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise E2EFailure(
            f"command failed (rc={result.returncode}): "
            f"{' '.join(cmd)}\n{result.stdout}"
        )
    return result.stdout


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def read_json_lines(path):
    records = []
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


def wait_for(predicate, timeout, what):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(0.05)
    raise E2EFailure(f"timed out waiting for {what} (last={last!r})")


def read_state(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle).get("state")
    except (OSError, ValueError):
        return None


def wait_state(path, expected, timeout=15.0):
    wait_for(lambda: read_state(path) == expected, timeout,
             f"connector state {expected} in {path}")


def pick_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def http_get(port, path):
    url = f"http://127.0.0.1:{port}{path}"
    with urllib.request.urlopen(url, timeout=3) as response:
        return response.status, response.read().decode("utf-8")


def write_connector_config(root, health_port):
    config = {
        "probe_id": PROBE_ID,
        "log": {"level": "info"},
        "inputs": {
            "zeek": {
                "socket": os.path.join(root, "zeek-log.sock"),
                "ack_every_frames": 1,
                "ack_interval_ms": 0,
            },
            "suricata": {"socket": os.path.join(root, "suricata-eve.sock")},
        },
        "queue": {"capacity": 64},
        "kafka": {
            "mode": "mock",
            "mock": {
                "dir": os.path.join(root, "mock-kafka"),
                "partitions": 2,
                "probe_file": os.path.join(root, "mock-kafka.status"),
            },
        },
        "retry": {"max_attempts": 2, "initial_backoff_ms": 5, "max_backoff_ms": 20},
        "control": {
            "state_file": os.path.join(root, "connector-state.json"),
            "socket": os.path.join(root, "connector.ctl"),
            "heartbeat_ms": 200,
        },
        "probe": {
            "interval_ms": 50,
            "failure_threshold": 2,
            "failure_window_ms": 300000,
            "recovery_successes": 2,
            "recovery_stable_ms": 0,
        },
        "health": {"host": "127.0.0.1", "port": health_port},
        "shutdown": {"drain_timeout_ms": 2000},
    }
    path = os.path.join(root, "connector.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.write("\n")
    return config, path


class Connector:
    """Real probe-connector process, mock Kafka sink, control state file."""

    def __init__(self, root, binary):
        self.root = root
        self.binary = binary
        self.health_port = pick_free_port()
        self.config, self.config_path = write_connector_config(root, self.health_port)
        self.state_file = self.config["control"]["state_file"]
        self.mock_dir = self.config["kafka"]["mock"]["dir"]
        self.probe_file = self.config["kafka"]["mock"]["probe_file"]
        self.log_path = os.path.join(root, "connector.log")
        self.process = None

    def sink(self, topic):
        return os.path.join(self.mock_dir, topic + ".ndjson")

    def start(self):
        check(self.process is None or self.process.poll() is not None,
              "connector is already running")
        with open(self.log_path, "ab") as log_file:
            started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            log_file.write(f"\n===== start {started} =====\n".encode())
            self.process = subprocess.Popen(
                [self.binary, "--config", self.config_path],
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise E2EFailure(
                    "connector exited during startup "
                    f"(rc={self.process.returncode}); log:\n{self.log_tail()}"
                )
            try:
                status, body = http_get(self.health_port, "/api/v1/health")
                if status == 200 and json.loads(body).get("state") == "A":
                    return
            except (OSError, ValueError):
                pass
            time.sleep(0.05)
        raise E2EFailure(
            f"connector did not become healthy/A; log:\n{self.log_tail()}"
        )

    def wait_state(self, expected, timeout=15.0):
        wait_state(self.state_file, expected, timeout=timeout)

    def stop(self, expect_clean=True):
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                code = self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                code = -9
            check(not expect_clean or code == 0,
                  "connector exited with "
                  f"{code} on SIGTERM; log:\n{self.log_tail()}")
        self.process = None

    def log_text(self):
        return read_text(self.log_path)

    def log_tail(self, lines=120):
        return "\n".join(self.log_text().splitlines()[-lines:])

    def health(self):
        status, body = http_get(self.health_port, "/api/v1/health")
        check(status == 200, f"health endpoint returned {status}")
        return json.loads(body)


class Docker:
    """Small wrapper for the image under test; logs are the audit trail."""

    def __init__(self, image, root):
        self.image = image
        self.root = root
        self.timer_name = f"probe-writer-e2e-timer-{os.getpid()}"

    def run(self, args, timeout=300):
        return run(["docker", "run"] + args, timeout=timeout)

    def plugins(self, uid, gid):
        return self.run(
            [
                "--rm",
                "--user", f"{uid}:{gid}",
                "-e", "HOME=/tmp",
                "--entrypoint", "zeek",
                self.image,
                "-N",
            ],
            timeout=120,
        )

    def run_pcap(self, uid, gid):
        run_dir = os.path.join(self.root, "run")
        os.makedirs(run_dir, exist_ok=True)
        os.makedirs(os.path.join(self.root, "home"), exist_ok=True)
        return self.run(
            [
                "--rm",
                "--user", f"{uid}:{gid}",
                "-v", self.root + ":/work",
                "-w", "/work/run",
                "-e", "HOME=/work/home",
                "--entrypoint", "zeek",
                self.image,
                "-C",
                "-r", "/work/pcap/m1.pcap",
                "/opt/zeek-ndpi/scripts/main.zeek",
                "/opt/zeek-ndpi/scripts/probe-writer.zeek",
                "ProbeWriter::socket_path=/work/zeek-log.sock",
                "ProbeWriter::state_file=/work/connector-state.json",
                "ProbeWriter::flush_timeout_ms=5000",
                "ProbeWriter::audit_interval_ms=0",
            ],
            timeout=180,
        )

    def m1_regression(self):
        return self.run(
            [
                "--rm",
                "--entrypoint", "/opt/zeek-ndpi/tests/run_m1_pcap.sh",
                self.image,
            ],
            timeout=300,
        )

    def start_timer(self, uid, gid):
        # Zeek captures on lo as root inside the container: the non-root
        # guarantees are covered by the pcap run and `zeek -N` above.
        timer_dir = os.path.join(self.root, "timer")
        os.makedirs(timer_dir, exist_ok=True)
        self.run(
            [
                "-d",
                "--name", self.timer_name,
                "--user", f"{uid}:{gid}",
                "--cap-add", "NET_RAW",
                "--cap-add", "NET_ADMIN",
                "-v", self.root + ":/work",
                "-w", "/work/timer",
                "-e", "HOME=/work/home",
                "--entrypoint", "zeek",
                self.image,
                "-i", "lo",
                "/opt/zeek-ndpi/tests/writer-e2e/timer.zeek",
                "WriterE2E::socket_path=/work/zeek-log.sock",
                "WriterE2E::state_file=/work/connector-state.json",
                "WriterE2E::state_poll_ms=100",
                "WriterE2E::flush_timeout_ms=1000",
                "WriterE2E::audit_interval_ms=0",
            ],
            timeout=60,
        )
        # The timer must stay up; a startup error would otherwise look like a
        # timeout much later.
        for _ in range(50):
            if not self.running():
                break
            if "PROBE_UDS writer attached: stream=dns" in self.logs():
                return
            time.sleep(0.1)
        raise E2EFailure(f"timer Zeek did not start; logs:\n{self.logs()}")

    def running(self):
        result = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", self.timer_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        return result.returncode == 0 and result.stdout.strip() == "true"

    def logs(self):
        return self.container_logs()

    def container_logs(self, name=None):
        result = subprocess.run(
            ["docker", "logs", name or self.timer_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        return result.stdout

    def start_default_entrypoint(self):
        # Smoke the stock entrypoint: it must load probe-writer.zeek with the
        # documented default /run/probe paths and create /run/probe/egress.
        # The data-plane runs below override the socket, so this is the only
        # check of the defaults. Zeek captures on lo as root in the container;
        # non-root pcap/`zeek -N` coverage is elsewhere in this script.
        name = f"{self.timer_name}-defaults"
        self.run(
            [
                "-d",
                "--name", name,
                "--cap-add", "NET_RAW",
                "--cap-add", "NET_ADMIN",
                "-e", "ZEEK_IFACE=lo",
                "-e", "HOME=/tmp",
                "--entrypoint", "/usr/local/bin/zeek-ndpi-entrypoint",
                self.image,
            ],
            timeout=60,
        )
        try:
            wait_for(
                lambda: "ProbeWriter: dns -> PROBE_UDS /run/probe/zeek-log.sock"
                in self.container_logs(name),
                20.0,
                "default writer path from the entrypoint",
            )
            run(["docker", "exec", name, "test", "-d", "/run/probe/egress"],
                timeout=60)
        finally:
            subprocess.run(
                ["docker", "rm", "-f", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

    def wait_log(self, needle, timeout, what):
        return wait_for(lambda: needle in self.logs(), timeout, what)

    def stop_timer(self, timeout=20):
        result = subprocess.run(
            ["docker", "stop", "-t", str(timeout), self.timer_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        logs = self.logs()
        check(result.returncode == 0,
              f"docker stop failed: {result.stdout}\n{logs}")
        return logs

    def remove_timer(self):
        subprocess.run(
            ["docker", "rm", "-f", self.timer_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def views(envelope):
    """Record views after writer -> connector: payload.unmapped (future OCSF
    mapper, FEAT-05) or the current raw fallback."""
    out = []
    payload = envelope.get("payload")
    if isinstance(payload, dict):
        unmapped = payload.get("unmapped")
        if isinstance(unmapped, dict):
            out.append(("payload.unmapped", unmapped))
    raw = envelope.get("raw")
    if isinstance(raw, dict):
        out.append(("raw", raw))
    return out


def record_view(envelope):
    """The raw/unmapped view that carries the Zeek record's own ts."""
    for _, view in views(envelope):
        if isinstance(view, dict) and "ts" in view:
            return view
    return None


def flow_tuple(view):
    """id.orig_h/orig_p/resp_h/resp_p, tolerating dotted or nested shapes."""
    orig_h = view.get("id.orig_h")
    orig_p = view.get("id.orig_p")
    resp_h = view.get("id.resp_h")
    resp_p = view.get("id.resp_p")
    ident = view.get("id")
    if isinstance(ident, dict):
        if orig_h is None:
            orig_h = ident.get("orig_h")
        if orig_p is None:
            orig_p = ident.get("orig_p")
        if resp_h is None:
            resp_h = ident.get("resp_h")
        if resp_p is None:
            resp_p = ident.get("resp_p")
    return orig_h, orig_p, resp_h, resp_p


def community_id_v1(orig_h, orig_p, resp_h, resp_p, proto_num, seed=0):
    """Independent Zeek Community ID v1 (src/communityid.bif in Zeek 9.0.2).

    The endpoint with the lower address (then lower port) is hashed first, so
    a Zeek direction flip does not change the value.
    """
    orig = ipaddress.ip_address(orig_h)
    resp = ipaddress.ip_address(resp_h)
    check(orig.version == resp.version,
          f"mixed address families in community id input: {orig_h}/{resp_h}")
    orig_p = int(orig_p)
    resp_p = int(resp_p)
    src, dst = orig.packed, resp.packed
    if (int(orig), orig_p) > (int(resp), resp_p):
        src, dst = dst, src
        orig_p, resp_p = resp_p, orig_p
    buf = (
        struct.pack("!H", seed)
        + src
        + dst
        + bytes((proto_num, 0))
        + struct.pack("!HH", orig_p, resp_p)
    )
    digest = hashlib.sha1(buf).digest()
    return "1:" + base64.b64encode(digest).decode("ascii")


def read_ascii_log(path):
    """(fields, rows) of a Zeek ASCII log; ([], []) when the file is absent."""
    fields = []
    rows = []
    for line in read_text(path).splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line.startswith("#") or not line:
            continue
        elif fields:
            rows.append(dict(zip(fields, line.split("\t"))))
    return fields, rows


def parse_observed_ms(text):
    match = RFC3339_MS.match(text or "")
    check(match is not None, f"invalid observed_at: {text!r}")
    base = calendar.timegm(
        datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S").timetuple()
    )
    return base * 1000 + int(match.group(2))


def validate_zeek_envelope(wrapper):
    check(isinstance(wrapper, dict), "mock Kafka line is not an object")
    envelope = wrapper.get("value")
    check(isinstance(envelope, dict),
          f"mock Kafka wrapper has no envelope: {wrapper!r}")
    check(wrapper.get("topic") == ZEEK_TOPIC,
          f"wrong topic: {wrapper.get('topic')!r}")
    partition = wrapper.get("partition")
    check(isinstance(partition, int) and 0 <= partition < 2,
          f"invalid partition: {partition!r}")
    check(isinstance(wrapper.get("offset"), int) and wrapper["offset"] >= 0,
          f"invalid offset: {wrapper.get('offset')!r}")
    check(isinstance(wrapper.get("timestamp_ms"), int) and wrapper["timestamp_ms"] > 0,
          f"invalid record timestamp_ms: {wrapper.get('timestamp_ms')!r}")
    key = wrapper.get("key")
    check(isinstance(key, str) and key, "missing partition key")

    check(envelope.get("probe_id") == PROBE_ID, "wrong probe_id")
    check(envelope.get("source") == "zeek", "wrong source")
    check(envelope.get("event_version") == "1.0.0", "wrong event_version")
    event_type = envelope.get("event_type")
    check(isinstance(event_type, str) and event_type.startswith("zeek."),
          f"wrong event_type: {event_type!r}")
    event_id = envelope.get("event_id")
    check(isinstance(event_id, str) and event_id, "missing event_id")

    observed_ms = parse_observed_ms(envelope.get("observed_at"))
    typed_view = None
    for _, view in views(envelope):
        if "ts" in view:
            typed_view = view
            break
    check(typed_view is not None, "envelope has no raw/unmapped view with ts")
    ts = typed_view["ts"]
    check(isinstance(ts, (int, float)) and not isinstance(ts, bool),
          f"Zeek ts must stay a JSON number, got {ts!r}")
    check(abs(observed_ms - round(float(ts) * 1000.0)) <= 1,
          f"observed_at {envelope['observed_at']} is not the Zeek ts {ts!r}")
    # pcap generator uses 1700000000 + 1ms per packet; keep the epoch seconds
    # range assertion so a string/format change cannot slip through.
    check(1700000000.0 <= float(ts) < 1700000100.0,
          f"unexpected pcap ts: {ts!r}")

    community_id = envelope.get("community_id")
    if isinstance(community_id, str) and community_id:
        check(key == community_id, "partition key is not community_id")
    else:
        check(key == PROBE_ID + ":" + event_id,
              f"fallback partition key mismatch: {key!r}")
    return envelope, wrapper


def find_conn_by_port(records, port):
    for wrapper in records:
        envelope = wrapper.get("value")
        if not isinstance(envelope, dict) or envelope.get("event_type") != "zeek.conn":
            continue
        for name, view in views(envelope):
            # Zeek's JSON formatter flattens nested records into dotted field
            # names ("id.orig_p"), while a future OCSF mapper may use a nested
            # "id" object. Accept both shapes.
            orig_port = view.get("id.orig_p")
            if orig_port is None:
                ident = view.get("id")
                if isinstance(ident, dict):
                    orig_port = ident.get("orig_p")
            if orig_port == port:
                return name, view, envelope
    return None, None, None


def wait_zeek_records(connector, predicate, timeout, what):
    def probe():
        records = read_json_lines(connector.sink(ZEEK_TOPIC))
        return records if predicate(records) else None

    return wait_for(probe, timeout, what)


def check_community_ids(records):
    """Zeek Community ID v1 on conn/ssl/http/dns, never fabricated elsewhere.

    The value must be genuine Community ID v1 (independently recomputed here
    from the conn record's 5-tuple), identical across the streams of one uid,
    and used as the Kafka partition key. files.log has no single flow and the
    timer stream never had an id: those must stay community_id=null with the
    connector's fallback key.

    Returns uid -> community_id for the conn envelopes.
    """
    counts = {}
    conn_ids = {}
    for wrapper in records:
        envelope = wrapper["value"]
        event_type = envelope.get("event_type")
        counts[event_type] = counts.get(event_type, 0) + 1
        view = record_view(envelope)
        check(view is not None, f"{event_type}: no raw/unmapped view with ts")

        if event_type == "zeek.files":
            check(envelope.get("community_id") is None,
                  "files envelope must not carry a fabricated community_id")
            check(wrapper.get("key") == PROBE_ID + ":" + envelope["event_id"],
                  "files envelope without community_id must use the "
                  f"fallback key, got {wrapper.get('key')!r}")
            continue

        if event_type == "zeek.conn":
            uid = view.get("uid")
            check(isinstance(uid, str) and uid, "conn envelope has no uid")
            community_id = envelope.get("community_id")
            check(isinstance(community_id, str) and community_id,
                  f"conn {uid} envelope has no community_id")
            check(COMMUNITY_ID_RE.match(community_id) is not None,
                  f"conn {uid} community_id {community_id!r} is not a "
                  "base64 Zeek Community ID v1 string")
            proto = PROTO_NUMBERS.get(view.get("proto"))
            check(proto is not None,
                  f"conn {uid} has unexpected proto {view.get('proto')!r}")
            orig_h, orig_p, resp_h, resp_p = flow_tuple(view)
            check(None not in (orig_h, orig_p, resp_h, resp_p),
                  f"conn {uid} has no complete 5-tuple: {view!r}")
            expected = community_id_v1(orig_h, orig_p, resp_h, resp_p, proto)
            check(community_id == expected,
                  f"conn {uid} community_id {community_id!r} is not "
                  f"Community ID v1 of its flow ({expected!r})")
            check(wrapper.get("key") == community_id,
                  f"conn {uid} partition key {wrapper.get('key')!r} is not "
                  "the community_id")
            conn_ids[uid] = community_id

    # Second pass: conn.log is written at connection_state_remove, after the
    # per-transaction http/ssl/dns logs, so a flow record can reach the sink
    # before its conn envelope. Compare only once every uid is known.
    for wrapper in records:
        envelope = wrapper["value"]
        event_type = envelope.get("event_type")
        if event_type not in FLOW_STREAMS:
            continue
        view = record_view(envelope)
        uid = view.get("uid")
        check(isinstance(uid, str) and uid in conn_ids,
              f"{event_type} record uid {uid!r} has no conn envelope")
        community_id = envelope.get("community_id")
        check(community_id == conn_ids[uid],
              f"{event_type} uid {uid} community_id {community_id!r} != "
              f"conn community_id {conn_ids[uid]!r}")
        check(wrapper.get("key") == community_id,
              f"{event_type} uid {uid} partition key "
              f"{wrapper.get('key')!r} is not the community_id")

    check(counts == STREAM_ENVELOPES,
          f"unexpected M1 pcap stream distribution: {counts!r}, "
          f"expected {STREAM_ENVELOPES!r}")
    log("community_id: Zeek Community ID v1 on conn envelopes, copied to ssl/"
        "http/dns per uid, equals Community ID v1 of the 5-tuple, and is the "
        "partition key; files stays unfabricated")
    return conn_ids


def check_quic_log(run_dir, conn_ids):
    """QUIC::Info wiring as seen by the running Zeek.

    The synthetic QUIC Initial in m1.pcap may not produce a quic.log record at
    all. The header of quic.log (the stream is not routed, so its ASCII writer
    stays) is the runtime proof that QUIC::Info carries the column; when the
    analyzer does log the flow, the copied value must match its conn envelope.
    A real QUIC handshake capture stays P1-2 work and is never fabricated here.
    """
    path = os.path.join(run_dir, "quic.log")
    fields, rows = read_ascii_log(path)
    check(fields, f"quic.log missing or headerless: {path}")
    check("community_id" in fields,
          "quic.log #fields lacks community_id (QUIC::Info not wired): "
          f"{fields!r}")
    for row in rows:
        uid = row.get("uid")
        check(uid in conn_ids, f"quic.log uid {uid!r} has no conn envelope")
        check(row.get("community_id") == conn_ids[uid],
              f"quic.log uid {uid} community_id "
              f"{row.get('community_id')!r} != conn {conn_ids[uid]!r}")
    if rows:
        log(f"quic.log: {len(rows)} record(s), community_id matches conn "
            f"({sorted(str(row.get('uid')) for row in rows)})")
    else:
        log("quic.log: header only (the synthetic QUIC Initial produced no "
            "QUIC record); QUIC::Info column wiring asserted, real QUIC e2e "
            "deferred to P1-2")


def check_pcap_records(records):
    checked = 0
    event_types = set()
    for wrapper in records:
        envelope, _ = validate_zeek_envelope(wrapper)
        event_types.add(envelope["event_type"])
        checked += 1

    check("zeek.conn" in event_types, "no conn event reached mock Kafka")
    check("zeek.http" in event_types, "no http event reached mock Kafka")
    check("zeek.dns" in event_types, "no dns event reached mock Kafka")
    check(not any(event_type == "zeek.notice" for event_type in event_types),
          "notice must never be routed to probe.zeek.v1")
    # The M1 pcap is deterministic (17 conn + 3 http + 2 dns + 7 ssl + 2
    # files). Delivery is at-least-once, so a retry would add a record with a
    # new event_id; in a healthy run there is no reconnect and the count must
    # be exact.
    check(checked == 31,
          f"expected 31 envelopes from the fixed M1 pcap, got {checked}")
    log(f"pcap envelopes validated: {checked} records, "
        f"event types {sorted(event_types)}")

    conn_ids = check_community_ids(records)

    # nDPI -> Zeek -> writer -> connector -> mock Kafka: the five raw columns
    # must survive verbatim. Connector main (56b0493) still uses the raw
    # fallback (payload=null); also accept payload.unmapped for the future
    # FEAT-05 mapper.
    for port, expected in NDPI_EXPECTED.items():
        view_name, view, _ = find_conn_by_port(records, port)
        check(view is not None,
              f"no conn record for nDPI client port {port}")
        missing = [field for field in NDPI_FIELDS if field not in view]
        check(not missing,
              f"conn port {port} view {view_name} "
              f"lost nDPI fields {missing}: {view!r}")
        for field, value in expected.items():
            check(view[field] == value,
                  f"port {port} {field}={view[field]!r}, expected {value!r} "
                  f"(view {view_name})")
        check(view["ndpi_guessed"] is False,
              f"port {port} ndpi_guessed={view['ndpi_guessed']!r}")
        log(f"nDPI preserved port={port} view={view_name} "
            f"master={view['ndpi_master']} app={view['ndpi_app']} "
            f"category={view['ndpi_category']} "
            f"confidence={view['ndpi_confidence']} "
            f"guessed={view['ndpi_guessed']}")

    http_records = [w for w in records
                    if w["value"].get("event_type") == "zeek.http"]
    hosts = []
    for wrapper in http_records:
        for _, view in views(wrapper["value"]):
            hosts.append(view.get("host"))
    check("example.com" in hosts,
          f"HTTP host field was not preserved: {hosts!r}")
    dns_records = [w for w in records
                   if w["value"].get("event_type") == "zeek.dns"]
    queries = []
    for wrapper in dns_records:
        for _, view in views(wrapper["value"]):
            queries.append(view.get("query"))
    check("example.com" in queries,
          f"DNS query field was not preserved: {queries!r}")
    return conn_ids


def send_suricata_alert(connector, timestamp):
    path = connector.config["inputs"]["suricata"]["socket"]
    alert = {
        "timestamp": timestamp,
        "event_type": "alert",
        "community_id": "1:writer-e2e",
        "flow_id": 7,
        "alert": {"signature_id": 41001},
    }
    deadline = time.time() + 10.0
    last_error = None
    while time.time() < deadline:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(5.0)
        try:
            client.connect(path)
            client.sendall((json.dumps(alert) + "\n").encode("utf-8"))
            return
        except OSError as exc:
            last_error = exc
            time.sleep(0.02)
        finally:
            client.close()
    raise E2EFailure(f"cannot connect to {path}: {last_error}")


def check_alert_record(connector, timestamp):
    def first_alert():
        items = read_json_lines(connector.sink(ALERT_TOPIC))
        return items if items else None

    records = wait_for(first_alert, 10.0, "suricata alert on mock Kafka")
    wrapper = records[0]
    check(wrapper.get("topic") == ALERT_TOPIC, "wrong alert topic")
    check(wrapper.get("key") == "1:writer-e2e", "wrong alert partition key")
    envelope = wrapper.get("value")
    check(envelope.get("source") == "suricata", "wrong alert source")
    check(envelope.get("event_type") == "suricata.alert", "wrong alert type")
    check(envelope.get("event_version") == "1.0.0", "wrong alert version")
    check(envelope.get("probe_id") == PROBE_ID, "wrong alert probe_id")
    check(isinstance(envelope.get("event_id"), str) and envelope["event_id"],
          "missing alert event_id")
    check(parse_observed_ms(envelope.get("observed_at")) == parse_observed_ms(timestamp),
          "alert observed_at does not match the EVE timestamp")
    log(f"suricata alert envelope validated: topic={wrapper['topic']} "
        f"key={wrapper['key']} observed_at={envelope['observed_at']}")


def timer_seqs(connector):
    seqs = []
    for wrapper in read_json_lines(connector.sink(ZEEK_TOPIC)):
        envelope = wrapper.get("value")
        if not isinstance(envelope, dict) or envelope.get("event_type") != "zeek.dns":
            continue
        for _, view in views(envelope):
            if view.get("note") == "tick" and isinstance(view.get("seq"), int):
                seqs.append(view["seq"])
    return seqs


def wait_timer_seq(connector, minimum, timeout=15.0):
    def enough():
        seqs = timer_seqs(connector)
        return seqs if len(seqs) >= minimum else None

    wait_for(enough, timeout, f"timer stream records (>= {minimum})")


def check_contiguous(seqs, context):
    unique = sorted(set(seqs))
    check(unique, f"{context}: no timer seq delivered")
    gaps = [b for a, b in itertools.pairwise(unique) if b != a + 1]
    check(not gaps, f"{context}: timer seq gaps at {gaps[:10]!r} "
                    f"(unique={unique[:20]!r})")


def check_gap(seqs, context):
    unique = sorted(set(seqs))
    check(len(unique) >= 2, f"{context}: too few timer seq values")
    check(any(b != a + 1 for a, b in itertools.pairwise(unique)),
          f"{context}: expected a seq gap after KAFKA_UNAVAILABLE, "
          f"got {unique[-20:]!r}")


def check_unfabricated_timer_records(connector):
    """The timer stream has no connection, so it never had a Community ID.

    The writer and connector must not invent one, and the partition key must
    fall back to probe_id:event_id.
    """
    checked = 0
    for wrapper in read_json_lines(connector.sink(ZEEK_TOPIC)):
        envelope = wrapper.get("value")
        if not isinstance(envelope, dict) or envelope.get("event_type") != "zeek.dns":
            continue
        for _, view in views(envelope):
            if view.get("note") != "tick":
                continue
            checked += 1
            check(envelope.get("community_id") is None,
                  "timer record without a connection got a fabricated "
                  "community_id")
            check(wrapper.get("key") == PROBE_ID + ":" + envelope.get("event_id"),
                  "timer record without community_id must use the "
                  f"fallback key, got {wrapper.get('key')!r}")
    check(checked > 0, "no timer records to check")
    log("timer records without community_id stay unfabricated "
        f"({checked} checked, fallback key)")


def run_timer_scenarios(docker, connector, root, uid, gid):
    docker.start_timer(uid, gid)

    wait_timer_seq(connector, 5)
    check_unfabricated_timer_records(connector)
    before_restart = timer_seqs(connector)
    log(f"timer stream up: {len(before_restart)} tick records, "
        f"seq max={max(before_restart)}")

    notice_path = os.path.join(root, "timer", "notice.log")
    wait_for(lambda: TIMER_NOTICE in read_text(notice_path), 10.0,
             "ASCII notice.log from the timer Zeek")
    check("stream=notice" not in docker.logs(),
          "PROBE_UDS must not attach to notice.log")
    log("notice stayed on ASCII notice.log; no PROBE_UDS notice stream")

    # --- connector restart: bounded queue keeps records, no seq gap ---------
    connector.stop()
    docker.wait_log("event=connector_stopping", 10.0,
                    "writer audit for CONNECTOR_STOPPING")
    down_baseline = len(timer_seqs(connector))
    time.sleep(1.0)
    logs = docker.logs()
    check("event=connect_failed" in logs,
          f"writer did not audit failed reconnect attempts; logs:\n{logs}")
    down_after = len(timer_seqs(connector))
    check(down_after == down_baseline,
          "connector down but mock Kafka sink changed: "
          f"{down_baseline} -> {down_after}")
    log("connector down: writer kept queueing (connect_failed audited)")

    connector.start()
    deadline = time.time() + 25.0
    while time.time() < deadline:
        if len(timer_seqs(connector)) > down_after:
            break
        time.sleep(0.1)
    check(len(timer_seqs(connector)) > down_after,
          "writer did not resume after the connector restart")
    # The timer ticks every 100 ms and the connector was down for >= 1 s, so
    # at least five records produced while it was down must be replayed from
    # the bounded in-memory queue (exact counts are timing dependent). Wait
    # for the replay to catch up instead of sampling the first record only.
    wait_for(lambda: len(timer_seqs(connector)) >= down_after + 5, 10.0,
             "replay of records queued while the connector was down")
    after_restart = timer_seqs(connector)
    check_contiguous(after_restart, "connector restart")
    log(f"connector restart recovered: {len(after_restart)} records, "
        f"seq max={max(after_restart)}, seq contiguous")

    # --- KAFKA_UNAVAILABLE: stop writing, audit, no cache, then recover ----
    with open(connector.probe_file, "w", encoding="utf-8") as handle:
        handle.write("down\n")
    connector.wait_state("C", timeout=15.0)
    docker.wait_log("event=kafka_unavailable", 15.0,
                    "writer audit for KAFKA_UNAVAILABLE")
    docker.wait_log("event=c_state_drop_new", 15.0,
                    "writer audit for drops in state C")
    time.sleep(0.5)
    c_baseline = len(timer_seqs(connector))
    time.sleep(1.0)
    c_after = len(timer_seqs(connector))
    check(c_after == c_baseline,
          "writer published while Kafka was unavailable: "
          f"{c_baseline} -> {c_after}")
    log("state C: writer dropped and audited new records, "
        f"sink unchanged ({c_baseline})")

    os.remove(connector.probe_file)
    connector.wait_state("A", timeout=15.0)
    docker.wait_log("event=kafka_recovered", 15.0,
                    "writer audit for Kafka recovery")

    def has_seq_gap():
        unique = sorted(set(timer_seqs(connector)))
        return any(b != a + 1 for a, b in itertools.pairwise(unique))

    wait_for(has_seq_gap, 25.0,
             "a post-recovery tick exposing the C seq gap")
    recovered = timer_seqs(connector)
    check_gap(recovered, "KAFKA_UNAVAILABLE recovery")
    log(f"state A recovered: {len(recovered)} records, "
        f"seq gap retained (no disk cache), seq max={max(recovered)}")

    # --- shutdown: final audit, notice never routed ------------------------
    logs = docker.stop_timer()
    check("event=final" in logs,
          f"writer did not emit the final audit on shutdown; logs:\n{logs}")
    check("stream=notice" not in logs, "notice must never be attached")
    all_records = read_json_lines(connector.sink(ZEEK_TOPIC))
    for wrapper in all_records:
        check(TIMER_NOTICE not in json.dumps(wrapper),
              "notice record leaked into probe.zeek.v1")
    log("timer shutdown: final audit present, no notice in probe.zeek.v1")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Zeek image under test")
    parser.add_argument("--connector", required=True, help="path to probe-connector")
    parser.add_argument("--workdir", default=None,
                        help="directory for the temporary run dir (default: system tmp)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary run dir even on success")
    args = parser.parse_args()

    connector_binary = os.path.abspath(args.connector)
    check(os.path.isfile(connector_binary) and os.access(connector_binary, os.X_OK),
          f"probe-connector is not executable: {connector_binary}")
    workdir = os.path.abspath(args.workdir) if args.workdir else None
    if workdir:
        os.makedirs(workdir, exist_ok=True)
    root = tempfile.mkdtemp(prefix="writer-e2e-", dir=workdir)
    uid, gid = os.getuid(), os.getgid()
    log(f"writer e2e root: {root} (uid={uid} gid={gid} image={args.image})")

    connector = Connector(root, connector_binary)
    docker = Docker(args.image, root)
    exit_code = 0
    try:
        # 1. discovery + non-root plugin use
        plugins = docker.plugins(uid, gid)
        log(f"zeek -N as {uid}:{gid}:\n{plugins}")
        check("NDPI::Zeek" in plugins, "zeek -N does not list NDPI::Zeek")
        check("PROBE::UDSWriter" in plugins,
              "zeek -N does not list PROBE::UDSWriter")
        arch = run(["docker", "image", "inspect", "-f", "{{.Architecture}}",
                    args.image]).strip()
        check(arch == "amd64", f"image architecture is {arch!r}, expected amd64")

        # 1b. stock entrypoint: default /run/probe paths and directory creation
        docker.start_default_entrypoint()
        log("default entrypoint: writer attached on /run/probe paths, "
            "/run/probe/egress created")

        # 2. nDPI M1 regression stays green with the writer plugin present
        m1 = docker.m1_regression()
        check("NDPI::Zeek M1 pcap assertions passed" in m1,
              f"nDPI M1 regression failed:\n{m1}")
        log("nDPI M1 pcap regression passed (image unchanged)")

        # 3. real Zeek pcap -> writer -> connector -> mock Kafka
        os.makedirs(os.path.join(root, "pcap"), exist_ok=True)
        run([sys.executable,
             os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "make_m1_pcap.py"),
             os.path.join(root, "pcap")], timeout=60)
        connector.start()
        status, body = http_get(connector.health_port, "/api/v1/health")
        check(status == 200 and json.loads(body)["state"] == "A",
              "connector health is not A before the pcap run")

        zeek_log = docker.run_pcap(uid, gid)
        for line in zeek_log.splitlines():
            if "PROBE_UDS" in line:
                log("pcap zeek: " + line)
        check("PROBE::UDSWriter plugin loaded" in zeek_log,
              f"writer plugin did not load:\n{zeek_log}")
        script_errors = [
            line for line in zeek_log.splitlines()
            if "probe-community-id" in line and "error" in line.lower()
        ]
        check(not script_errors,
              "probe-community-id.zeek reported errors:\n"
              + "\n".join(script_errors))
        for stream in ROUTED_STREAMS:
            check(f"PROBE_UDS writer attached: stream={stream} " in zeek_log,
                  f"writer did not attach to {stream}:\n{zeek_log}")
        for name in ROUTED_ASCII_LOGS:
            path = os.path.join(root, "run", name)
            if not os.path.exists(path):
                continue
            # The base streams create their default ASCII writer before
            # zeek_init can remove it, so a header-only file may exist. No
            # record line (everything starts with '#') may be written.
            lines = [line for line in read_text(path).splitlines() if line.strip()]
            records = [line for line in lines if not line.startswith("#")]
            check(not records,
                  f"routed stream {name} still wrote ASCII records: "
                  f"{records[:3]!r}")
        log("pcap run: all five streams attached, no ASCII records for routed streams")

        def has_baseline(records):
            types = {w.get("value", {}).get("event_type") for w in records}
            if not {"zeek.conn", "zeek.http", "zeek.dns"} <= types:
                return False
            # DNS conn records are flushed at Zeek shutdown; wait for all four
            # nDPI ports so the assertions below never race the pcap tail.
            return all(find_conn_by_port(records, port)[1] is not None
                       for port in NDPI_EXPECTED)

        records = wait_zeek_records(connector, has_baseline, 20.0,
                                    "conn/http/dns envelopes on mock Kafka")
        conn_ids = check_pcap_records(
            read_json_lines(connector.sink(ZEEK_TOPIC)))
        # 3b. QUIC::Info wiring (and a row only if the synthetic Initial logs)
        check_quic_log(os.path.join(root, "run"), conn_ids)

        # 4. both topics: real EVE alert through the connector
        send_suricata_alert(connector, "2026-12-26T01:02:03.456Z")
        check_alert_record(connector, "2026-12-26T01:02:03.456Z")

        # 5+6+7. long-lived timer: reconnect, KAFKA_UNAVAILABLE, notice
        run_timer_scenarios(docker, connector, root, 0, 0)

        log("writer e2e OK: real Zeek -> PROBE_UDS -> connector -> mock Kafka, "
            "nDPI preserved, reconnect recovered, C audited with no cache")
    except (E2EFailure, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        exit_code = 1
        print(f"writer e2e FAILED: {exc}", file=sys.stderr)
    finally:
        timer_logs = docker.logs() if exit_code != 0 else ""
        docker.remove_timer()
        try:
            connector.stop(expect_clean=False)
        except OSError:
            pass
        if exit_code != 0:
            print("--- timer Zeek log (tail) ---", file=sys.stderr)
            print("\n".join(timer_logs.splitlines()[-100:]), file=sys.stderr)
            print("--- connector log (tail) ---", file=sys.stderr)
            print(connector.log_tail(), file=sys.stderr)
            print(f"--- work dir kept for inspection: {root} ---",
                  file=sys.stderr)
        elif args.keep:
            log(f"work dir kept: {root}")
        else:
            shutil.rmtree(root, ignore_errors=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
