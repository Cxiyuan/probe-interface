#!/usr/bin/env python3
"""Blocking veth end-to-end harness for the probe data path (FEAT-07 / issue #73).

One process, run as root on a Linux CI runner, wires up:

  * a capture veth pair ``g<suffix>`` (generator) / ``c<suffix>`` (probe);
  * a named netns ``n<suffix>`` running the stand-in Zeek consumer;
  * the probe under test (real binary + real JSON config), whose dispatch
    engine creates ``o<suffix>`` / ``i<suffix>`` and moves the peer into the
    netns via ``dispatch.engines.zeek.netns_pidfile``;
  * the real ``probe-connector`` in mock-Kafka mode;
  * fake Zeek/Suricata consumers that only speak veth or read pcap segments.

The scenes assert the flow filter, bidirectional copy, fragment buffering,
malformed rejection, fan-out to Zeek (live veth) and Suricata (spool handoff
pcap), spool rotation/eviction/restart/degradation, the connector envelope
contract, and the FEAT-06b business stop/resume on a fresh connector control
state C (capture/flow/spool/feeds stop without caching, then resume on fresh
A). Failure is reported through the exit code; no assertion is guarded by
``|| true``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from framelib import (
    ETH_P_ALL,
    MAC_CLIENT,
    MAC_SERVER,
    build_malformed_ipv4_frame,
    build_udp_frame,
    build_udp_fragment_pair,
    iter_pcap,
    parse_frame,
)

PROBE_ID = "probe-e2e"
CLIENT_IP = "10.10.0.1"
SERVER_IP = "10.10.0.2"
SERVER_PORT = 10001
DENIED_PORT = 10002
CLIENT_SPORT = 40000
SERVER_SPORT = 40001
FRAG_SPORT = 40002

ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
ZEEK_TOPIC = "probe.zeek.v1"
ALERT_TOPIC = "probe.suricata.alert.v1"

# The blocking gate must produce exactly these passing results (13 pass, 0 skip).
# ``main`` contributes four entries; every other scene contributes one. A scene
# that silently returns without recording its result must fail the run instead
# of shrinking the summary.
EXPECTED_SCENARIO_RESULTS = frozenset({
    "main_filter_fanout_connector",
    "connector_kafka_control_state",
    "dispatch_peer_down_and_recover",
    "slow_reader_no_backpressure",
    "kafka_unreachable_capture_stop",
    "spool_disk_low_degradation",
    "spool_write_error_and_recovery",
    "spool_unavailable_degradation",
    "handoff_unavailable_degradation",
    "spool_restart_partial_cleanup",
    "spool_rotation_budget_eviction",
    "spool_retention_eviction_handoff",
    "spool_queue_budget_drops",
})


class Failure(RuntimeError):
    """A harness assertion or setup step failed."""


def log(message: str) -> None:
    print(message, flush=True)


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def write_json(path: Path, value: object) -> None:
    atomic_write(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    records: list[dict] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue  # last line may still be in flight
                if isinstance(value, dict):
                    records.append(value)
    except FileNotFoundError:
        pass
    return records


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def read_jsonl_strict(path: Path) -> list[dict]:
    """Read a JSONL file, failing on a malformed line instead of skipping it."""
    records: list[dict] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return records
    for number, line in enumerate(lines, start=1):
        text = line.strip()
        if not text:
            continue
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            raise Failure(f"{path}:{number} is not valid JSON: {exc}") from None
        if not isinstance(value, dict):
            raise Failure(f"{path}:{number} is not a JSON object")
        records.append(value)
    return records


def assert_no_suricata_violations(env: Env, phase: str, strict: bool = False) -> dict:
    """Fail on any ``.part``/unreadable record written by the Suricata stand-in.

    ``strict`` is used after the stand-in has stopped, so a partial trailing
    line is itself a harness bug rather than an in-flight write.
    """
    records = (read_jsonl_strict(env.suricata_violations)
               if strict else read_jsonl(env.suricata_violations))
    check(not records,
          f"stand-in Suricata recorded handoff violations ({phase}): {records[:5]}")
    return {"violations": 0}


def tail(path: Path, lines: int = 120) -> str:
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return f"<cannot read {path}>"
    return "\n".join(content[-lines:])


def run_cmd(argv: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout, check=False
    )


def run_checked(description: str, argv: list[str], timeout: float = 60.0) -> str:
    result = run_cmd(argv, timeout)
    if result.returncode != 0:
        raise Failure(
            f"{description} failed (exit {result.returncode}): {' '.join(argv)}\n"
            f"stdout: {result.stdout.strip()}\nstderr: {result.stderr.strip()}"
        )
    return result.stdout.strip()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_request(port: int, path: str, method: str = "GET", body: object | None = None,
                 timeout: float = 5.0) -> tuple[int, bytes]:
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def wait_for(description: str, probe: Callable[[], object], timeout: float = 20.0,
             interval: float = 0.05) -> object:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            value = probe()
            if value:
                return value
        except Exception as exc:  # transient HTTP/read errors while the peer starts
            last_error = exc
        time.sleep(interval)
    suffix = f": {last_error}" if last_error is not None else ""
    raise Failure(f"timed out after {timeout:.1f}s waiting for {description}{suffix}")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def counter_packets(mapping: dict) -> int:
    value = mapping.get("packets", 0)
    return int(value) if isinstance(value, (int, float)) else 0


def stats_counter(stats: dict, *path: str | int) -> int:
    value: object = stats
    for key in path:
        if isinstance(value, dict):
            value = value[key]
        elif isinstance(value, list) and isinstance(key, int) and 0 <= key < len(value):
            value = value[key]
        else:
            return 0
    if isinstance(value, dict):
        return counter_packets(value)
    return int(value) if isinstance(value, (int, float)) else 0


def observed_at(ts: float) -> str:
    ms = int(round(ts * 1000.0))
    seconds, millis = divmod(ms, 1000)
    stamp = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"


# ---------------------------------------------------------------------------
# Results / cleanup
# ---------------------------------------------------------------------------


class Results:
    def __init__(self) -> None:
        self.entries: list[dict] = []
        self.failed = False

    def add(self, name: str, status: str, detail: str, evidence: object = None) -> None:
        entry = {"name": name, "status": status, "detail": detail}
        if evidence is not None:
            entry["evidence"] = evidence
        self.entries.append(entry)
        if status == "fail":
            self.failed = True
        marker = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}[status]
        log(f"[{marker}] {name}: {detail}")
        if evidence is not None:
            log("       " + json.dumps(evidence, sort_keys=True))

    def summary(self, duration_s: float) -> dict:
        counts = {"pass": 0, "fail": 0, "skip": 0}
        for entry in self.entries:
            counts[entry["status"]] += 1
        return {
            "ok": not self.failed,
            "duration_s": round(duration_s, 3),
            "scenario_counts": counts,
            "scenarios": self.entries,
            "skipped_pending": [],
        }


class Cleanup:
    def __init__(self) -> None:
        self.actions: list[tuple[str, Callable[[], None]]] = []

    def add(self, description: str, action: Callable[[], None]) -> None:
        self.actions.append((description, action))

    def run(self) -> None:
        for description, action in reversed(self.actions):
            try:
                action()
            except Exception as exc:
                log(f"cleanup: {description} failed: {exc}")


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------


class Process:
    def __init__(self, name: str, argv: list[str], log_path: Path,
                 cwd: Path | None = None) -> None:
        self.name = name
        self.log_path = log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = log_path.open("wb")
        self.closed = False
        self.process = subprocess.Popen(
            argv, stdout=self.handle, stderr=subprocess.STDOUT, cwd=str(cwd) if cwd else None
        )

    def alive(self) -> bool:
        return self.process.poll() is None

    def _close_log(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                self.handle.close()
            except Exception:
                pass

    def stop(self, timeout: float = 20.0) -> int:
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                code = self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.process.kill()
                code = self.process.wait(timeout=5)
        else:
            code = self.process.returncode
        self._close_log()
        return code

    def kill(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)
        self._close_log()

    def exit_code(self) -> int | None:
        return self.process.poll()


# ---------------------------------------------------------------------------
# Probe under test
# ---------------------------------------------------------------------------


class Probe:
    def __init__(self, env: "Env", scene: str, config_path: Path, api_port: int,
                 process: Process) -> None:
        self.env = env
        self.scene = scene
        self.config_path = config_path
        self.api_port = api_port
        self.process = process
        self.stopped = False

    def health(self) -> dict:
        status, payload = http_request(self.api_port, "/api/v1/health")
        check(status == 200, f"probe health returned HTTP {status}: {payload[:400]!r}")
        return json.loads(payload)

    def stats(self) -> dict:
        status, payload = http_request(self.api_port, "/api/v1/stats")
        check(status == 200, f"probe stats returned HTTP {status}: {payload[:400]!r}")
        return json.loads(payload)

    def wait_health(self, timeout: float = 30.0) -> dict:
        def attempt() -> dict | None:
            if not self.process.alive():
                raise Failure(
                    f"probe exited during startup (code {self.process.exit_code()}); "
                    f"log:\n{tail(self.process.log_path)}"
                )
            status, payload = http_request(self.api_port, "/api/v1/health", timeout=2.0)
            return json.loads(payload) if status == 200 else None

        return wait_for(f"probe health on port {self.api_port}", attempt, timeout=timeout)

    def wait_zeek_available(self, timeout: float = 30.0) -> None:
        wait_for(
            "dispatch engine zeek to become available",
            lambda: self.health().get("modules", {}).get("zeek", {}).get("state") == "available",
            timeout=timeout,
        )

    def engine_state(self) -> str:
        return str(self.health().get("modules", {}).get("zeek", {}).get("state"))

    def add_rule(self, body: dict) -> int:
        status, payload = http_request(
            self.api_port, "/api/v1/filters", method="POST", body=body
        )
        check(status == 201, f"rule creation returned HTTP {status}: {payload[:400]!r}")
        rule = json.loads(payload)["rule"]
        rule_id = int(rule["id"])

        def listed() -> bool:
            list_status, list_payload = http_request(self.api_port, "/api/v1/filters")
            if list_status != 200:
                return False
            rules = json.loads(list_payload).get("rules", [])
            return any(int(item.get("id", -1)) == rule_id for item in rules)

        wait_for(f"rule {rule_id} to be listed", listed, timeout=10.0)
        return rule_id

    def stop(self, timeout: float = 20.0) -> None:
        if self.stopped:
            return
        self.stopped = True
        self.process.stop(timeout=timeout)


# ---------------------------------------------------------------------------
# End-to-end environment
# ---------------------------------------------------------------------------


class Env:
    def __init__(self, args: argparse.Namespace, workdir: Path, suffix: str,
                 cleanup: Cleanup, results: Results) -> None:
        self.args = args
        self.workdir = workdir
        self.suffix = suffix
        self.cleanup = cleanup
        self.results = results
        self.run_dir = workdir / "run"
        self.logs_dir = workdir / "logs"
        self.fixtures_dir = workdir / "fixtures"
        self.connector_dir = workdir / "connector"
        self.validation_dir = workdir / "validation" / "topics"
        for directory in (self.run_dir, self.logs_dir, self.fixtures_dir,
                          self.connector_dir, self.validation_dir):
            directory.mkdir(parents=True, exist_ok=True)

        self.netns = f"n{suffix}"
        self.gen = f"g{suffix}"
        self.cap = f"c{suffix}"
        self.zeek_out = f"o{suffix}"
        self.zeek_in = f"i{suffix}"

        self.zeek_pidfile = workdir / "netns" / "zeek.pid"
        self.zeek_ready = workdir / "netns" / "zeek.ready"
        self.zeek_control = workdir / "zeek" / "control"
        self.zeek_frames = workdir / "zeek" / "frames.jsonl"
        self.zeek_samples = self.fixtures_dir / "zeek-samples.json"
        self.zeek_trigger = workdir / "zeek" / "send-logs.trigger"
        self.zeek_writer_result = workdir / "zeek" / "writer-result.json"

        self.suricata_handoff = self.run_dir / "main" / "handoff"
        self.suricata_frames = workdir / "suricata" / "frames.jsonl"
        self.suricata_violations = workdir / "suricata" / "violations.jsonl"
        self.eve_samples = self.fixtures_dir / "eve-samples.ndjson"
        self.eve_trigger = workdir / "suricata" / "send-eve.trigger"
        self.eve_result = workdir / "suricata" / "eve-result.json"

        self.connector_zeek_socket = self.connector_dir / "zeek.sock"
        self.connector_suricata_socket = self.connector_dir / "suricata.sock"
        self.connector_control_socket = self.connector_dir / "control.sock"
        self.connector_state_file = self.connector_dir / "state.json"
        self.connector_mock_dir = self.connector_dir / "mock-kafka"
        self.connector_probe_file = self.connector_dir / "mock-kafka.status"
        self.connector_config = self.connector_dir / "connector.json"
        self.connector_health_port = free_port()

        self.shm_dir = Path(f"/dev/shm/probe-e2e-{suffix}")

        self.probe: Probe | None = None
        self.connector: Process | None = None
        self.zeek_stub: Process | None = None
        self.suricata_stub: Process | None = None
        self.packet_socket: socket.socket | None = None
        self.mounts: list[Path] = []

    # -- setup ------------------------------------------------------------

    def setup(self) -> None:
        self.clean_previous_run()
        self.write_names()
        self.prepare_fixtures()
        self.create_network()
        self.start_connector()
        self.start_zeek_stub()
        self.start_suricata_stub()
        self.open_packet_socket()

    def clean_previous_run(self) -> None:
        for directory in (self.run_dir, self.logs_dir, self.fixtures_dir,
                          self.workdir / "validation", self.workdir / "zeek",
                          self.workdir / "suricata", self.workdir / "netns",
                          self.connector_dir):
            shutil.rmtree(directory, ignore_errors=True)
        for directory in (self.run_dir, self.logs_dir, self.fixtures_dir,
                          self.validation_dir, self.workdir / "zeek",
                          self.workdir / "suricata", self.workdir / "netns",
                          self.connector_dir, self.connector_mock_dir):
            directory.mkdir(parents=True, exist_ok=True)

    def write_names(self) -> None:
        lines = [
            f"NETNS={self.netns}",
            f"LINKS=\"{self.gen} {self.zeek_out}\"",
            f"MOUNTS=\"{' '.join(str(item) for item in self.mounts)}\"",
            f"SHM_DIR={self.shm_dir}",
        ]
        atomic_write(self.workdir / "names.env", "\n".join(lines) + "\n")

    def prepare_fixtures(self) -> None:
        zeek_samples = [
            {
                "stream": "conn",
                "record": {
                    "ts": 1798202096.789,
                    "uid": "C1",
                    "id.orig_h": CLIENT_IP,
                    "id.orig_p": CLIENT_SPORT,
                    "id.resp_h": SERVER_IP,
                    "id.resp_p": SERVER_PORT,
                    "proto": "udp",
                    "community_id": "1:e2e-main",
                },
            },
            {
                "stream": "http",
                "record": {
                    "ts": 1798202097.5,
                    "uid": "H1",
                    "method": "GET",
                    "host": "probe-e2e.test",
                    "uri": "/e2e",
                },
            },
            {
                "stream": "dns",
                "record": {
                    "ts": 1798202098.25,
                    "uid": "D1",
                    "query": "e2e.probe.test",
                    "community_id": "1:e2e-dns",
                    "flow_id": 4242,
                },
            },
            {
                "stream": "ssl",
                "record": {
                    "ts": 1798202099.0,
                    "uid": "S1",
                    "server_name": "probe-e2e.test",
                    "community_id": "1:e2e-ssl",
                },
            },
            {
                "stream": "files",
                "record": {
                    "ts": 1798202099.5,
                    "uid": "F1",
                    "fuid": "FUID1",
                    "mime_type": "text/plain",
                },
            },
            {
                "stream": "conn",
                "record": {
                    "uid": "C-missing-ts",
                    "id.orig_h": CLIENT_IP,
                    "id.orig_p": 40001,
                    "id.resp_h": SERVER_IP,
                    "id.resp_p": SERVER_PORT,
                },
            },
        ]
        write_json(self.zeek_samples, zeek_samples)
        eve_samples = [
            {
                "timestamp": "2026-12-25T12:35:00.000Z",
                "event_type": "alert",
                "community_id": "1:e2e-alert",
                "flow_id": 777,
                "alert": {"signature_id": 9000001, "signature": "E2E alert"},
            },
            {
                "timestamp": "2026-12-25T12:35:00.500Z",
                "event_type": "dns",
                "community_id": "1:e2e-nonalert",
                "dns": {"type": "query"},
            },
            {
                "event_type": "alert",
                "community_id": "1:e2e-missing-ts",
                "flow_id": 778,
                "alert": {"signature_id": 9000002, "signature": "no timestamp"},
            },
        ]
        atomic_write(
            self.eve_samples,
            "\n".join(json.dumps(item, separators=(",", ":")) for item in eve_samples) + "\n",
        )

    def disable_ipv6(self, iface: str) -> None:
        """Disable IPv6 before the link comes up.

        The probe counts every frame captured on the capture veth, so kernel
        housekeeping (DAD/MLD for a link-local address) would otherwise break
        the exact frame accounting. Writing the per-interface sysctl before
        ``ip link set up`` keeps the counter deterministic; if the kernel has
        no IPv6 support there is nothing to disable.
        """
        knob = Path("/proc/sys/net/ipv6/conf") / iface / "disable_ipv6"
        if not knob.exists():
            return
        try:
            knob.write_text("1\n", encoding="utf-8")
        except OSError as exc:
            raise Failure(f"cannot disable IPv6 on {iface}: {exc}")

    def create_network(self) -> None:
        self.cleanup.add(f"delete netns {self.netns}", lambda: run_cmd(
            ["ip", "netns", "del", self.netns]))
        self.cleanup.add(f"delete link {self.gen}", lambda: run_cmd(
            ["ip", "link", "del", self.gen]))
        self.cleanup.add(f"delete link {self.zeek_out}", lambda: run_cmd(
            ["ip", "link", "del", self.zeek_out]))
        self.cleanup.add(f"remove {self.shm_dir}", lambda: shutil.rmtree(
            self.shm_dir, ignore_errors=True))

        run_checked("create netns", ["ip", "netns", "add", self.netns])
        run_checked("create capture veth", [
            "ip", "link", "add", self.gen, "type", "veth", "peer", "name", self.cap,
        ])
        self.disable_ipv6(self.gen)
        self.disable_ipv6(self.cap)
        run_checked("set generator up", ["ip", "link", "set", self.gen, "up"])
        run_checked("set capture peer up", ["ip", "link", "set", self.cap, "up"])

    def start_connector(self) -> None:
        config = {
            "probe_id": PROBE_ID,
            "log": {"level": "info"},
            "inputs": {
                "zeek": {
                    "socket": str(self.connector_zeek_socket),
                    "ack_every_frames": 1,
                    "ack_interval_ms": 0,
                },
                "suricata": {
                    "socket": str(self.connector_suricata_socket),
                    "max_line_bytes": 1048576,
                },
            },
            "queue": {"capacity": 8192},
            "kafka": {
                "mode": "mock",
                "mock": {
                    "dir": str(self.connector_mock_dir),
                    "partitions": 4,
                    "probe_file": str(self.connector_probe_file),
                },
            },
            "retry": {"max_attempts": 2, "initial_backoff_ms": 5, "max_backoff_ms": 50},
            "control": {
                "state_file": str(self.connector_state_file),
                "socket": str(self.connector_control_socket),
                "heartbeat_ms": 200,
            },
            "probe": {
                "interval_ms": 50,
                "failure_threshold": 2,
                "failure_window_ms": 300000,
                "recovery_successes": 2,
                "recovery_stable_ms": 0,
            },
            "health": {"host": "127.0.0.1", "port": self.connector_health_port},
            "shutdown": {"drain_timeout_ms": 2000},
        }
        write_json(self.connector_config, config)
        for directory in (self.connector_mock_dir, self.connector_dir):
            directory.mkdir(parents=True, exist_ok=True)
        self.connector = Process(
            "probe-connector",
            [self.args.connector, "--config", str(self.connector_config)],
            self.logs_dir / "connector.log",
        )
        self.cleanup.add("kill probe-connector", self.connector.kill)

        def healthy() -> bool:
            if self.connector is None or not self.connector.alive():
                raise Failure(
                    "probe-connector exited during startup; log:\n"
                    + tail(self.logs_dir / "connector.log")
                )
            status, _ = http_request(self.connector_health_port, "/healthz", timeout=2.0)
            return status == 200

        wait_for("probe-connector health", healthy, timeout=30.0)
        wait_for(
            "probe-connector control state A",
            lambda: read_json(self.connector_state_file).get("state") == "A",
            timeout=15.0,
        )

    def wait_zeek_ready(self, timeout: float = 30.0) -> None:
        wait_for("stand-in Zeek to bind the peer veth",
                 lambda: self.zeek_ready.is_file(), timeout=timeout)

    def start_zeek_stub(self) -> None:
        argv = [
            "ip", "netns", "exec", self.netns, "python3",
            str(Path(__file__).resolve().with_name("zeek_stub.py")),
            "--iface", self.zeek_in,
            "--frames", str(self.zeek_frames),
            "--ready", str(self.zeek_ready),
            "--control-dir", str(self.zeek_control),
            "--samples", str(self.zeek_samples),
            "--trigger", str(self.zeek_trigger),
            "--writer-result", str(self.zeek_writer_result),
            "--connector-socket", str(self.connector_zeek_socket),
            "--pidfile", str(self.zeek_pidfile),
        ]
        self.zeek_stub = Process(
            "zeek-stub", argv, self.logs_dir / "zeek-stub.log"
        )
        self.cleanup.add("kill zeek-stub", self.zeek_stub.kill)
        wait_for("zeek-stub pidfile", lambda: self.read_pid(self.zeek_pidfile) > 0, timeout=15.0)

    def start_suricata_stub(self) -> None:
        argv = [
            "python3", str(Path(__file__).resolve().with_name("suricata_stub.py")),
            "--handoff-dir", str(self.suricata_handoff),
            "--frames", str(self.suricata_frames),
            "--violations", str(self.suricata_violations),
            "--samples", str(self.eve_samples),
            "--trigger", str(self.eve_trigger),
            "--eve-result", str(self.eve_result),
            "--connector-socket", str(self.connector_suricata_socket),
        ]
        self.suricata_stub = Process(
            "suricata-stub", argv, self.logs_dir / "suricata-stub.log"
        )
        self.cleanup.add("kill suricata-stub", self.suricata_stub.kill)

    def open_packet_socket(self) -> None:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.bind((self.gen, 0))
        self.packet_socket = sock
        self.cleanup.add("close generator socket", sock.close)

    @staticmethod
    def read_pid(path: Path) -> int:
        try:
            return int(path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return 0

    # -- probe lifecycle --------------------------------------------------

    def spool_config(self, path: Path, *, handoff: bool = False, max_bytes: int = 64 << 20,
                     segment_bytes: int = 65536, segment_interval_ms: int = 200,
                     retention_ms: int = 600000, min_free_bytes: int = 0,
                     queue_capacity: int = 8192, queue_bytes: int = 8 << 20,
                     recovery_interval_ms: int = 100) -> dict:
        return {
            "enabled": True,
            "path": str(path),
            "handoff_enabled": handoff,
            "handoff_dir": str(path.parent / "handoff"),
            "handoff_gid": 0,
            "max_bytes": max_bytes,
            "segment_bytes": segment_bytes,
            "segment_interval_ms": segment_interval_ms,
            "retention_ms": retention_ms,
            "min_free_bytes": min_free_bytes,
            "queue_capacity": queue_capacity,
            "queue_bytes": queue_bytes,
            "recovery_interval_ms": recovery_interval_ms,
        }

    def probe_config(self, scene_dir: Path, api_port: int, spool: dict) -> dict:
        return {
            "capture": {"interface": self.cap, "snaplen": 262144, "promiscuous": True},
            "filter": {"default_allow_when_empty": True, "max_rules": 10000},
            "store": {"path": str(scene_dir / "filters.db")},
            "dispatch": {
                "engines": {
                    "zeek": {
                        "veth": self.zeek_out,
                        "peer": self.zeek_in,
                        "netns_pidfile": str(self.zeek_pidfile),
                    }
                },
                "queue_capacity": 4096,
                "health_interval_ms": 100,
                "send_error_degrade_threshold": 3,
                "veth_mtu": 0,
                "create_veth": True,
            },
            "spool": spool,
            # The harness runs a stand-in Suricata consumer on the spool
            # handoff, so declare the sidecar: health/modules.suricata then
            # reports the real handoff feed state (active/stopped/degraded).
            "suricata": {"enabled": True},
            "connector_state": {
                "enabled": True,
                "state_file": str(self.connector_state_file),
                "stale_ms": 5000,
            },
            "api": {
                "host": "127.0.0.1",
                "port": api_port,
                "max_body_bytes": 1048576,
            },
            "platform": {"sysfs_root": "/sys"},
            "log": {"level": "info"},
        }

    def reset_dispatch_veth(self) -> None:
        """Remove the probe-owned dispatch pair before a fresh probe starts.

        The probe creates ``o<suffix>`` / ``i<suffix>`` but deliberately does not
        remove them on shutdown. A new probe process cannot adopt such a pair:
        its ``netns_target`` is empty, so the host-side ``iflink`` is resolved by
        ifindex, and on this runner the peer's ifindex inside the netns (2)
        collides with the host's ``eth0`` (2). The probe then reports
        ``peer_missing`` forever. FEAT-07 keeps link lifecycle in the harness;
        the stand-in Zeek rebinds when the peer is recreated.
        """
        run_cmd(["ip", "link", "del", "dev", self.zeek_out])
        run_cmd(["ip", "netns", "exec", self.netns,
                 "ip", "link", "del", "dev", self.zeek_in])

        def gone() -> bool:
            try:
                socket.if_nametoindex(self.zeek_out)
            except OSError:
                return True
            return False

        wait_for(f"dispatch veth {self.zeek_out} to be removed", gone, timeout=10.0)
        try:
            self.zeek_ready.unlink()
        except FileNotFoundError:
            pass

    def prime_capture(self, probe: Probe) -> None:
        """Send one warm-up frame and wait until the probe has processed it.

        The very first frame on a freshly started probe can be lost while the
        capture path settles (observed once in CI: the first injected frame of
        the main scene was missing from an otherwise intact capture). The
        warm-up uses a source port outside every measured flow and an IP ID
        outside every asserted range. Its destination port matches the rule
        the scenarios add later, so the filter decision is the same whether the
        frame is processed before or after that rule is installed; waiting for
        ``matched`` keeps the warm-up out of the measured ``matched`` /
        ``filtered_out`` deltas.
        """
        warmup = build_udp_frame(CLIENT_IP, SERVER_IP, 49999, SERVER_PORT, 1,
                                 "startup:warmup")

        def attempt() -> bool:
            stats = probe.stats()
            if stats_counter(stats, "captured") < 1:
                # Retry only while the path has not seen any frame; once the
                # warm-up is captured, poll (without re-sending) until the
                # filter decision is recorded.
                self.send([warmup])
                time.sleep(0.02)
                stats = probe.stats()
            return (stats_counter(stats, "captured") >= 1
                    and stats_counter(stats, "matched") >= 1)

        wait_for("capture path warm-up frame", attempt, timeout=10.0)

    def start_probe(self, scene: str, spool: dict) -> Probe:
        self.stop_probe()
        self.reset_dispatch_veth()
        scene_dir = self.run_dir / scene
        scene_dir.mkdir(parents=True, exist_ok=True)
        api_port = free_port()
        config_path = scene_dir / "probe.json"
        write_json(config_path, self.probe_config(scene_dir, api_port, spool))
        process = Process(
            f"probe-{scene}",
            [self.args.probe, "--config", str(config_path)],
            self.logs_dir / f"{scene}-probe.log",
        )
        self.cleanup.add(f"kill probe-{scene}", process.kill)
        probe = Probe(self, scene, config_path, api_port, process)
        self.probe = probe
        probe.wait_health(timeout=30.0)
        probe.wait_zeek_available(timeout=30.0)
        self.wait_zeek_ready()
        self.prime_capture(probe)
        return probe

    def stop_probe(self) -> None:
        if self.probe is not None:
            self.probe.stop()
            self.probe = None

    def add_rule(self, probe: Probe) -> int:
        return probe.add_rule(
            {
                "src_ip": CLIENT_IP,
                "dst_ip": SERVER_IP,
                "dst_port": SERVER_PORT,
                "proto": "udp",
            }
        )

    # -- traffic ----------------------------------------------------------

    def send(self, frames: list[bytes], pacing_s: float = 0.0, burst: int = 0,
             burst_pause: float = 0.0) -> None:
        check(self.packet_socket is not None, "generator packet socket is not open")
        for index, frame in enumerate(frames, start=1):
            self.packet_socket.send(frame)
            if pacing_s > 0:
                time.sleep(pacing_s)
            if burst and index % burst == 0 and burst_pause:
                time.sleep(burst_pause)

    def ip_netns(self, *args: str) -> None:
        run_checked(f"ip -n {self.netns} {' '.join(args)}",
                    ["ip", "netns", "exec", self.netns, "ip", *args])

    # -- mounts -----------------------------------------------------------

    def mount_tmpfs(self, path: Path, size: str) -> None:
        path.mkdir(parents=True, exist_ok=True)
        run_checked(f"mount tmpfs {path}",
                    ["mount", "-t", "tmpfs", "-o", f"size={size}", "tmpfs", str(path)])
        self.mounts.append(path)
        self.write_names()
        self.cleanup.add(f"unmount {path}", lambda: run_cmd(["umount", "-l", str(path)]))

    def remount(self, path: Path, mode: str) -> None:
        run_checked(f"remount {path} {mode}", ["mount", "-o", f"remount,{mode}", str(path)])

    # -- fake backend triggers -------------------------------------------

    def trigger_zeek_logs(self) -> dict:
        self.zeek_trigger.parent.mkdir(parents=True, exist_ok=True)
        self.zeek_trigger.write_text("go\n", encoding="utf-8")
        wait_for("stand-in Zeek writer result",
                 lambda: self.zeek_writer_result.is_file(), timeout=60.0)
        return read_json(self.zeek_writer_result)

    def trigger_eve(self) -> dict:
        self.eve_trigger.parent.mkdir(parents=True, exist_ok=True)
        self.eve_trigger.write_text("go\n", encoding="utf-8")
        wait_for("stand-in Suricata EVE result",
                 lambda: self.eve_result.is_file(), timeout=60.0)
        return read_json(self.eve_result)

    # -- teardown ---------------------------------------------------------

    def stop_all(self) -> None:
        self.stop_probe()
        for process in (self.zeek_stub, self.suricata_stub, self.connector):
            if process is not None:
                try:
                    process.stop(timeout=15.0)
                except Exception as exc:
                    log(f"stop {process.name}: {exc}")

    # -- diagnostics ------------------------------------------------------

    def dump_diagnostics(self, path: Path, reason: str) -> None:
        lines = [f"reason: {reason}", ""]
        if self.probe is not None:
            for label, fn in (("health", self.probe.health), ("stats", self.probe.stats)):
                try:
                    lines.append(f"probe {label}: " + json.dumps(fn(), sort_keys=True))
                except Exception as exc:
                    lines.append(f"probe {label}: unavailable: {exc}")
        for command in (["ip", "-br", "link"], ["ip", "netns", "list"],
                        ["mount"], ["ip", "rule"], ["ip", "route"]):
            result = run_cmd(command)
            lines.append(f"$ {' '.join(command)}\n{result.stdout}{result.stderr}")
        peer_stats = run_cmd(["ip", "netns", "exec", self.netns,
                              "ip", "-s", "link", "show", self.zeek_in])
        lines.append(f"$ ip -n {self.netns} -s link show {self.zeek_in}\n"
                     f"{peer_stats.stdout}{peer_stats.stderr}")
        for records_path in (self.zeek_frames, self.suricata_frames):
            lines.append(f"records {records_path}: {len(read_jsonl(records_path))}")
        for directory in sorted(self.run_dir.glob("**/spool")):
            if directory.is_dir():
                lines.append(f"spool {directory}:")
                for entry in sorted(directory.iterdir()):
                    try:
                        stat = entry.stat()
                        lines.append(f"  {entry.name} inode={stat.st_ino} nlink={stat.st_nlink} "
                                     f"size={stat.st_size}")
                    except OSError as exc:
                        lines.append(f"  {entry.name}: {exc}")
        for directory in sorted(self.run_dir.glob("**/handoff")):
            if directory.is_dir():
                lines.append(f"handoff {directory}:")
                for entry in sorted(directory.iterdir()):
                    try:
                        stat = entry.stat()
                        lines.append(f"  {entry.name} inode={stat.st_ino} nlink={stat.st_nlink} "
                                     f"size={stat.st_size}")
                    except OSError as exc:
                        lines.append(f"  {entry.name}: {exc}")
        for log_path in sorted(self.logs_dir.glob("*.log")):
            lines.append(f"===== tail {log_path.name} =====")
            lines.append(tail(log_path))
        lines.append("===== stand-in Zeek writer result =====")
        lines.append(json.dumps(read_json(self.zeek_writer_result), indent=2))
        lines.append("===== stand-in Suricata EVE result =====")
        lines.append(json.dumps(read_json(self.eve_result), indent=2))
        lines.append("===== stand-in Suricata pcap violations =====")
        lines.append(json.dumps(read_jsonl(self.suricata_violations), indent=2))
        atomic_write(path, "\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# Frame sets
# ---------------------------------------------------------------------------


def keys_for(start: int, count: int) -> set[tuple[int, int]]:
    return {(start + index, 0) for index in range(count)}


def frame_keys(records_path: Path, low: int, high: int) -> set[tuple[int, int]]:
    keys: set[tuple[int, int]] = set()
    for record in read_jsonl(records_path):
        if record.get("kind") != "ipv4":
            continue
        ident = record.get("ip_id")
        if not isinstance(ident, int) or not low <= ident <= high:
            continue
        keys.add((ident, int(record.get("frag_off", 0))))
    return keys


def tuples_for(records_path: Path, low: int, high: int) -> set[tuple]:
    tuples: set[tuple] = set()
    for record in read_jsonl(records_path):
        if record.get("kind") != "ipv4" or int(record.get("frag_off", 0)) != 0:
            continue
        ident = record.get("ip_id")
        if not isinstance(ident, int) or not low <= ident <= high:
            continue
        if "sport" not in record or "dport" not in record:
            continue
        tuples.add((record["src"], record["dst"], record["proto"],
                    record["sport"], record["dport"]))
    return tuples


def wait_frame_keys(path: Path, low: int, high: int, expected: set[tuple[int, int]],
                    description: str, timeout: float = 30.0) -> set[tuple[int, int]]:
    def attempt() -> set[tuple[int, int]] | None:
        found = frame_keys(path, low, high)
        return found if found == expected else None

    try:
        return wait_for(description, attempt, timeout=timeout)
    except Failure as exc:
        found = frame_keys(path, low, high)
        missing = sorted(expected - found)[:8]
        extra = sorted(found - expected)[:8]
        raise Failure(
            f"{exc}; observed={len(found)} expected={len(expected)} "
            f"missing={missing} extra={extra}"
        ) from None


def pcap_frame_keys(directory: Path, low: int, high: int) -> set[tuple[int, int]]:
    """Frame keys of every complete ``spool-*.pcap`` file in a handoff dir.

    Scenes outside ``main`` do not have the stand-in Suricata watching their
    handoff directory, so they assert the feed directly: these are exactly the
    hard-linked segments the sidecar consumes.
    """
    keys: set[tuple[int, int]] = set()
    try:
        names = sorted(entry.name for entry in directory.iterdir()
                       if entry.name.startswith("spool-") and entry.name.endswith(".pcap"))
    except FileNotFoundError:
        return keys
    for name in names:
        for frame_bytes in iter_pcap(directory / name):
            info = parse_frame(frame_bytes)
            if info.get("kind") != "ipv4":
                continue
            ident = info.get("ip_id")
            if isinstance(ident, int) and low <= ident <= high:
                keys.add((ident, int(info.get("frag_off", 0))))
    return keys


def wait_pcap_frame_keys(directory: Path, low: int, high: int,
                         expected: set[tuple[int, int]], description: str,
                         timeout: float = 30.0) -> set[tuple[int, int]]:
    def attempt() -> set[tuple[int, int]] | None:
        found = pcap_frame_keys(directory, low, high)
        return found if found == expected else None

    try:
        return wait_for(description, attempt, timeout=timeout)
    except Failure as exc:
        found = pcap_frame_keys(directory, low, high)
        missing = sorted(expected - found)[:8]
        extra = sorted(found - expected)[:8]
        raise Failure(
            f"{exc}; observed={len(found)} expected={len(expected)} "
            f"missing={missing} extra={extra}"
        ) from None


def complete_segments(directory: Path) -> list[str]:
    try:
        return sorted(entry.name for entry in directory.iterdir()
                      if entry.name.startswith("spool-") and entry.name.endswith(".pcap"))
    except FileNotFoundError:
        return []


def partial_segments(directory: Path) -> list[str]:
    try:
        return sorted(entry.name for entry in directory.iterdir()
                      if entry.name.startswith("spool-") and ".part" in entry.name)
    except FileNotFoundError:
        return []


def assert_handoff_links(spool_dir: Path, handoff_dir: Path,
                         settle_timeout: float = 5.0,
                         require_nonempty: bool = True) -> dict:
    """Assert spool<->handoff parity, retrying while segments rotate/evict.

    The spool rotates and evicts segments concurrently with this check, so a
    single snapshot can straddle a rename/unlink. Every failed attempt is
    retried until ``settle_timeout``; only a persistent mismatch fails.
    ``require_nonempty`` rejects the vacuous ``0 == 0`` result: callers that
    claim to verify handoff links before eviction must observe at least one
    complete segment. Retention's final cleanup intentionally allows empty
    directories and passes ``False``.
    """
    deadline = time.monotonic() + settle_timeout
    last_problem = "not evaluated"
    while True:
        try:
            spool_names = complete_segments(spool_dir)
            handoff_names = complete_segments(handoff_dir)
            if spool_names != handoff_names:
                raise Failure(
                    f"handoff complete segments {handoff_names} != spool complete segments "
                    f"{spool_names}")
            partials = partial_segments(handoff_dir)
            if partials:
                raise Failure(f"partial segment visible in handoff: {partials}")
            if require_nonempty and not spool_names:
                raise Failure(
                    f"no complete spool segment in {spool_dir} (and no handoff link); "
                    "the link assertion would be vacuous")
            for name in spool_names:
                try:
                    spool_stat = (spool_dir / name).stat()
                    handoff_stat = (handoff_dir / name).stat()
                except FileNotFoundError:
                    raise Failure(f"segment {name} disappeared during the handoff check")
                if spool_stat.st_ino != handoff_stat.st_ino:
                    raise Failure(f"handoff {name} is not a hard link to the spool segment")
                if handoff_stat.st_nlink < 2:
                    raise Failure(f"handoff {name} nlink={handoff_stat.st_nlink} < 2")
            return {"segments": len(spool_names), "links": len(handoff_names)}
        except Failure as exc:
            last_problem = str(exc)
            if time.monotonic() >= deadline:
                raise Failure(
                    f"handoff link check did not settle within {settle_timeout:.1f}s: "
                    f"{last_problem}")
            time.sleep(0.05)


def spool_file_bytes(spool_dir: Path) -> int:
    """Return the on-disk bytes of every spool pcap/part file."""
    try:
        return sum(entry.stat().st_size for entry in spool_dir.iterdir()
                   if entry.name.startswith("spool-"))
    except FileNotFoundError:
        return 0


def assert_spool_accounting(probe: Probe, spool_dir: Path, description: str,
                            timeout: float = 10.0) -> dict:
    """Wait until spool ``used_bytes`` equals the files that still exist.

    This is the orphan-accounting invariant: an evicted spool segment whose
    ready hard link still exists (transient under #109's spool-first order)
    must remain counted in ``used_bytes`` until the link is actually removed.
    Equality after the queue drains therefore proves that no orphan bytes
    leaked out of the budget accounting and no untracked file remains.
    """
    def attempt() -> dict | None:
        stats = probe.stats()["spool"]
        actual = spool_file_bytes(spool_dir)
        used = int(stats.get("used_bytes", 0))
        if int(stats.get("queue_depth", 0)) == 0 and used == actual:
            return {"used_bytes": used, "spool_file_bytes": actual,
                    "queue_depth": 0}
        return None

    return wait_for(description, attempt, timeout=timeout)


def assert_counters_frozen(probe: Probe, description: str,
                           duration: float = 1.0) -> dict:
    """Fail if the data-plane counters move during a bounded window.

    A negative assertion ("stopped business must not capture/spool/send") has
    no event to wait for. The caller first observes the business state that is
    supposed to freeze the data plane, then this samples the counters over a
    short monotonic window and fails on the first change. The window is not a
    race against an expected event: it only proves quiescence.
    """
    def snapshot() -> dict:
        stats = probe.stats()
        snap = {name: stats_counter(stats, name) for name in
                ("captured", "matched", "filtered_out", "accepted",
                 "queue_drops", "all_down_drops")}
        snap["sent"] = stats_counter(stats, "engines", 0, "sent")
        snap["send_errors"] = stats_counter(stats, "engines", 0, "send_errors")
        spool = stats.get("spool", {})
        for name in ("frames_written", "bytes_written", "queue_drops",
                     "degraded_drops", "segments_completed"):
            snap["spool_" + name] = int(spool.get(name, 0))
        return snap

    base = snapshot()
    deadline = time.monotonic() + duration
    while True:
        current = snapshot()
        changed = {name: [base[name], current[name]]
                   for name in base if current[name] != base[name]}
        check(not changed, f"{description}: counters changed: {changed}")
        if time.monotonic() >= deadline:
            return base
        time.sleep(0.05)


def warm_capture(env: Env, probe: Probe, sport: int, ident: int, label: str,
                 timeout: float = 10.0) -> dict:
    """Send one unmeasured frame until a reopened capture path sees it.

    ``Env.prime_capture`` covers the initial probe start; a FEAT-06b business
    stop/start closes and reopens the capture device, so the first frame after
    resume needs the same treatment. The frame matches the scene rule but uses
    a source port and IP ID outside every asserted range. The number of sends
    is returned so the caller can bound the captured delta exactly.
    """
    frame = build_udp_frame(CLIENT_IP, SERVER_IP, sport, SERVER_PORT, ident,
                            f"warm:{label}")
    base = probe.stats()
    sends = 0

    def attempt() -> bool:
        nonlocal sends
        stats = probe.stats()
        if (stats_counter(stats, "matched") - stats_counter(base, "matched")) >= 1:
            return True
        if (stats_counter(stats, "captured") - stats_counter(base, "captured")) < 1:
            env.send([frame])
            sends += 1
        return False

    wait_for(f"{label} warm-up frame to reach the filter", attempt, timeout=timeout)
    stats = probe.stats()
    return {
        "sent": sends,
        "captured_delta": (stats_counter(stats, "captured")
                           - stats_counter(base, "captured")),
        "matched_delta": (stats_counter(stats, "matched")
                          - stats_counter(base, "matched")),
    }


# ---------------------------------------------------------------------------
# Handoff monitor (eviction lifecycle evidence)
# ---------------------------------------------------------------------------


class HandoffMonitor:
    """Continuously observe the spool<->handoff link lifecycle.

    The supported cleanup order is the one implemented by #109: the spool
    segment is removed first, then its ready hard link. A sample can therefore
    see a ready link whose spool segment is already gone; that transient is an
    orphan to be cleaned by the next retry, not a violation. The monitor
    asserts the order-independent final invariants instead:

      * ``.part`` never appears in handoff (violation at any sample);
      * spool segment removals are counted so callers can require a
        non-vacuous eviction;
      * every observed orphan ready link is gone at final;
      * at final no ready link without its spool segment remains.

    The final snapshot itself double-reads both directories (see ``_sample``):
    a rotation that lands between the spool read and the handoff read must not
    be reported as a final orphan.

    The old link-first order also satisfies these invariants, so the same
    harness works on main before #109 merges and on #109's spool-first code.
    """

    def __init__(self, spool_dir: Path, handoff_dir: Path) -> None:
        self.spool_dir = spool_dir
        self.handoff_dir = handoff_dir
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.partial_visible: set[str] = set()
        self.spool_seen: set[str] = set()
        self.spool_removed: set[str] = set()
        self.ready_seen: set[str] = set()
        self.ready_removed: set[str] = set()
        self.orphan_ready_seen: set[str] = set()
        self.last_spool: set[str] = set()
        self.last_ready: set[str] = set()
        self.final_spool: set[str] = set()
        self.final_ready: set[str] = set()
        self.final_orphans: set[str] = set()
        self.stopped = False

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=5)
        self._sample(final=True)

    def _run(self) -> None:
        while not self.stop_event.wait(0.01):
            self._sample()

    def _sample(self, final: bool = False) -> None:
        spool = set(complete_segments(self.spool_dir))
        ready = set(complete_segments(self.handoff_dir))
        self.partial_visible.update(partial_segments(self.handoff_dir))
        if final:
            # The two directories are read one after the other. A rotation can
            # land in between: the spool snapshot misses a segment that the
            # handoff snapshot already sees (false orphan), or a spool-first
            # eviction is only half observed. Re-read both directories and
            # only trust a name as "final" when both snapshots agree; a ready
            # link is a final orphan only when it is orphaned in both
            # snapshots.
            spool_again = set(complete_segments(self.spool_dir))
            ready_again = set(complete_segments(self.handoff_dir))
            self.final_spool = spool_again
            self.final_ready = ready & ready_again
            self.final_orphans = (ready & ready_again) - (spool | spool_again)
            # Include the final snapshot in the "seen" evidence: a segment can
            # be completed by a rotation that lands between the last periodic
            # sample and the final one, and the evidence must not look vacuous.
            self.spool_seen.update(spool | spool_again)
            self.ready_seen.update(ready | ready_again)
            return
        self.spool_seen.update(spool)
        self.ready_seen.update(ready)
        self.spool_removed.update(self.last_spool - spool)
        self.ready_removed.update(self.last_ready - ready)
        # The two directories are read one after the other: a segment can be
        # created (spool read first, handoff second) or evicted (handoff read
        # first under the old order) between the reads, faking a ready link
        # whose spool segment is gone. Re-read both directories and trust an
        # orphan only when it is orphaned in both snapshots.
        candidates = ready - spool
        if candidates:
            spool_check = set(complete_segments(self.spool_dir))
            ready_check = set(complete_segments(self.handoff_dir))
            candidates &= ready_check - spool_check
        self.orphan_ready_seen.update(candidates)
        self.last_spool = spool
        self.last_ready = ready

    def assert_clean(self) -> dict:
        self.stop()
        problems: list[str] = []
        if self.partial_visible:
            problems.append(f".part visible in handoff: {sorted(self.partial_visible)[:5]}")
        final_orphans = self.final_orphans
        if final_orphans:
            problems.append(
                f"ready links without spool segment at final: {sorted(final_orphans)[:5]}")
        uncleaned = self.orphan_ready_seen & self.final_ready
        if uncleaned:
            problems.append(
                f"orphan ready links still present at final: {sorted(uncleaned)[:5]}")
        check(not problems, "handoff monitor violations: " + "; ".join(problems))
        return {
            "spool_segments_seen": len(self.spool_seen),
            "spool_segments_removed": len(self.spool_removed),
            "ready_links_seen": len(self.ready_seen),
            "ready_links_removed": len(self.ready_removed),
            "orphan_ready_observations": len(self.orphan_ready_seen),
            "orphan_ready_cleaned": len(self.orphan_ready_seen - self.final_ready),
            "final_spool_segments": len(self.final_spool),
            "final_ready_links": len(self.final_ready),
            "partial_violations": len(self.partial_visible),
        }


# ---------------------------------------------------------------------------
# Connector assertions
# ---------------------------------------------------------------------------


def read_sink(topic: str, env: Env) -> list[dict]:
    return read_jsonl(env.connector_mock_dir / f"{topic}.ndjson")


def assert_zeek_envelopes(wrappers: list[dict]) -> dict:
    check(len(wrappers) == 5, f"expected 5 zeek envelopes, got {len(wrappers)}")
    expected = {
        "zeek.conn": {"uid": "C1", "community": "1:e2e-main", "flow_id": None,
                      "ts": 1798202096.789},
        "zeek.http": {"uid": "H1", "community": None, "flow_id": None, "ts": 1798202097.5},
        "zeek.dns": {"uid": "D1", "community": "1:e2e-dns", "flow_id": "4242",
                     "ts": 1798202098.25},
        "zeek.ssl": {"uid": "S1", "community": "1:e2e-ssl", "flow_id": None,
                     "ts": 1798202099.0},
        "zeek.files": {"uid": "F1", "community": None, "flow_id": None, "ts": 1798202099.5},
    }
    by_type: dict[str, dict] = {}
    event_ids: set[str] = set()
    for wrapper in wrappers:
        check(wrapper.get("topic") == ZEEK_TOPIC,
              f"unexpected zeek topic {wrapper.get('topic')}")
        check(isinstance(wrapper.get("partition"), int), "mock wrapper has no partition")
        check(isinstance(wrapper.get("offset"), int), "mock wrapper has no offset")
        check(isinstance(wrapper.get("timestamp_ms"), int), "mock wrapper has no timestamp_ms")
        value = wrapper.get("value")
        check(isinstance(value, dict), "mock wrapper value is not an object")
        event_type = value.get("event_type")
        check(event_type in expected, f"unexpected zeek event_type {event_type!r}")
        check(event_type not in by_type, f"duplicate event_type {event_type}")
        by_type[event_type] = value

        check(value.get("probe_id") == PROBE_ID, "envelope probe_id mismatch")
        check(value.get("source") == "zeek", "envelope source mismatch")
        check(value.get("event_version") == "1.0.0", "envelope event_version mismatch")
        event_id = value.get("event_id")
        check(isinstance(event_id, str) and ULID_RE.match(event_id) is not None,
              f"envelope event_id is not a ULID: {event_id!r}")
        check(event_id not in event_ids, "duplicate event_id across envelopes")
        event_ids.add(event_id)

        want = expected[event_type]
        check(value.get("zeek_uid") == want["uid"],
              f"{event_type}: zeek_uid {value.get('zeek_uid')!r} != {want['uid']!r}")
        check(value.get("community_id") == want["community"],
              f"{event_type}: community_id mismatch")
        check(value.get("flow_id") == want["flow_id"],
              f"{event_type}: flow_id {value.get('flow_id')!r} != {want['flow_id']!r}")
        check(value.get("observed_at") == observed_at(want["ts"]),
              f"{event_type}: observed_at {value.get('observed_at')!r} != "
              f"{observed_at(want['ts'])!r}")
        check(value.get("payload") is None, f"{event_type}: expected the raw fallback payload")
        raw = value.get("raw")
        check(isinstance(raw, dict) and raw.get("uid") == want["uid"],
              f"{event_type}: raw fallback does not carry the source record")
        expected_key = want["community"] or f"{PROBE_ID}:{event_id}"
        check(wrapper.get("key") == expected_key,
              f"{event_type}: mock partition key {wrapper.get('key')!r} != {expected_key!r}")

    check(set(by_type) == set(expected), f"zeek event types {set(by_type)} != {set(expected)}")
    check(not any(item.get("raw", {}).get("uid") == "C-missing-ts" for item in by_type.values()),
          "record without ts must not be published")
    return {"events": len(wrappers), "event_types": sorted(by_type)}


def assert_alert_envelope(wrappers: list[dict]) -> dict:
    check(len(wrappers) == 1, f"expected 1 alert envelope, got {len(wrappers)}")
    wrapper = wrappers[0]
    check(wrapper.get("topic") == ALERT_TOPIC, f"unexpected alert topic {wrapper.get('topic')}")
    value = wrapper.get("value")
    check(isinstance(value, dict), "alert wrapper value is not an object")
    check(value.get("probe_id") == PROBE_ID, "alert probe_id mismatch")
    check(value.get("source") == "suricata", "alert source mismatch")
    check(value.get("event_type") == "suricata.alert", "alert event_type mismatch")
    check(value.get("event_version") == "1.0.0", "alert event_version mismatch")
    check(isinstance(value.get("event_id"), str) and ULID_RE.match(value["event_id"]),
          f"alert event_id is not a ULID: {value.get('event_id')!r}")
    check(value.get("observed_at") == "2026-12-25T12:35:00.000Z",
          f"alert observed_at mismatch: {value.get('observed_at')!r}")
    check(value.get("community_id") == "1:e2e-alert", "alert community_id mismatch")
    check(value.get("zeek_uid") is None, "alert zeek_uid must be null")
    check(value.get("flow_id") == "777", f"alert flow_id mismatch: {value.get('flow_id')!r}")
    check(value.get("payload") is None, "alert payload must be the raw fallback")
    raw = value.get("raw")
    check(isinstance(raw, dict) and raw.get("community_id") == "1:e2e-alert",
          "alert raw fallback does not carry the EVE record")
    check(wrapper.get("key") == "1:e2e-alert", f"alert partition key mismatch: {wrapper.get('key')!r}")
    return {"alerts": 1, "event_type": "suricata.alert"}


def write_validation_topics(env: Env) -> int:
    zeek_values = [wrapper["value"] for wrapper in read_sink(ZEEK_TOPIC, env)]
    alert_values = [wrapper["value"] for wrapper in read_sink(ALERT_TOPIC, env)]
    for topic, values in ((ZEEK_TOPIC, zeek_values), (ALERT_TOPIC, alert_values)):
        path = env.validation_dir / f"{topic}.ndjson"
        atomic_write(path, "".join(json.dumps(item, separators=(",", ":")) + "\n"
                                   for item in values))
    return len(zeek_values) + len(alert_values)


def connector_invalid_timestamps(env: Env) -> dict:
    status, payload = http_request(env.connector_health_port, "/api/v1/health")
    check(status == 200, f"connector health returned HTTP {status}")
    body = json.loads(payload)
    inputs = body.get("inputs", {})
    return {
        "zeek": int(inputs.get("zeek", {}).get("invalid_timestamp", -1)),
        "suricata": int(inputs.get("suricata", {}).get("invalid_timestamp", -1)),
    }


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


def build_main_frames() -> tuple[list[bytes], set[tuple[int, int]], int]:
    frames: list[bytes] = []
    expected: set[tuple[int, int]] = set()

    def add(frame: bytes, ident: int, *, forwarded: bool = True) -> None:
        frames.append(frame)
        if forwarded:
            expected.add((ident, 0))

    for index in range(20):
        ident = 1000 + index
        add(build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, ident,
                            f"main:f1a:{index:02d}"), ident)
    for index in range(20):
        ident = 1020 + index
        add(build_udp_frame(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_SPORT, ident,
                            f"main:f1b:{index:02d}", src_mac=MAC_SERVER,
                            dst_mac=MAC_CLIENT), ident)
    for index in range(15):
        ident = 1040 + index
        add(build_udp_frame(SERVER_IP, CLIENT_IP, SERVER_PORT, SERVER_SPORT, ident,
                            f"main:f2b:{index:02d}", src_mac=MAC_SERVER,
                            dst_mac=MAC_CLIENT), ident)
    for index in range(15):
        ident = 1055 + index
        add(build_udp_frame(CLIENT_IP, SERVER_IP, SERVER_SPORT, SERVER_PORT, ident,
                            f"main:f2a:{index:02d}"), ident)
    for index in range(10):
        ident = 1070 + index
        add(build_udp_frame(CLIENT_IP, SERVER_IP, 40010, DENIED_PORT, ident,
                            f"main:deny-f:{index:02d}"), ident, forwarded=False)
    for index in range(10):
        ident = 1080 + index
        add(build_udp_frame(SERVER_IP, CLIENT_IP, DENIED_PORT, 40010, ident,
                            f"main:deny-r:{index:02d}", src_mac=MAC_SERVER,
                            dst_mac=MAC_CLIENT), ident, forwarded=False)

    fragment_ident = 1090
    for frame in build_udp_fragment_pair(CLIENT_IP, SERVER_IP, FRAG_SPORT, SERVER_PORT,
                                         fragment_ident, "main:frag"):
        frames.append(frame)
    expected.add((fragment_ident, 0))
    expected.add((fragment_ident, 2))  # 16-byte first fragment => offset 2 units
    frames.append(build_malformed_ipv4_frame("main:malformed"))
    return frames, expected, len(frames)


def scenario_main(env: Env) -> None:
    main_dir = env.run_dir / "main"
    spool = env.spool_config(main_dir / "spool", handoff=True)
    probe = env.start_probe("main", spool)
    env.add_rule(probe)
    main_monitor = HandoffMonitor(main_dir / "spool", main_dir / "handoff")
    main_monitor.start()
    env.cleanup.add("stop main handoff monitor", main_monitor.stop)

    frames, expected, captured_expected = build_main_frames()
    check(captured_expected == 93, f"main frame model drifted: {captured_expected}")
    base = probe.stats()
    env.send(frames, pacing_s=0.001)

    wait_for(
        "capture to count all main frames",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured")
        >= captured_expected,
        timeout=20.0,
    )
    stats = probe.stats()
    captured = stats_counter(stats, "captured") - stats_counter(base, "captured")
    matched = stats_counter(stats, "matched") - stats_counter(base, "matched")
    filtered = stats_counter(stats, "filtered_out") - stats_counter(base, "filtered_out")
    check(captured == captured_expected, f"captured={captured} != {captured_expected}")
    check(matched == 72, f"matched={matched} != 72")
    check(filtered == 21, f"filtered_out={filtered} != 21 (20 denied + 1 malformed)")
    flow = stats.get("flow", {})
    # ``denied`` counts denied flows, not frames: the 20 denied frames (both
    # directions) share one bidirectional 5-tuple, so the first frame is the
    # single kDeny event and the rest are deny-cache hits.
    check(int(flow.get("denied", 0)) == 1,
          f"denied flow count={flow.get('denied')} != 1 "
          "(the 20 denied frames share one bidirectional 5-tuple)")
    check(int(flow.get("malformed_frames", 0)) >= 1,
          f"malformed_frames={flow.get('malformed_frames')} < 1")
    fragments = flow.get("fragments", {})
    check(int(fragments.get("buffered", 0)) >= 1, "no fragment was buffered")
    check(int(fragments.get("released", 0)) >= 1, "no fragment was released")
    check(counter_packets(stats.get("all_down_drops", {})) == 0,
          "all_down_drops must stay 0 while the dispatch peer is up")
    check(counter_packets(stats.get("queue_drops", {})) == 0,
          "dispatch queue_drops must stay 0 for the main scene")
    wait_for(
        "dispatch sent count to reach the matched frames",
        lambda: stats_counter(probe.stats(), "engines", 0, "sent") >= 72,
        timeout=15.0,
    )

    zeek_keys = wait_frame_keys(env.zeek_frames, 1000, 1099, expected,
                                "stand-in Zeek to receive exactly the filtered frames")
    pcap_keys = wait_frame_keys(env.suricata_frames, 1000, 1099, expected,
                                "Suricata handoff pcap to contain exactly the filtered frames")
    check(zeek_keys == pcap_keys, "veth frame set and handoff pcap frame set differ")
    zeek_tuples = tuples_for(env.zeek_frames, 1000, 1099)
    pcap_tuples = tuples_for(env.suricata_frames, 1000, 1099)
    check(zeek_tuples == pcap_tuples,
          f"forwarded 5-tuples differ between Zeek and pcap: {zeek_tuples ^ pcap_tuples}")
    check(any(item[0] == CLIENT_IP and item[1] == SERVER_IP for item in zeek_tuples),
          "no forward-direction frame reached Zeek")
    check(any(item[0] == SERVER_IP and item[1] == CLIENT_IP for item in zeek_tuples),
          "no reverse-direction frame reached Zeek")
    check(not any(1070 <= ident <= 1089 for ident, _ in zeek_keys),
          "denied frames leaked to Zeek")

    wait_for("main spool segment rotation",
             lambda: len(complete_segments(main_dir / "spool")) >= 1, timeout=15.0)
    link_evidence = assert_handoff_links(main_dir / "spool", main_dir / "handoff",
                                         settle_timeout=10.0)
    check(link_evidence["segments"] > 0,
          "main handoff link assertion would be vacuous (no complete segment)")
    main_monitor_evidence = main_monitor.assert_clean()
    time.sleep(0.1)
    suricata_violation_evidence = assert_no_suricata_violations(env, "main")

    writer = env.trigger_zeek_logs()
    check(writer.get("ok") is True, f"stand-in Zeek SPK-01 writer failed: {writer}")
    wait_for("five zeek envelopes in mock Kafka",
             lambda: len(read_sink(ZEEK_TOPIC, env)) == 5, timeout=20.0)
    zeek_evidence = assert_zeek_envelopes(read_sink(ZEEK_TOPIC, env))

    eve = env.trigger_eve()
    check(eve.get("ok") is True, f"stand-in Suricata EVE sender failed: {eve}")
    wait_for("one alert envelope in mock Kafka",
             lambda: len(read_sink(ALERT_TOPIC, env)) == 1, timeout=20.0)
    alert_evidence = assert_alert_envelope(read_sink(ALERT_TOPIC, env))

    def invalid_ready() -> dict | None:
        values = connector_invalid_timestamps(env)
        return values if values["zeek"] >= 1 and values["suricata"] >= 1 else None

    invalid = wait_for("connector invalid-timestamp counters", invalid_ready, timeout=20.0)
    check(invalid["zeek"] == 1, f"zeek invalid_timestamp={invalid['zeek']} != 1")
    check(invalid["suricata"] == 1, f"suricata invalid_timestamp={invalid['suricata']} != 1")

    kafka_evidence = scenario_kafka_control(env, probe)

    down_evidence = scenario_peer_down(env, probe)
    slow_evidence = scenario_slow_reader(env, probe)

    validation_events = write_validation_topics(env)
    env.results.add(
        "main_filter_fanout_connector",
        "pass",
        "93 captured / 72 matched / 21 filtered; Zeek veth == handoff pcap == 5-tuple set; "
        "connector envelopes validated",
        {
            "captured": captured,
            "matched": matched,
            "filtered_out": filtered,
            "denied": int(flow.get("denied", 0)),
            "malformed": int(flow.get("malformed_frames", 0)),
            "fragments": fragments,
            "zeek_frames": len(zeek_keys),
            "pcap_frames": len(pcap_keys),
            "forward_tuples": len(zeek_tuples),
            **link_evidence,
            **main_monitor_evidence,
            **suricata_violation_evidence,
            **zeek_evidence,
            **alert_evidence,
            "invalid_timestamps": invalid,
            "validation_topics_events": validation_events,
        },
    )
    env.results.add(
        "connector_kafka_control_state",
        "pass",
        "connector A -> C -> A control state observed; probe API stayed HTTP 200",
        kafka_evidence,
    )
    env.results.add(
        "dispatch_peer_down_and_recover",
        "pass",
        "peer netns link down: frames counted as all_down_drops, spool kept writing, "
        "recovered after peer up",
        down_evidence,
    )
    env.results.add(
        "slow_reader_no_backpressure",
        "pass",
        "paused Zeek reader: capture and spool still saw every frame; Zeek saw fewer",
        slow_evidence,
    )
    env.stop_probe()


def scenario_kafka_control(env: Env, probe: Probe) -> dict:
    health_c: dict = {}
    try:
        atomic_write(env.connector_probe_file, "down\n")
        wait_for("connector control state C",
                 lambda: read_json(env.connector_state_file).get("state") == "C", timeout=15.0)

        def probe_sees_c() -> dict | None:
            health = probe.health()
            modules = health.get("modules", {})
            connector = modules.get("connector", {})
            kafka = modules.get("kafka", {})
            if (connector.get("state") == "C" and connector.get("stale") is False
                    and kafka.get("business") == "stopped"):
                return health
            return None

        health_c = wait_for("probe health to observe connector state C", probe_sees_c,
                            timeout=15.0)
        status, _ = http_request(probe.api_port, "/api/v1/stats")
        check(status == 200, "probe stats must stay HTTP 200 while Kafka is unreachable")
        # This quick A -> C -> A toggle only proves the control-state plumbing.
        # The full FEAT-06b stop/resume assertions live in
        # scenario_kafka_unreachable_capture_stop.
        capture_state = (health_c.get("modules", {}).get("capture", {})
                         .get("runtime_state"))
    finally:
        try:
            env.connector_probe_file.unlink()
        except FileNotFoundError:
            pass

    def probe_sees_a() -> dict | None:
        health = probe.health()
        modules = health.get("modules", {})
        kafka = modules.get("kafka", {})
        connector = modules.get("connector", {})
        business = health.get("business", {})
        if (kafka.get("business") == "running" and connector.get("state") == "A"
                and business.get("state") == "running"
                and modules.get("capture", {}).get("runtime_state") == "running"
                and modules.get("spool", {}).get("running") is True):
            return health
        return None

    wait_for("probe business to resume after connector state A", probe_sees_a, timeout=20.0)
    wait_for("connector control state A",
             lambda: read_json(env.connector_state_file).get("state") == "A", timeout=15.0)
    # The business resume reopened the capture device; warm it before the next
    # scene measures a clean captured delta.
    warm_evidence = warm_capture(env, probe, 49990, 12990, "kafka control resume")
    status, _ = http_request(probe.api_port, "/api/v1/health")
    check(status == 200, "probe health must stay HTTP 200 after Kafka recovers")
    return {
        "transitions": ["A", "C", "A"],
        "api_status_during_c": 200,
        "probe_connector_state_c": health_c.get("modules", {}).get("connector", {}).get("state"),
        "probe_kafka_business_c": health_c.get("modules", {}).get("kafka", {}).get("business"),
        "probe_capture_runtime_state_c": capture_state,
        "resume_warmup": warm_evidence,
    }


def scenario_kafka_unreachable_capture_stop(env: Env) -> None:
    """FEAT-06b: fresh C stops the whole business plane; fresh A resumes it.

    ``scenario_kafka_control`` only exercises the A -> C -> A control-state
    plumbing. This scene asserts the data plane: capture/flow runtime, the
    spool (finalize, no new writes), the Zeek veth feed and the Suricata
    handoff feed all stop; the probe/connector endpoints keep answering 200
    with ``business.state=stopped``; frames injected while stopped are neither
    captured nor cached for replay; a fresh A restarts spool + capture and the
    pipeline delivers every post-resume frame.
    """
    scene = "kafka_stop"
    scene_dir = env.run_dir / scene
    spool_dir = scene_dir / "spool"
    handoff_dir = scene_dir / "handoff"
    spool = env.spool_config(spool_dir, handoff=True, max_bytes=64 << 20,
                             segment_bytes=65536, segment_interval_ms=200,
                             retention_ms=600000, recovery_interval_ms=100)
    probe = env.start_probe(scene, spool)
    env.add_rule(probe)

    baseline_ids = list(range(12000, 12060))
    baseline_frames = [
        build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, ident,
                        f"kafka-base:{ident}", payload_size=256)
        for ident in baseline_ids
    ]
    base = probe.stats()
    env.send(baseline_frames, pacing_s=0.001)
    wait_for(
        "all 60 pre-stop frames captured",
        lambda: stats_counter(probe.stats(), "captured")
        - stats_counter(base, "captured") >= 60,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 12000, 12059, keys_for(12000, 60),
                    "Zeek to receive every pre-stop frame")
    wait_pcap_frame_keys(handoff_dir, 12000, 12059, keys_for(12000, 60),
                         "Suricata handoff links to contain every pre-stop frame")
    pre_stop_links = assert_handoff_links(spool_dir, handoff_dir,
                                          settle_timeout=10.0)
    check(pre_stop_links["segments"] > 0,
          "pre-stop handoff link assertion is vacuous (no complete segment)")

    c_ids = list(range(12100, 12200))
    recovery_ids = list(range(12200, 12300))
    stop_evidence: dict = {}
    api_status: dict = {}
    stop_base: dict = {}
    stop_segments: set[str] = set()
    try:
        atomic_write(env.connector_probe_file, "down\n")
        wait_for("connector control state C",
                 lambda: read_json(env.connector_state_file).get("state") == "C",
                 timeout=15.0)

        def stopped_health() -> dict | None:
            health = probe.health()
            business = health.get("business", {})
            modules = health.get("modules", {})
            spool_health = modules.get("spool", {})
            connector = modules.get("connector", {})
            kafka = modules.get("kafka", {})
            if (business.get("state") == "stopped"
                    and business.get("reason") == "kafka_unavailable"
                    and business.get("control_enabled") is True
                    and business.get("last_error") is None
                    and modules.get("capture", {}).get("runtime_state") == "stopped"
                    and modules.get("flow", {}).get("runtime_state") == "stopped"
                    and spool_health.get("state") == "stopped"
                    and spool_health.get("running") is False
                    and spool_health.get("enabled") is True
                    and modules.get("suricata", {}).get("state") == "stopped"
                    and connector.get("state") == "C"
                    and connector.get("stale") is False
                    and kafka.get("state") == "unavailable"
                    and kafka.get("business") == "stopped"):
                return health
            return None

        health_stopped = wait_for("probe business plane to stop on fresh C",
                                  stopped_health, timeout=20.0)
        check(not partial_segments(spool_dir),
              "business stop must finalize (and rename) the active spool .part")
        stop_links = assert_handoff_links(spool_dir, handoff_dir,
                                          settle_timeout=10.0)
        stop_accounting = assert_spool_accounting(
            probe, spool_dir,
            "spool used_bytes to match the finalized files after the stop")
        stop_segments = set(complete_segments(spool_dir))

        for key, label, status in (
            ("probe_health", "probe health", http_request(
                probe.api_port, "/api/v1/health")[0]),
            ("probe_stats", "probe stats", http_request(
                probe.api_port, "/api/v1/stats")[0]),
            ("probe_filters", "probe filters", http_request(
                probe.api_port, "/api/v1/filters")[0]),
            ("connector_healthz", "connector healthz", http_request(
                env.connector_health_port, "/healthz")[0]),
        ):
            api_status[key] = status
            check(status == 200,
                  f"{label} returned HTTP {status} while Kafka is unreachable")
        stats_body = json.loads(http_request(probe.api_port, "/api/v1/stats")[1])
        check(stats_body.get("business", {}).get("state") == "stopped",
              "stats business.state must be stopped while Kafka is unreachable")
        check(stats_body.get("spool", {}).get("state") == "stopped",
              "stats spool.state must be stopped while business is stopped")

        stop_base = probe.stats()
        spool_names_before = sorted(entry.name for entry in spool_dir.iterdir())
        handoff_names_before = sorted(entry.name for entry in handoff_dir.iterdir())
        c_frames = [
            build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, ident,
                            f"kafka-c:{ident}", payload_size=256)
            for ident in c_ids
        ]
        env.send(c_frames, pacing_s=0.001)
        frozen = assert_counters_frozen(
            probe,
            "stopped business: C-phase frames must not be captured or spooled",
            duration=1.0)
        check(sorted(entry.name for entry in spool_dir.iterdir()) == spool_names_before,
              "C-phase frames created a spool file while business was stopped")
        check(sorted(entry.name for entry in handoff_dir.iterdir())
              == handoff_names_before,
              "C-phase frames created a handoff link while business was stopped")
        check(not frame_keys(env.zeek_frames, c_ids[0], c_ids[-1]),
              "C-phase frames reached the Zeek veth feed while business was stopped")
        check(not pcap_frame_keys(handoff_dir, c_ids[0], c_ids[-1]),
              "C-phase frames reached the Suricata handoff while business was stopped")
        check(probe.health().get("business", {}).get("state") == "stopped",
              "business left the stopped state during the C-phase burst")
        stop_evidence = {
            "business": health_stopped.get("business"),
            "capture_runtime_state": health_stopped["modules"]["capture"].get(
                "runtime_state"),
            "flow_runtime_state": health_stopped["modules"]["flow"].get("runtime_state"),
            "spool_state": health_stopped["modules"]["spool"].get("state"),
            "spool_running": health_stopped["modules"]["spool"].get("running"),
            "suricata_state": health_stopped["modules"]["suricata"].get("state"),
            "zeek_state": health_stopped["modules"]["zeek"].get("state"),
            "connector_state": health_stopped["modules"]["connector"].get("state"),
            "connector_stale": health_stopped["modules"]["connector"].get("stale"),
            "kafka": health_stopped["modules"]["kafka"],
            "finalized_segments": len(stop_segments),
            "finalized_links": stop_links,
            "accounting": stop_accounting,
            "c_phase_frames": len(c_frames),
            "frozen_counters": frozen,
        }
    finally:
        try:
            env.connector_probe_file.unlink()
        except FileNotFoundError:
            pass

    def running_health() -> dict | None:
        health = probe.health()
        business = health.get("business", {})
        modules = health.get("modules", {})
        spool_health = modules.get("spool", {})
        if (business.get("state") == "running"
                and business.get("reason") is None
                and business.get("last_error") is None
                and modules.get("capture", {}).get("runtime_state") == "running"
                and modules.get("flow", {}).get("runtime_state") == "running"
                and spool_health.get("state") == "normal"
                and spool_health.get("running") is True
                and modules.get("zeek", {}).get("state") == "available"
                and modules.get("connector", {}).get("state") == "A"
                and modules.get("connector", {}).get("stale") is False
                and modules.get("kafka", {}).get("business") == "running"):
            return health
        return None

    health_running = wait_for("probe business plane to resume on fresh A",
                              running_health, timeout=25.0)
    suricata_state = health_running["modules"].get("suricata", {}).get("state")
    check(suricata_state == "active",
          f"Suricata handoff feed must be active after resume, got {suricata_state!r}")

    warm = warm_capture(env, probe, 49989, 12999, "kafka stop/resume")
    resume_base = probe.stats()
    recovery_frames = [
        build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, ident,
                        f"kafka-recover:{ident}", payload_size=256)
        for ident in recovery_ids
    ]
    env.send(recovery_frames, pacing_s=0.001)
    wait_for(
        "all 100 post-resume frames captured",
        lambda: stats_counter(probe.stats(), "captured")
        - stats_counter(resume_base, "captured") >= 100,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 12200, 12299, keys_for(12200, 100),
                    "Zeek to receive every post-resume frame")
    wait_pcap_frame_keys(handoff_dir, 12200, 12299, keys_for(12200, 100),
                         "Suricata handoff links to contain every post-resume frame")

    def recovery_finalized() -> bool:
        found: set[int] = set()
        for name in complete_segments(spool_dir):
            for frame_bytes in iter_pcap(spool_dir / name):
                info = parse_frame(frame_bytes)
                if info.get("kind") == "ipv4" and isinstance(info.get("ip_id"), int):
                    found.add(int(info["ip_id"]))
        return set(recovery_ids) <= found

    wait_for("spool to finalize every post-resume frame into a complete segment",
             recovery_finalized, timeout=20.0)
    # No measured traffic follows, so the idle rotation finalizes the active
    # segment; reading only complete .pcap files avoids racing the writer.
    wait_for("spool to finalize the post-resume active segment",
             lambda: not partial_segments(spool_dir), timeout=20.0)
    post_links = assert_handoff_links(spool_dir, handoff_dir, settle_timeout=10.0)
    final_stats = probe.stats()
    captured_delta = (stats_counter(final_stats, "captured")
                      - stats_counter(stop_base, "captured"))
    matched_delta = (stats_counter(final_stats, "matched")
                     - stats_counter(stop_base, "matched"))
    filtered_delta = (stats_counter(final_stats, "filtered_out")
                      - stats_counter(stop_base, "filtered_out"))
    # Frames injected while stopped must never be captured or replayed: the
    # captured delta after the stop is exactly the post-resume sends (warm-up +
    # 100 recovery frames), never more.
    check(captured_delta >= 100,
          f"captured delta after resume={captured_delta} < 100")
    check(captured_delta <= warm["sent"] + 100,
          f"captured delta after resume={captured_delta} exceeds the "
          f"{warm['sent']} warm-up + 100 recovery sends; C-phase frames were "
          "captured or replayed")
    check(matched_delta <= warm["matched_delta"] + 100,
          f"matched delta after resume={matched_delta} exceeds the post-resume "
          "sends; C-phase frames were classified after resume")
    check(filtered_delta == 0,
          f"filtered_out moved by {filtered_delta} after the stop; stray frames "
          "entered the filter")

    spool_ids: set[int] = set()
    for name in complete_segments(spool_dir):
        for frame_bytes in iter_pcap(spool_dir / name):
            info = parse_frame(frame_bytes)
            if info.get("kind") == "ipv4" and isinstance(info.get("ip_id"), int):
                spool_ids.add(int(info["ip_id"]))
    leaked_c = sorted(set(c_ids) & spool_ids)
    check(not leaked_c,
          f"C-phase frames were cached and written to the spool after resume: "
          f"{leaked_c[:8]}")
    check(not frame_keys(env.zeek_frames, c_ids[0], c_ids[-1]),
          "C-phase frames were replayed to the Zeek veth feed after resume")
    check(not pcap_frame_keys(handoff_dir, c_ids[0], c_ids[-1]),
          "C-phase frames were replayed to the Suricata handoff after resume")
    check(set(baseline_ids) <= spool_ids,
          "the stop/resume lost pre-stop spool data: "
          f"{sorted(set(baseline_ids) - spool_ids)[:8]}")
    check(set(recovery_ids) <= spool_ids,
          "post-resume frames are missing from the spool: "
          f"{sorted(set(recovery_ids) - spool_ids)[:8]}")
    check(post_links["segments"] >= len(stop_segments),
          "stop/resume evicted spool segments before retention")

    env.results.add(
        "kafka_unreachable_capture_stop",
        "pass",
        "fresh C stopped capture/flow runtime, the spool (finalized, no new writes) "
        "and the Zeek/Suricata feeds while probe API, stats, filters and connector "
        "healthz stayed HTTP 200 with business.state=stopped; 100 C-phase frames "
        "were neither captured nor replayed; fresh A restarted spool + capture and "
        "delivered every post-resume frame",
        {
            "transitions": ["A", "C", "A"],
            "stopped": stop_evidence,
            "api_status_during_c": api_status,
            "c_phase": {
                "frames": len(c_ids),
                "captured": 0,
                "spooled": 0,
                "zeek_frames": 0,
                "suricata_frames": 0,
            },
            "resumed": {
                "business": health_running.get("business"),
                "capture_runtime_state": health_running["modules"]["capture"].get(
                    "runtime_state"),
                "flow_runtime_state": health_running["modules"]["flow"].get(
                    "runtime_state"),
                "spool_state": health_running["modules"]["spool"].get("state"),
                "spool_running": health_running["modules"]["spool"].get("running"),
                "suricata_state": suricata_state,
                "zeek_state": health_running["modules"]["zeek"].get("state"),
                "warmup": warm,
                "captured_delta": captured_delta,
                "matched_delta": matched_delta,
                "recovery_frames": len(recovery_frames),
                "post_resume_links": post_links,
            },
            "no_replay": {
                "c_ids_in_spool": leaked_c,
                "c_ids_in_zeek": 0,
                "c_ids_in_suricata": 0,
            },
        },
    )
    env.stop_probe()


def scenario_peer_down(env: Env, probe: Probe) -> dict:
    env.ip_netns("link", "set", "dev", env.zeek_in, "down")
    try:
        wait_for("dispatch state to report the peer down",
                 lambda: probe.engine_state() == "peer_down", timeout=15.0)
        base = probe.stats()
        frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 6000 + index,
                                  f"down:{index:03d}") for index in range(100)]
        env.send(frames, pacing_s=0.0005)
        wait_for(
            "all 100 down-phase frames captured",
            lambda: stats_counter(probe.stats(), "captured")
            - stats_counter(base, "captured") >= 100,
            timeout=20.0,
        )
        stats = probe.stats()
        captured = stats_counter(stats, "captured") - stats_counter(base, "captured")
        check(captured == 100, f"down-phase captured={captured} != 100")
        wait_for(
            "all_down_drops to count every down-phase frame",
            lambda: stats_counter(probe.stats(), "all_down_drops")
            - stats_counter(base, "all_down_drops") >= 100,
            timeout=10.0,
        )
        final_stats = probe.stats()
        down_drops = (stats_counter(final_stats, "all_down_drops")
                      - stats_counter(base, "all_down_drops"))
        check(down_drops >= 100, f"all_down_drops delta={down_drops} < 100")
        check(not frame_keys(env.zeek_frames, 6000, 6099),
              "a frame leaked to Zeek while the peer was down")

        down_expected = keys_for(6000, 100)
        wait_frame_keys(env.suricata_frames, 6000, 6099, down_expected,
                        "spool handoff to keep writing while the dispatch peer is down")
    finally:
        env.ip_netns("link", "set", "dev", env.zeek_in, "up")

    wait_for("dispatch state to recover after the peer comes up",
             lambda: probe.engine_state() == "available", timeout=15.0)
    recover_base = probe.stats()
    recover = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 6100 + index,
                               f"recover:{index:03d}") for index in range(20)]
    env.send(recover, pacing_s=0.0005)
    wait_for(
        "all 20 recovery frames captured",
        lambda: stats_counter(probe.stats(), "captured")
        - stats_counter(recover_base, "captured") >= 20,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 6100, 6119, keys_for(6100, 20),
                    "stand-in Zeek to receive the recovery frames")
    return {
        "down_frames": 100,
        "all_down_drops": down_drops,
        "spool_frames_while_down": 100,
        "recovered_frames": 20,
        "state_sequence": ["peer_down", "available"],
    }


def scenario_slow_reader(env: Env, probe: Probe) -> dict:
    control = env.zeek_control
    control.mkdir(parents=True, exist_ok=True)
    pause_file = control / "pause"
    run_checked("shrink dispatch veth txqueuelen",
                ["ip", "link", "set", "dev", env.zeek_out, "txqueuelen", "10"])
    try:
        pause_file.write_text("pause\n", encoding="utf-8")
        wait_for("stand-in Zeek reader to pause", lambda: (control / "paused").is_file(),
                 timeout=15.0)
        time.sleep(0.1)

        base = probe.stats()
        frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 3000 + index,
                                  f"slow:{index:04d}", payload_size=256) for index in range(1500)]
        env.send(frames, pacing_s=0.001, burst=100, burst_pause=0.02)
        wait_for(
            "all 1500 slow-phase frames captured (capture must not be back-pressured)",
            lambda: stats_counter(probe.stats(), "captured")
            - stats_counter(base, "captured") >= 1500,
            timeout=30.0,
        )
        stats = probe.stats()
        captured = stats_counter(stats, "captured") - stats_counter(base, "captured")
        check(captured == 1500, f"slow-phase captured={captured} != 1500")
        slow_expected = keys_for(3000, 1500)
        wait_frame_keys(env.suricata_frames, 3000, 4499, slow_expected,
                        "spool handoff to contain every slow-phase frame")
        received = len(frame_keys(env.zeek_frames, 3000, 4499))
        check(received < 1500,
              f"stand-in Zeek received {received}/1500 frames while paused; the reader did not "
              "actually fall behind")
    finally:
        try:
            pause_file.unlink()
        except FileNotFoundError:
            pass
        run_checked("restore dispatch veth txqueuelen",
                    ["ip", "link", "set", "dev", env.zeek_out, "txqueuelen", "1000"])

    wait_for("stand-in Zeek reader to resume", lambda: (control / "resumed").is_file(),
             timeout=15.0)
    time.sleep(1.0)
    wait_for("dispatch to recover after the slow reader resumes",
             lambda: probe.engine_state() == "available", timeout=20.0)
    # A slow reader must only delay the Zeek feed: every frame queued during
    # the pause has to arrive once the reader drains, and a merely slow reader
    # must not surface as a dispatch send error.
    wait_frame_keys(env.zeek_frames, 3000, 4499, slow_expected,
                    "stand-in Zeek to receive every slow-phase frame after resume",
                    timeout=60.0)
    final_received = len(frame_keys(env.zeek_frames, 3000, 4499))
    check(final_received == 1500,
          f"stand-in Zeek received {final_received}/1500 slow-phase frames after resume")
    health = probe.health()
    zeek = health.get("modules", {}).get("zeek", {})
    send_errors = counter_packets(zeek.get("send_errors", {}))
    check(send_errors == 0,
          f"zeek send_errors={send_errors} != 0: a slow reader must not be counted "
          "as a send error")
    result = {
        "injected": 1500,
        "captured": captured,
        "spool_frames": len(slow_expected),
        "zeek_received_while_paused": received,
        "zeek_received_final": final_received,
        "zeek_sent": counter_packets(zeek.get("sent", {})),
        "zeek_send_errors": send_errors,
        "zeek_unavailable_drops": counter_packets(zeek.get("unavailable_drops", {})),
    }
    return result


def scenario_disk_low(env: Env) -> None:
    scene_dir = env.run_dir / "disk_low"
    tmpfs = scene_dir / "tmpfs"
    env.mount_tmpfs(tmpfs, "256k")
    spool = env.spool_config(tmpfs / "spool", max_bytes=1 << 20, min_free_bytes=1 << 20,
                             segment_interval_ms=1000)
    probe = env.start_probe("disk_low", spool)
    env.add_rule(probe)
    wait_for("spool to start in disk_low",
             lambda: probe.health().get("modules", {}).get("spool", {}).get("state")
             == "disk_low", timeout=15.0)
    base = probe.stats()
    frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 7000 + index,
                              f"low:{index:03d}") for index in range(30)]
    env.send(frames, pacing_s=0.002)
    wait_for(
        "all 30 disk-low frames captured",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 30,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 7000, 7029, keys_for(7000, 30),
                    "Zeek to keep receiving during spool disk_low")
    wait_for(
        "spool degraded_drops at the disk-low watermark",
        lambda: probe.stats()["spool"].get("degraded_drops", 0) >= 30, timeout=15.0,
    )
    stats = probe.stats()
    spool_stats = stats["spool"]
    health = probe.health()
    check(health["spool"]["state"] == "disk_low", "health spool state must be disk_low")
    check(health["spool"]["degraded"] is True, "health spool.degraded must be true")
    check(spool_stats["enabled"] is True, "spool must stay enabled in disk_low")
    check(spool_stats["max_bytes"] == 0, "effective max_bytes must be 0 below the watermark")
    check(spool_stats["disk_low_events"] >= 1, "disk_low_events must be counted")
    check(spool_stats["degraded_drops"] >= 30,
          f"degraded_drops={spool_stats['degraded_drops']} < 30")
    check(counter_packets(stats.get("all_down_drops", {})) == 0,
          "capture/dispatch must not be affected by spool disk_low")
    env.results.add(
        "spool_disk_low_degradation",
        "pass",
        "256KiB tmpfs below min_free_bytes=1MiB: spool disk_low, drops counted by reason, "
        "capture + Zeek unaffected",
        {
            "state": health["spool"]["state"],
            "max_bytes": spool_stats["max_bytes"],
            "degraded_drops": spool_stats["degraded_drops"],
            "disk_low_events": spool_stats["disk_low_events"],
            "zeek_frames": 30,
        },
    )
    env.stop_probe()


def scenario_write_error(env: Env) -> None:
    scene_dir = env.run_dir / "write_error"
    tmpfs = scene_dir / "tmpfs"
    env.mount_tmpfs(tmpfs, "4m")
    spool = env.spool_config(tmpfs / "spool", max_bytes=1 << 20, retention_ms=600000,
                             segment_interval_ms=1000, recovery_interval_ms=100)
    probe = env.start_probe("write_error", spool)
    env.add_rule(probe)
    wait_for("spool to start in normal state",
             lambda: probe.health().get("modules", {}).get("spool", {}).get("state")
             == "normal", timeout=15.0)

    base = probe.stats()
    first = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 7100 + index,
                             f"we:{index:03d}", payload_size=256) for index in range(300)]
    env.send(first, pacing_s=0.001)
    wait_for(
        "healthy-phase spool writes to complete a segment",
        lambda: probe.stats()["spool"].get("segments_completed", 0) >= 1, timeout=20.0,
    )
    wait_for(
        "300 healthy-phase frames captured",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 300,
        timeout=20.0,
    )
    # A tmpfs cannot be remounted read-only while the probe still holds an
    # open .part file. The spool rotates an idle segment once
    # segment_interval_ms elapses and then closes the fd, so wait for both the
    # last commit and the closed writer before injecting the fault.
    spool_dir = tmpfs / "spool"
    wait_for(
        "spool to commit every healthy-phase frame and finalize the active segment",
        lambda: probe.stats()["spool"].get("frames_written", 0) >= 300
        and not partial_segments(spool_dir), timeout=20.0,
    )
    before = probe.stats()
    written_before = before["spool"].get("frames_written", 0)
    check(written_before >= 300, "expected all 300 healthy-phase frames in complete segments")

    env.remount(tmpfs, "ro")
    fault = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 7400 + index,
                             f"we-ro:{index:03d}", payload_size=256) for index in range(200)]
    env.send(fault, pacing_s=0.001)
    wait_for(
        "spool to enter write_error",
        lambda: probe.health().get("modules", {}).get("spool", {}).get("state")
        == "write_error", timeout=20.0,
    )
    wait_for(
        "write_error counters",
        lambda: probe.stats()["spool"].get("write_errors", 0) >= 1
        and probe.stats()["spool"].get("degraded_drops", 0) >= 200, timeout=20.0,
    )
    wait_for(
        "all 500 write-error-phase frames captured",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 500,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 7100, 7599, keys_for(7100, 500),
                    "Zeek to keep receiving through the spool write_error")
    fault_stats = probe.stats()["spool"]
    check(fault_stats["state"] == "write_error", "spool state must be write_error")
    check(fault_stats["write_errors"] >= 1, "write_errors must be counted")
    check(fault_stats["degraded_drops"] >= 200,
          f"degraded_drops={fault_stats['degraded_drops']} < 200")

    env.remount(tmpfs, "rw")
    wait_for(
        "spool to recover after the filesystem becomes writable",
        lambda: probe.health().get("modules", {}).get("spool", {}).get("state") == "normal",
        timeout=30.0,
    )
    recovered = probe.health().get("modules", {}).get("spool", {})
    check(recovered.get("disk_recovered_events", 0) >= 1,
          "disk_recovered_events must be counted after write recovery")
    after = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 7600 + index,
                             f"we-recovered:{index:03d}", payload_size=256) for index in range(100)]
    env.send(after, pacing_s=0.001)
    wait_frame_keys(env.zeek_frames, 7600, 7699, keys_for(7600, 100),
                    "Zeek to receive the post-recovery frames")
    wait_for(
        "post-recovery frames to be written again",
        lambda: probe.stats()["spool"].get("current_segment_bytes", 0) > 0
        or probe.stats()["spool"].get("frames_written", 0) > written_before,
        timeout=20.0,
    )
    env.results.add(
        "spool_write_error_and_recovery",
        "pass",
        "tmpfs remounted read-only: spool write_error + degraded drops; remount rw: recovered "
        "and wrote again; capture/Zeek unaffected",
        {
            "write_errors": fault_stats["write_errors"],
            "degraded_drops": fault_stats["degraded_drops"],
            "recovered_events": recovered.get("disk_recovered_events"),
            "segments_before_fault": before["spool"].get("segments_completed"),
            "frames_seen_by_zeek": 500,
            "post_recovery_frames": 100,
        },
    )
    env.stop_probe()


def scenario_spool_unavailable(env: Env) -> None:
    scene_dir = env.run_dir / "spool_unavailable"
    scene_dir.mkdir(parents=True, exist_ok=True)
    blocked_path = scene_dir / "not-a-directory"
    blocked_path.write_text("this is a file, not a spool directory\n", encoding="utf-8")
    spool = env.spool_config(blocked_path)
    probe = env.start_probe("spool_unavailable", spool)
    env.add_rule(probe)
    wait_for("spool unavailable state",
             lambda: probe.health().get("modules", {}).get("spool", {}).get("state")
             == "unavailable", timeout=15.0)
    base = probe.stats()
    frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 7700 + index,
                              f"unavail:{index:03d}") for index in range(30)]
    env.send(frames, pacing_s=0.002)
    wait_for(
        "all 30 frames captured with spool unavailable",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 30,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 7700, 7729, keys_for(7700, 30),
                    "Zeek to receive frames with spool unavailable")
    health = probe.health()
    spool_health = health.get("modules", {}).get("spool", {})
    check(spool_health.get("state") == "unavailable", "spool state must be unavailable")
    check(spool_health.get("degraded") is True, "spool.degraded must be true")
    check(spool_health.get("enabled") is True, "spool must stay enabled")
    check(spool_health.get("running") is False, "spool worker must not run when unavailable")
    check(counter_packets(probe.stats().get("all_down_drops", {})) == 0,
          "dispatch must stay unaffected by an unavailable spool")
    env.results.add(
        "spool_unavailable_degradation",
        "pass",
        "spool.path points at a regular file: spool unavailable, capture + Zeek continue",
        {"state": spool_health.get("state"), "running": spool_health.get("running"),
         "zeek_frames": 30},
    )
    env.stop_probe()


def scenario_handoff_unavailable(env: Env) -> None:
    scene_dir = env.run_dir / "handoff_unavailable"
    spool = env.spool_config(scene_dir / "spool", handoff=True)
    spool["handoff_dir"] = str(env.shm_dir / "handoff")
    probe = env.start_probe("handoff_unavailable", spool)
    env.add_rule(probe)
    wait_for("handoff unavailable state",
             lambda: probe.health().get("modules", {}).get("spool", {}).get("state")
             == "unavailable", timeout=15.0)
    base = probe.stats()
    frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 7800 + index,
                              f"handoff-bad:{index:03d}") for index in range(30)]
    env.send(frames, pacing_s=0.002)
    wait_for(
        "all 30 frames captured with handoff unavailable",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 30,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 7800, 7829, keys_for(7800, 30),
                    "Zeek to receive frames with handoff unavailable")
    spool_health = probe.health().get("modules", {}).get("spool", {})
    check(spool_health.get("state") == "unavailable", "spool state must be unavailable")
    check(spool_health.get("degraded") is True, "spool.degraded must be true")
    log_text = tail(env.logs_dir / "handoff_unavailable-probe.log", lines=400)
    check("same filesystem" in log_text or "handoff" in log_text,
          "probe log must explain the handoff directory failure")
    env.results.add(
        "handoff_unavailable_degradation",
        "pass",
        "/dev/shm handoff on a different filesystem: spool unavailable with a clear reason; "
        "capture + Zeek continue",
        {"state": spool_health.get("state"), "zeek_frames": 30},
    )
    env.stop_probe()


def scenario_restart(env: Env) -> None:
    scene_dir = env.run_dir / "restart"
    spool = env.spool_config(scene_dir / "spool", handoff=True, max_bytes=64 << 20,
                             segment_bytes=65536, segment_interval_ms=60000,
                             retention_ms=600000, recovery_interval_ms=100)
    probe = env.start_probe("restart-1", spool)
    env.add_rule(probe)
    base = probe.stats()
    frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 8000 + index,
                              f"restart:{index:03d}", payload_size=256) for index in range(400)]
    env.send(frames, pacing_s=0.001)
    wait_for(
        "restart-phase frames captured before SIGKILL",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 400,
        timeout=20.0,
    )
    wait_for(
        "one complete segment and one in-flight .part before SIGKILL",
        lambda: len(complete_segments(scene_dir / "spool")) >= 1
        and len(partial_segments(scene_dir / "spool")) >= 1,
        timeout=20.0,
    )
    wait_for(
        "handoff link for the complete segment before SIGKILL",
        lambda: len(complete_segments(scene_dir / "handoff")) >= 1, timeout=15.0,
    )
    complete_before = len(complete_segments(scene_dir / "spool"))
    partial_before = partial_segments(scene_dir / "spool")
    check(not partial_segments(scene_dir / "handoff"),
          "a .part file appeared in handoff before the kill")
    retained_ids: set[int] = set()
    for name in complete_segments(scene_dir / "spool"):
        for frame in iter_pcap(scene_dir / "spool" / name):
            info = parse_frame(frame)
            if info.get("kind") == "ipv4":
                retained_ids.add(int(info["ip_id"]))
    check(retained_ids, "no frames were present in complete segments before the kill")
    probe.process.kill()
    probe.stopped = True
    env.probe = None
    check(partial_segments(scene_dir / "spool"), "SIGKILL did not leave a .part segment to clean")

    probe2 = env.start_probe("restart-2", spool)
    env.add_rule(probe2)
    wait_for(
        "restart to remove the residual .part",
        lambda: probe2.health().get("modules", {}).get("spool", {}).get("startup", {})
        .get("partials_removed", 0) >= 1, timeout=15.0,
    )
    startup = probe2.health().get("modules", {}).get("spool", {}).get("startup", {})
    check(startup.get("partials_removed", 0) >= 1, "startup.partials_removed was not counted")
    check(startup.get("files_skipped", 0) == 0, "restart skipped unknown files")
    check(len(complete_segments(scene_dir / "spool")) == complete_before,
          "restart must retain complete segments")
    assert_handoff_links(scene_dir / "spool", scene_dir / "handoff")

    base2 = probe2.stats()
    second = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 8400 + index,
                              f"restart-after:{index:03d}", payload_size=256)
              for index in range(100)]
    env.send(second, pacing_s=0.001)
    wait_for(
        "post-restart frames captured",
        lambda: stats_counter(probe2.stats(), "captured") - stats_counter(base2, "captured") >= 100,
        timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 8400, 8499, keys_for(8400, 100),
                    "Zeek to receive post-restart frames")
    env.stop_probe()

    spool_names = complete_segments(scene_dir / "spool")
    recovered_ids: set[int] = set()
    for name in spool_names:
        for frame in iter_pcap(scene_dir / "spool" / name):
            info = parse_frame(frame)
            if info.get("kind") == "ipv4":
                recovered_ids.add(int(info["ip_id"]))
    check(retained_ids <= recovered_ids,
          f"complete segments lost frames across the restart: {sorted(retained_ids - recovered_ids)[:8]}")
    check(all(8400 + index in recovered_ids for index in range(100)),
          "post-restart frames were not finalized into a complete segment")
    assert_handoff_links(scene_dir / "spool", scene_dir / "handoff", settle_timeout=5.0)
    env.results.add(
        "spool_restart_partial_cleanup",
        "pass",
        "SIGKILL left a .part + complete segments; restart removed the .part, retained the "
        "complete segments and the handoff links, and kept writing",
        {
            "partial_before": partial_before,
            "partials_removed": startup.get("partials_removed"),
            "complete_segments_retained": complete_before,
            "spool_segments_after": len(spool_names),
            "frames_retained": len(recovered_ids),
        },
    )


def scenario_eviction(env: Env) -> None:
    # Budget and retention need opposite configurations to be deterministic:
    # a short retention window deletes segments before a 1MiB max_bytes budget
    # can ever fill, so the two eviction reasons run as separate sub-scenes.
    budget_dir = env.run_dir / "eviction_budget"
    budget_spool = budget_dir / "spool"
    budget_handoff = budget_dir / "handoff"
    budget_config = env.spool_config(budget_spool, handoff=True, max_bytes=1 << 20,
                                     segment_bytes=65536, segment_interval_ms=100,
                                     retention_ms=600000, recovery_interval_ms=100,
                                     queue_capacity=8192, queue_bytes=8 << 20)
    probe = env.start_probe("eviction_budget", budget_config)
    env.add_rule(probe)
    monitor = HandoffMonitor(budget_spool, budget_handoff)
    monitor.start()
    base = probe.stats()
    frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 9000 + index,
                              f"evict:{index:04d}", payload_size=700) for index in range(1600)]
    # The stand-in Zeek consumer parses/writes every frame in Python; keep the
    # injection rate below its throughput so a scheduling hiccup cannot drop
    # frames in the kernel packet socket and turn the fan-out assertion flaky.
    # Split the batch to prove that handoff links exist while the probe is
    # running and before max_bytes eviction starts (800 frames stay below the
    # 1 MiB budget).
    env.send(frames[:800], pacing_s=0.002)
    wait_for("budget pre-eviction spool segment",
             lambda: len(complete_segments(budget_spool)) >= 1, timeout=15.0)
    budget_pre_links = assert_handoff_links(budget_spool, budget_handoff,
                                            settle_timeout=10.0)
    check(budget_pre_links["segments"] > 0,
          "budget pre-eviction handoff assertion is vacuous (no segment)")
    env.send(frames[800:], pacing_s=0.002)

    def budget_attempt() -> dict | None:
        stats = probe.stats()["spool"]
        if (stats.get("segments_completed", 0) >= 10
                and stats.get("evicted", {}).get("budget_segments", 0) >= 1):
            return stats
        return None

    budget = wait_for("spool segment rotation and max_bytes eviction",
                      budget_attempt, timeout=30.0)
    wait_frame_keys(env.zeek_frames, 9000, 10599, keys_for(9000, 1600),
                    "Zeek to receive every budget-eviction frame")
    wait_for(
        "all 1600 budget-eviction frames captured",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 1600,
        timeout=20.0,
    )
    captured = stats_counter(probe.stats(), "captured") - stats_counter(base, "captured")
    check(captured == 1600, f"budget-eviction captured={captured} != 1600")
    check(budget["evicted"]["budget_segments"] >= 1,
          "max_bytes eviction did not happen")
    check(budget["evicted"].get("budget_bytes", 0) > 0,
          "budget eviction bytes were not counted")
    check(not partial_segments(budget_handoff),
          "handoff contains a partial segment during budget eviction")
    budget_accounting = assert_spool_accounting(
        probe, budget_spool, "budget eviction used_bytes to match on-disk bytes")
    assert_handoff_links(budget_spool, budget_handoff, settle_timeout=10.0)
    env.stop_probe()
    assert_handoff_links(budget_spool, budget_handoff, settle_timeout=10.0)
    budget_monitor = monitor.assert_clean()
    check(budget_monitor["spool_segments_removed"] > 0,
          "handoff monitor did not observe a spool segment removal during max_bytes eviction")
    env.results.add(
        "spool_rotation_budget_eviction",
        "pass",
        "small segment sizes rotated the spool; max_bytes eviction was counted; "
        "pre-eviction handoff links were verified while running; the 10ms monitor "
        "observed spool segment removal and no .part; used_bytes matched on-disk bytes",
        {
            "segments_completed": budget.get("segments_completed"),
            "budget_segments": budget["evicted"]["budget_segments"],
            "budget_bytes": budget["evicted"]["budget_bytes"],
            "pre_eviction_links": budget_pre_links,
            "accounting": budget_accounting,
            **budget_monitor,
        },
    )


    retention_dir = env.run_dir / "eviction_retention"
    retention_spool = retention_dir / "spool"
    retention_handoff = retention_dir / "handoff"
    retention_config = env.spool_config(retention_spool, handoff=True, max_bytes=64 << 20,
                                        segment_bytes=65536, segment_interval_ms=100,
                                        retention_ms=3000, recovery_interval_ms=100,
                                        queue_capacity=8192, queue_bytes=8 << 20)
    probe2 = env.start_probe("eviction_retention", retention_config)
    env.add_rule(probe2)
    monitor2 = HandoffMonitor(retention_spool, retention_handoff)
    monitor2.start()
    base2 = probe2.stats()
    second = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 10600 + index,
                              f"retain:{index:03d}", payload_size=700) for index in range(300)]
    # Prove handoff links exist before retention eviction, while the probe is
    # still running. A small first batch creates a complete segment well
    # inside the 3s retention window; the rest of the traffic follows after
    # the pre-eviction inode/nlink assertion, so retention cannot race it.
    env.send(second[:20], pacing_s=0.001)
    wait_for("retention pre-eviction spool segment",
             lambda: len(complete_segments(retention_spool)) >= 1, timeout=15.0)
    retention_pre_links = assert_handoff_links(retention_spool, retention_handoff,
                                               settle_timeout=10.0)
    check(retention_pre_links["segments"] > 0 and retention_pre_links["links"] > 0,
          "retention pre-eviction handoff assertion is vacuous (no segment/link)")
    pre_eviction_names = set(complete_segments(retention_spool))
    check(pre_eviction_names, "pre-eviction spool segment disappeared before it was recorded")
    env.send(second[20:], pacing_s=0.002)
    wait_for(
        "all 300 retention-phase frames captured",
        lambda: stats_counter(probe2.stats(), "captured")
        - stats_counter(base2, "captured") >= 300, timeout=20.0,
    )
    wait_frame_keys(env.zeek_frames, 10600, 10899, keys_for(10600, 300),
                    "Zeek to receive every retention-phase frame")
    wait_for(
        "spool segments to rotate in the retention phase",
        lambda: probe2.stats()["spool"].get("segments_completed", 0) >= 2, timeout=20.0,
    )
    time.sleep(4.0)

    def retention_attempt() -> dict | None:
        stats_now = probe2.stats()["spool"]
        if (stats_now.get("evicted", {}).get("retention_segments", 0) >= 1
                and not complete_segments(retention_spool)
                and not complete_segments(retention_handoff)):
            return stats_now
        return None

    retention = wait_for(
        "retention_ms eviction to remove spool segments and ready links",
        retention_attempt, timeout=20.0)
    check(retention["evicted"]["retention_segments"] >= 1,
          "retention eviction did not happen")
    check(not partial_segments(retention_handoff),
          "handoff contains a .part after retention eviction")
    retention_accounting = assert_spool_accounting(
        probe2, retention_spool, "retention eviction used_bytes to match on-disk bytes")
    env.stop_probe()
    retention_final_links = assert_handoff_links(retention_spool, retention_handoff,
                                                 settle_timeout=10.0,
                                                 require_nonempty=False)
    final_spool = set(complete_segments(retention_spool))
    final_ready = set(complete_segments(retention_handoff))
    check(not (pre_eviction_names & final_spool),
          f"pre-eviction spool segments survived retention eviction: "
          f"{sorted(pre_eviction_names & final_spool)[:5]}")
    check(not (pre_eviction_names & final_ready),
          f"pre-eviction handoff links survived retention eviction: "
          f"{sorted(pre_eviction_names & final_ready)[:5]}")
    retention_monitor = monitor2.assert_clean()
    check(retention_monitor["spool_segments_removed"] > 0,
          "handoff monitor did not observe a spool segment removal during retention eviction")
    env.results.add(
        "spool_retention_eviction_handoff",
        "pass",
        "retention_ms=3s: pre-eviction handoff links verified while running, then aged "
        "spool segments were removed and ready links cleaned; the 10ms monitor observed "
        "spool removal and final consistency (no orphan ready link); "
        "used_bytes matched on-disk bytes",
        {
            "segments_completed": retention.get("segments_completed"),
            "retention_segments": retention["evicted"]["retention_segments"],
            "retention_bytes": retention["evicted"]["retention_bytes"],
            "pre_eviction_links": retention_pre_links,
            "pre_eviction_segments": sorted(pre_eviction_names),
            "final_cleanup_links": retention_final_links,
            "accounting": retention_accounting,
            **retention_monitor,
        },
    )


def scenario_spool_queue_drop(env: Env) -> None:
    scene_dir = env.run_dir / "queue_drop"
    spool = env.spool_config(scene_dir / "spool", max_bytes=64 << 20,
                             segment_interval_ms=200, retention_ms=600000,
                             queue_capacity=1, queue_bytes=1024)
    probe = env.start_probe("queue_drop", spool)
    env.add_rule(probe)
    # The startup warm-up (72-byte pcap record) fits the 1024-byte queue and
    # is written; wait for its submit outcome to settle so the measured
    # 1442-byte frames are the only submits this scenario counts.
    def warmup_settled() -> bool:
        spool_stats = probe.stats()["spool"]
        return (spool_stats.get("queue_depth", 0) == 0
                and spool_stats.get("frames_written", 0)
                + spool_stats.get("queue_drops", 0)
                + spool_stats.get("degraded_drops", 0) >= 1)

    wait_for("startup warm-up frame to settle in the spool", warmup_settled,
             timeout=10.0)
    base = probe.stats()
    frames = [build_udp_frame(CLIENT_IP, SERVER_IP, CLIENT_SPORT, SERVER_PORT, 11000 + index,
                              f"queue:{index:03d}", payload_size=1400) for index in range(200)]
    env.send(frames, pacing_s=0.001)
    wait_for(
        "all 200 queue-drop frames captured without back-pressure",
        lambda: stats_counter(probe.stats(), "captured") - stats_counter(base, "captured") >= 200,
        timeout=30.0,
    )
    wait_frame_keys(env.zeek_frames, 11000, 11199, keys_for(11000, 200),
                    "Zeek to receive every queue-drop frame")
    base_spool = base["spool"]
    wait_for(
        "spool queue_drops to count the byte-budget rejects",
        lambda: probe.stats()["spool"].get("queue_drops", 0)
        - base_spool.get("queue_drops", 0) >= 200, timeout=15.0,
    )
    spool_stats = probe.stats()["spool"]
    queue_drops = spool_stats.get("queue_drops", 0) - base_spool.get("queue_drops", 0)
    queue_drop_bytes = (spool_stats.get("queue_drop_bytes", 0)
                        - base_spool.get("queue_drop_bytes", 0))
    degraded_drops = (spool_stats.get("degraded_drops", 0)
                      - base_spool.get("degraded_drops", 0))
    frames_written = (spool_stats.get("frames_written", 0)
                      - base_spool.get("frames_written", 0))
    check(queue_drops == 200,
          f"spool queue_drops delta={queue_drops} != 200")
    check(queue_drop_bytes >= 200 * 1400,
          "spool queue_drop_bytes delta is too small")
    check(degraded_drops == 0,
          "queue-budget drops must not be counted as degraded drops")
    check(frames_written == 0,
          "the spool must not write frames when the byte budget is below one frame")
    check(spool_stats.get("state") == "normal", "the spool must stay in normal state")
    stats = probe.stats()
    check(counter_packets(stats.get("queue_drops", {})) == 0,
          "the dispatch queue must not drop during the spool queue test")
    env.results.add(
        "spool_queue_budget_drops",
        "pass",
        "queue_bytes=1024 with 1442-byte frames: every measured frame submit was rejected and "
        "counted as queue_drops, capture and Zeek were unaffected",
        {
            "queue_drops": queue_drops,
            "queue_drop_bytes": queue_drop_bytes,
            "frames_written": frames_written,
            "zeek_frames": 200,
        },
    )
    env.stop_probe()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="probe veth end-to-end harness")
    parser.add_argument("--probe", required=True, help="path to the probe binary")
    parser.add_argument("--connector", required=True, help="path to the probe-connector binary")
    parser.add_argument("--workdir", required=True, help="scratch directory for artifacts")
    parser.add_argument("--summary", default=None, help="summary JSON path (default: workdir)")
    return parser.parse_args(argv)


def suffix_from_environment() -> str:
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if len(run_id) >= 6 and run_id[-6:].isdigit():
        return run_id[-6:]
    return f"{os.getpid() & 0xFFFFFF:06d}"


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    started = time.monotonic()
    workdir = Path(args.workdir).resolve()
    summary_path = Path(args.summary).resolve() if args.summary else workdir / "summary.json"
    results = Results()
    cleanup = Cleanup()
    env: Env | None = None
    try:
        if os.geteuid() != 0:
            raise Failure("the harness must run as root (AF_PACKET, netns, tmpfs)")
        if not Path(args.probe).is_file():
            raise Failure(f"probe binary not found: {args.probe}")
        if not Path(args.connector).is_file():
            raise Failure(f"probe-connector binary not found: {args.connector}")
        workdir.mkdir(parents=True, exist_ok=True)
        env = Env(args, workdir, suffix_from_environment(), cleanup, results)
        env.setup()

        scenarios: list[tuple[str, Callable[[Env], None]]] = [
            ("main", scenario_main),
            ("kafka_unreachable_capture_stop", scenario_kafka_unreachable_capture_stop),
            ("disk_low", scenario_disk_low),
            ("write_error", scenario_write_error),
            ("spool_unavailable", scenario_spool_unavailable),
            ("handoff_unavailable", scenario_handoff_unavailable),
            ("restart", scenario_restart),
            ("eviction", scenario_eviction),
            ("spool_queue_drop", scenario_spool_queue_drop),
        ]
        for name, scenario in scenarios:
            try:
                scenario(env)
            except Failure as exc:
                results.add(name, "fail", str(exc))
                env.dump_diagnostics(workdir / f"diagnostics-{name}.txt", str(exc))
            except Exception:
                detail = traceback.format_exc()
                results.add(name, "fail", detail.splitlines()[-1])
                env.dump_diagnostics(workdir / f"diagnostics-{name}.txt", detail)
                log(detail)
            finally:
                env.stop_probe()
                time.sleep(0.1)
        by_name = {entry["name"]: entry["status"] for entry in results.entries}
        manifest_gaps = {name: by_name.get(name, "missing")
                         for name in sorted(EXPECTED_SCENARIO_RESULTS)
                         if by_name.get(name) != "pass"}
        if manifest_gaps and not results.failed:
            results.add(
                "scenario_manifest",
                "fail",
                "blocking gate results are incomplete (expected 13 pass, 0 skip): "
                f"{manifest_gaps}",
            )
    except Failure as exc:
        results.add("setup", "fail", str(exc))
        if env is not None:
            try:
                env.dump_diagnostics(workdir / "diagnostics-setup.txt", str(exc))
            except Exception as dump_exc:
                log(f"cannot write diagnostics: {dump_exc}")
    except Exception:
        detail = traceback.format_exc()
        results.add("setup", "fail", detail.splitlines()[-1])
        log(detail)
        if env is not None:
            try:
                env.dump_diagnostics(workdir / "diagnostics-setup.txt", detail)
            except Exception as dump_exc:
                log(f"cannot write diagnostics: {dump_exc}")
    finally:
        if env is not None:
            env.stop_all()
            try:
                assert_no_suricata_violations(env, "final", strict=True)
                log("[PASS] suricata_handoff_violations: no .part or unreadable segment recorded")
            except Failure as exc:
                results.add("suricata_handoff_violations", "fail", str(exc))
        cleanup.run()

    duration = time.monotonic() - started
    summary = results.summary(duration)
    summary["workdir"] = str(workdir)
    summary["suffix"] = env.suffix if env is not None else None
    summary["ci"] = {
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "job": os.environ.get("GITHUB_JOB"),
        "runner_os": os.environ.get("RUNNER_OS"),
    }
    write_json(summary_path, summary)
    counts = summary["scenario_counts"]
    log("")
    log(f"scenario counts: {counts['pass']} pass, {counts['fail']} fail, "
        f"{counts['skip']} skip")
    log(f"summary: {json.dumps(summary, sort_keys=True)}")
    if results.failed:
        log("RESULT: FAIL")
        return 1
    log("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
