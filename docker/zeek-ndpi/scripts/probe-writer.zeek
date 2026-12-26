##! SPK-01: route probe's log streams to the PROBE_UDS writer.
##!
##! conn/http/dns/ssl/files are written as JSON frames to probe-connector's
##! Unix domain socket. notice is deliberately left on the default ASCII
##! writer and is never sent to the connector.
##!
##! P0-5 certificate fields: the probe-uds filter created below sets no
##! $exclude, so every &log column of a stream is formatted. For ssl this
##! means a TLS <= 1.2 flow that carries a server Certificate message keeps
##! subject/issuer (RFC 2253 names) and the SHA256 cert_chain_fps array in
##! the raw JSON, even though the base ASCII filter excludes subject/issuer
##! via SSL::log_include_server_certificate_subject_issuer=F. TLS 1.3
##! encrypts the Certificate message, so those columns simply stay unset;
##! ProbeUdsWriter formats with include_unset_fields=false, so unset
##! optional fields are omitted instead of being fabricated as empty values.
##! tests/writer_e2e.py scores this (scenario 3b) on a real TLS 1.2 chain.
##!
##! The writer keeps a bounded per-stream in-memory queue and never blocks
##! Zeek's logging thread. Queue overflow and connector/Kafka failures drop
##! new records and are audited on stderr as "PROBE_UDS audit ...". There is
##! no disk cache in this round (SPK-04 deferred): records dropped while the
##! connector or Kafka is unavailable are lost by design.

@load base/frameworks/logging
@load base/frameworks/reporter
@load base/frameworks/files
@load base/protocols/conn
@load base/protocols/http
@load base/protocols/dns
@load base/protocols/ssl

module ProbeWriter;

export {
	## Connector data-plane socket (writer is the client).
	const socket_path = "/run/probe/zeek-log.sock" &redef;

	## SPK-04 control state file. The writer only reads it to leave the
	## KAFKA_UNAVAILABLE (C) state after the connector reports state "A".
	const state_file = "/run/probe/egress/connector-state.json" &redef;

	## Bounded queue, per stream. New records are dropped when either limit
	## would be exceeded; existing records keep their order.
	const queue_capacity = 8192 &redef;
	const queue_bytes = 16777216 &redef;

	## Frames sent but not yet ACKed. Bounds memory when a slow connector
	## stops reading; the queue then fills and drops new records.
	const max_inflight_frames = 64 &redef;
	const max_inflight_bytes = 8388608 &redef;

	## Exponential reconnect backoff with an upper bound.
	const reconnect_initial_ms = 100 &redef;
	const reconnect_max_ms = 5000 &redef;

	## Bounded non-blocking connect; runs on the writer's sender thread.
	const connect_timeout_ms = 1000 &redef;

	## A send with no progress for this long closes the connection and
	## requeues the unacked payloads.
	const write_stall_timeout_ms = 5000 &redef;

	## Poll interval for the control state file while in C.
	const state_poll_ms = 500 &redef;

	## Bounded drain on Zeek shutdown before remaining records are dropped
	## and audited.
	const flush_timeout_ms = 2000 &redef;

	## Periodic stats audit interval (0 disables periodic lines; the final
	## line is always emitted).
	const audit_interval_ms = 5000 &redef;

	## Filter name attached to each stream.
	const filter_name = "probe-uds" &redef;

	## Set to F to keep the base ASCII writers (used by the writer e2e timer
	## script, which only wants filter_config()).
	const enabled = T &redef;

	## Remove the default ASCII filter for routed streams so records are not
	## duplicated to stdout or log files.
	const remove_default_filter = T &redef;

	## log stream -> connector stream name.
	const routes: table[Log::ID] of string = table(
		[Conn::LOG] = "conn",
		[HTTP::LOG] = "http",
		[DNS::LOG] = "dns",
		[SSL::LOG] = "ssl",
		[Files::LOG] = "files",
	) &redef;

	## Writer config table for one Log::Filter. Exported so site/test scripts
	## can reuse the same option mapping.
	function filter_config(): table[string] of string
		{
		return table(
			["socket"] = socket_path,
			["state_file"] = state_file,
			["queue_capacity"] = fmt("%d", queue_capacity),
			["queue_bytes"] = fmt("%d", queue_bytes),
			["max_inflight_frames"] = fmt("%d", max_inflight_frames),
			["max_inflight_bytes"] = fmt("%d", max_inflight_bytes),
			["reconnect_initial_ms"] = fmt("%d", reconnect_initial_ms),
			["reconnect_max_ms"] = fmt("%d", reconnect_max_ms),
			["connect_timeout_ms"] = fmt("%d", connect_timeout_ms),
			["write_stall_timeout_ms"] = fmt("%d", write_stall_timeout_ms),
			["state_poll_ms"] = fmt("%d", state_poll_ms),
			["flush_timeout_ms"] = fmt("%d", flush_timeout_ms),
			["audit_interval_ms"] = fmt("%d", audit_interval_ms),
		);
		}
}

event zeek_init() &priority=-10
	{
	if ( ! enabled )
		return;

	for ( id, stream in routes )
		{
		if ( id !in Log::active_streams )
			next;

		local filter = Log::Filter(
			$name=filter_name,
			$writer=Log::WRITER_PROBE_UDS,
			$path=stream,
			$config=filter_config());

		# Add before removing anything: if the writer filter cannot be
		# attached, keep the default ASCII writer instead of leaving the
		# stream with no writer at all.
		if ( ! Log::add_filter(id, filter) )
			{
			Reporter::warning(fmt("ProbeWriter: failed to attach PROBE_UDS to %s; keeping the default ASCII writer", stream));
			next;
			}

		if ( remove_default_filter && "default" in Log::get_filter_names(id) )
			Log::remove_filter(id, "default");

		Reporter::info(fmt("ProbeWriter: %s -> PROBE_UDS %s", stream, socket_path));
		}
	}
