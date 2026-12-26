##! Copy the connection's Community ID (Zeek Community ID v1) onto every
##! routed protocol log record.
##!
##! policy/protocols/conn/community-id-logging computes the Community ID v1
##! hash in new_connection() from the conn_id and adds community_id to
##! conn.log only. probe-connector takes the envelope community_id, and the
##! Kafka partition key, from the raw record's top-level community_id. Every
##! ssl/http/dns/quic record must therefore carry the same value as the conn
##! record of its uid.
##!
##! The value is copied from c$conn$community_id; nothing is recomputed or
##! fabricated here. Records whose uid has no copied value keep the optional
##! field unset (the JSON writer omits it) and the connector falls back to its
##! probe_id:event_id partition key.
##!
##! The copy runs in each stream's Log::PolicyHook, the last point before the
##! logging framework serializes the record for its filters. A per-uid cache
##! is required because protocol finalization (Conn::RemovalHook: SSL, HTTP,
##! DNS) runs during connection_state_remove, when the session is already out
##! of the session table and lookup_connection() no longer resolves it. The
##! cache is filled in new_connection() and dropped only after every protocol
##! log of that connection has been written.

@load base/frameworks/logging
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/quic
@load base/protocols/ssl
@load policy/protocols/conn/community-id-logging

module ProbeCommunityID;

## Community ID copied from c$conn$community_id, keyed by connection uid.
## Entries are added in new_connection() and removed in the last
## connection_state_remove() handler for the connection.
global by_uid: table[string] of string;

redef record SSL::Info += {
	## Zeek Community ID v1 of the connection, copied from conn.log.
	community_id: string &optional &log;
};

redef record HTTP::Info += {
	## Zeek Community ID v1 of the connection, copied from conn.log.
	community_id: string &optional &log;
};

redef record DNS::Info += {
	## Zeek Community ID v1 of the connection, copied from conn.log.
	community_id: string &optional &log;
};

redef record QUIC::Info += {
	## Zeek Community ID v1 of the connection, copied from conn.log.
	community_id: string &optional &log;
};

# Conn::set_conn() runs at &priority=100 and the CommunityID policy at
# &priority=5, so both c$conn and c$conn$community_id are set here.
event new_connection(c: connection) &priority=0
	{
	if ( ! c?$conn || ! c$conn?$community_id )
		return;

	if ( c$conn$community_id != "" )
		by_uid[c$uid] = c$conn$community_id;
	}

# Conn removal hooks (SSL/HTTP/DNS finalization) run at &priority=-3 and
# conn.log is written at &priority=-5; keep the cache until both are done.
# Nothing writes protocol logs for this uid after this point, so dropping the
# entry here cannot race a writer. (A deferred log write, e.g. via
# SSL::delay_log, would simply leave the optional field unset - it is never
# filled with a guessed value.)
event connection_state_remove(c: connection) &priority=-100
	{
	delete by_uid[c$uid];
	}

hook SSL::log_policy(rec: SSL::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( ! rec?$community_id && (rec$uid in by_uid) )
		rec$community_id = by_uid[rec$uid];
	}

hook HTTP::log_policy(rec: HTTP::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( ! rec?$community_id && (rec$uid in by_uid) )
		rec$community_id = by_uid[rec$uid];
	}

hook DNS::log_policy(rec: DNS::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( ! rec?$community_id && (rec$uid in by_uid) )
		rec$community_id = by_uid[rec$uid];
	}

# QUIC handshakes also populate SSL::Info (ssl.log) through the ssl_* events;
# this hook covers QUIC's own quic.log records.
hook QUIC::log_policy(rec: QUIC::Info, id: Log::ID, filter: Log::Filter)
	{
	if ( ! rec?$community_id && (rec$uid in by_uid) )
		rec$community_id = by_uid[rec$uid];
	}
