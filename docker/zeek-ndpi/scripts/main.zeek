@load base/frameworks/logging
@load base/protocols/conn

# The C++ tap writes these fields on the connection record during
# Connection::Done()/GetVal(), before connection_state_remove is dispatched.
redef record connection += {
	ndpi_master: string &optional;
	ndpi_app: string &optional;
	ndpi_category: string &optional;
	ndpi_confidence: string &optional;
	ndpi_guessed: bool &optional;
	ndpi_risk: count &optional;
	ndpi_risk_score: count &optional;
	ndpi_risk_names: string &optional;
	ndpi_risk_info: string &optional;
	ndpi_tls_version: string &optional;
	ndpi_tls_cipher: string &optional;
	ndpi_sni: string &optional;
	ndpi_tls_subject: string &optional;
	ndpi_tls_issuer: string &optional;
	ndpi_tls_not_before: time &optional;
	ndpi_tls_not_after: time &optional;
	ndpi_quic_version: string &optional;
	ndpi_ja3s: string &optional;
	ndpi_ja3c: string &optional;
	ndpi_ja4c: string &optional;
	ndpi_tls_cert_sha1: string &optional;
	ndpi_tls_alpn: string &optional;
	ndpi_tls_alpn_offered: string &optional;
};

redef record Conn::Info += {
	ndpi_master: string &log &optional;
	ndpi_app: string &log &optional;
	ndpi_category: string &log &optional;
	ndpi_confidence: string &log &optional;
	ndpi_guessed: bool &log &optional;
	ndpi_risk: count &log &optional;
	ndpi_risk_score: count &log &optional;
	ndpi_risk_names: string &log &optional;
	ndpi_risk_info: string &log &optional;
	ndpi_tls_version: string &log &optional;
	ndpi_tls_cipher: string &log &optional;
	ndpi_sni: string &log &optional;
	ndpi_tls_subject: string &log &optional;
	ndpi_tls_issuer: string &log &optional;
	ndpi_tls_not_before: time &log &optional;
	ndpi_tls_not_after: time &log &optional;
	ndpi_quic_version: string &log &optional;
	ndpi_ja3s: string &log &optional;
	ndpi_ja3c: string &log &optional;
	ndpi_ja4c: string &log &optional;
	ndpi_tls_cert_sha1: string &log &optional;
	ndpi_tls_alpn: string &log &optional;
	ndpi_tls_alpn_offered: string &log &optional;
};

# conn.log is written at priority -5, after this default-priority handler.
event connection_state_remove(c: connection)
	{
	if ( ! c?$conn )
		return;

	if ( c?$ndpi_master )
		c$conn$ndpi_master = c$ndpi_master;
	if ( c?$ndpi_app )
		c$conn$ndpi_app = c$ndpi_app;
	if ( c?$ndpi_category )
		c$conn$ndpi_category = c$ndpi_category;
	if ( c?$ndpi_confidence )
		c$conn$ndpi_confidence = c$ndpi_confidence;
	if ( c?$ndpi_guessed )
		c$conn$ndpi_guessed = c$ndpi_guessed;
	if ( c?$ndpi_risk )
		c$conn$ndpi_risk = c$ndpi_risk;
	if ( c?$ndpi_risk_score )
		c$conn$ndpi_risk_score = c$ndpi_risk_score;
	if ( c?$ndpi_risk_names )
		c$conn$ndpi_risk_names = c$ndpi_risk_names;
	if ( c?$ndpi_risk_info )
		c$conn$ndpi_risk_info = c$ndpi_risk_info;
	if ( c?$ndpi_tls_version )
		c$conn$ndpi_tls_version = c$ndpi_tls_version;
	if ( c?$ndpi_tls_cipher )
		c$conn$ndpi_tls_cipher = c$ndpi_tls_cipher;
	if ( c?$ndpi_sni )
		c$conn$ndpi_sni = c$ndpi_sni;
	if ( c?$ndpi_tls_subject )
		c$conn$ndpi_tls_subject = c$ndpi_tls_subject;
	if ( c?$ndpi_tls_issuer )
		c$conn$ndpi_tls_issuer = c$ndpi_tls_issuer;
	if ( c?$ndpi_tls_not_before )
		c$conn$ndpi_tls_not_before = c$ndpi_tls_not_before;
	if ( c?$ndpi_tls_not_after )
		c$conn$ndpi_tls_not_after = c$ndpi_tls_not_after;
	if ( c?$ndpi_quic_version )
		c$conn$ndpi_quic_version = c$ndpi_quic_version;
	if ( c?$ndpi_ja3s )
		c$conn$ndpi_ja3s = c$ndpi_ja3s;
	if ( c?$ndpi_ja3c )
		c$conn$ndpi_ja3c = c$ndpi_ja3c;
	if ( c?$ndpi_ja4c )
		c$conn$ndpi_ja4c = c$ndpi_ja4c;
	if ( c?$ndpi_tls_cert_sha1 )
		c$conn$ndpi_tls_cert_sha1 = c$ndpi_tls_cert_sha1;
	if ( c?$ndpi_tls_alpn )
		c$conn$ndpi_tls_alpn = c$ndpi_tls_alpn;
	if ( c?$ndpi_tls_alpn_offered )
		c$conn$ndpi_tls_alpn_offered = c$ndpi_tls_alpn_offered;
	}
