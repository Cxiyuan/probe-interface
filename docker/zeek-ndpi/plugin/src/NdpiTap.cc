#include "NdpiTap.h"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <limits>

#include "zeek/ID.h"

namespace ndpi_zeek {

namespace {

// Upper bound applied to every string exported to Zeek. nDPI itself already
// truncates most of these (host_server_name is 80 bytes, risk detail strings
// are built into fixed buffers), but certificate DNs and risk joins are
// caller-sized and must not grow the connection record without bound.
constexpr std::size_t kMaxFieldBytes = 512;

std::string NameOr(const char* value, const char* fallback) {
    if ( value == nullptr || value[0] == '\0' )
        return fallback;

    return value;
}

uint16_t ReadBigEndian16(const unsigned char* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

// Returns the L3 buffer and the number of readable L3 bytes. Zeek's cap_len
// is the captured length of the whole frame, so it must be used as an upper
// bound even when the IP header advertises a larger length.
bool GetL3Buffer(const zeek::Packet& pkt, const unsigned char*& data, unsigned short& length) {
    if ( pkt.ip_hdr == nullptr || pkt.data == nullptr || pkt.cap_len == 0 )
        return false;

    const auto* ip4 = reinterpret_cast<const unsigned char*>(pkt.ip_hdr->IP4_Hdr());
    const auto* ip6 = reinterpret_cast<const unsigned char*>(pkt.ip_hdr->IP6_Hdr());
    const unsigned char* l3 = ip4 != nullptr ? ip4 : ip6;

    if ( l3 == nullptr )
        return false;

    uint64_t available = 0;

    if ( pkt.ip_hdr->Reassembled() ) {
        // Zeek reassembled IP fragments into a separate buffer and made
        // cap_len cover it, but pkt.data still points at the last fragment.
        available = pkt.cap_len;
    }
    else {
        const uintptr_t frame_begin = reinterpret_cast<uintptr_t>(pkt.data);
        const uintptr_t l3_addr = reinterpret_cast<uintptr_t>(l3);
        const uintptr_t frame_end = frame_begin + pkt.cap_len;

        if ( l3_addr < frame_begin || l3_addr >= frame_end )
            return false;

        available = frame_end - l3_addr;
    }

    // Do not use IP_Hdr::HdrLen() for IPv4 or TotalLen() for either family:
    // those accessors dereference the struct ip/ip6_hdr pointer, which lives
    // at the link-layer payload offset and is not necessarily aligned.
    uint64_t header_len = 0;
    uint64_t declared_len = 0;
    if ( ip4 != nullptr ) {
        if ( available < 4 )
            return false;

        header_len = static_cast<uint64_t>(l3[0] & 0x0f) * 4;
        declared_len = ReadBigEndian16(l3 + 2);

        // IPv4 with TSO/GSO may have a zero total-length field. In that case
        // the captured bytes are the only trustworthy length.
        if ( declared_len == 0 && ! pkt.ip_hdr->Reassembled() )
            declared_len = available;
    }
    else {
        if ( available < 6 )
            return false;

        // HdrLen() only consults Zeek's parsed IPv6 header chain, not the
        // unaligned packet buffer, and includes IPv6 extension headers.
        header_len = pkt.ip_hdr->HdrLen();
        declared_len = 40 + ReadBigEndian16(l3 + 4);
    }

    if ( header_len == 0 )
        return false;

    if ( pkt.ip_hdr->Reassembled() ) {
        // Keep the bound valid even if Zeek's reassembly accounting changes:
        // cap_len is the only capture-level upper bound available here.
        if ( declared_len == 0 || declared_len > pkt.cap_len )
            return false;
        available = declared_len;
    }

    uint64_t usable = declared_len < available ? declared_len : available;
    if ( usable < header_len )
        return false;

    // ndpi_detection_process_packet() takes an unsigned short length.
    constexpr uint64_t max_packet_len = std::numeric_limits<unsigned short>::max();
    if ( usable > max_packet_len )
        usable = max_packet_len;
    if ( usable < header_len )
        return false;

    data = l3;
    length = static_cast<unsigned short>(usable);
    return true;
}

// Copy at most min(capacity, kMaxFieldBytes) bytes, replacing ASCII control
// characters so a hostile payload cannot inject tabs, newlines or other log
// delimiters. ``capacity`` bounds the read for fixed-size nDPI buffers
// (ja3_server[33], ja4_client[37]) that are not guaranteed to be terminated
// if a future nDPI fills them completely.
std::string SanitizeString(const char* value, std::size_t capacity = kMaxFieldBytes) {
    if ( value == nullptr )
        return {};

    const std::size_t limit = std::min(capacity, kMaxFieldBytes);

    std::string out;
    out.reserve(limit);

    for ( std::size_t i = 0; i < limit && value[i] != '\0'; ++i ) {
        const auto byte = static_cast<unsigned char>(value[i]);
        out.push_back(byte < 0x20 || byte == 0x7f ? '?' : static_cast<char>(byte));
    }

    return out;
}

void AppendToken(std::string& out, const char* token) {
    if ( token == nullptr || token[0] == '\0' )
        return;

    if ( out.size() >= kMaxFieldBytes )
        return;

    if ( ! out.empty() )
        out.push_back(';');

    const std::size_t room = kMaxFieldBytes - out.size();
    out.append(token, std::min(std::strlen(token), room));
}

// One component of a JA3 pre-image: unsigned decimal values joined by '-'.
// An empty list stays empty, which is the JA3 encoding for "component not
// offered" (e.g. "771,4865-4866,,29-23,0"). nDPI caps every list at
// MAX_NUM_JA entries; the clamp is repeated here so a corrupted count can
// never walk past the arrays inside ndpi_tls_client_info.
void AppendDecimalList(std::string& out, const u_int16_t* values, u_int16_t count) {
    const u_int16_t limit =
        count < static_cast<u_int16_t>(MAX_NUM_JA) ? count : static_cast<u_int16_t>(MAX_NUM_JA);

    for ( u_int16_t i = 0; i < limit; ++i ) {
        if ( i > 0 )
            out.push_back('-');

        out.append(std::to_string(values[i]));
    }
}

// Lowercase hex rendering used for both fingerprints nDPI keeps as raw bytes
// (SHA-1) and the MD5 we compute for JA3C.
std::string HexLower(const unsigned char* bytes, std::size_t length) {
    static constexpr char kHexDigits[] = "0123456789abcdef";

    std::string out;
    out.reserve(length * 2);

    for ( std::size_t i = 0; i < length; ++i ) {
        out.push_back(kHexDigits[(bytes[i] >> 4) & 0x0f]);
        out.push_back(kHexDigits[bytes[i] & 0x0f]);
    }

    return out;
}

// The nDPI flow struct keeps TLS/DTLS/QUIC metadata in the protos union; it
// must not be read for other protocol families or it aliases unrelated state.
bool IsTlsLike(const ndpi_protocol& protocol) {
    const auto is_tls_family = [](uint16_t proto) {
        return proto == NDPI_PROTOCOL_TLS || proto == NDPI_PROTOCOL_DTLS ||
               proto == NDPI_PROTOCOL_QUIC;
    };

    return is_tls_family(protocol.proto.master_protocol) ||
           is_tls_family(protocol.proto.app_protocol);
}

std::string RiskNames(ndpi_risk risk) {
    std::string names;
    const auto max_risk = static_cast<uint32_t>(NDPI_MAX_RISK);

    for ( uint32_t bit = 1; bit < max_risk; ++bit ) {
        if ( (risk & (static_cast<ndpi_risk>(1) << bit)) == 0 )
            continue;

        AppendToken(names, ndpi_risk2str(static_cast<ndpi_risk_enum>(bit)));

        if ( names.size() >= kMaxFieldBytes )
            break;
    }

    return SanitizeString(names.c_str());
}

}  // namespace

NdpiTap::NdpiTap(ndpi_detection_module_struct* ndpi) : ndpi_(ndpi) {}

NdpiTap::~NdpiTap() { ReleaseFlow(); }

void NdpiTap::Init() {
    if ( ndpi_ == nullptr || flow_ != nullptr )
        return;

    flow_ = static_cast<ndpi_flow_struct*>(ndpi_flow_malloc(SIZEOF_FLOW_STRUCT));
    if ( flow_ != nullptr )
        std::memset(flow_, 0, SIZEOF_FLOW_STRUCT);
}

void NdpiTap::TapPacket(const zeek::Packet& pkt, zeek::packet_analysis::PacketAction action,
                        zeek::packet_analysis::SkipReason skip_reason) {
    (void)action;
    (void)skip_reason;

    if ( ndpi_ == nullptr || done_ || flow_ == nullptr || flow_->state == NDPI_STATE_CLASSIFIED )
        return;

    const unsigned char* l3 = nullptr;
    unsigned short l3_len = 0;
    if ( ! GetL3Buffer(pkt, l3, l3_len) )
        return;

    const uint64_t packet_time_ms =
        static_cast<uint64_t>(pkt.ts.tv_sec) * 1000ULL + static_cast<uint64_t>(pkt.ts.tv_usec) / 1000ULL;

    // Let nDPI infer direction from the TCP handshake and ports. Mapping
    // pkt.is_orig here is unreliable during Zeek's TCP role flips.
    ndpi_flow_input_info input_info{};
    input_info.in_pkt_dir = NDPI_IN_PKT_DIR_UNKNOWN;
    input_info.seen_flow_beginning = NDPI_FLOW_BEGINNING_UNKNOWN;

    result_ = ndpi_detection_process_packet(ndpi_, flow_, l3, l3_len, packet_time_ms, &input_info);
    ++packets_;
}

void NdpiTap::Done() {
    if ( done_ )
        return;

    done_ = true;

    if ( flow_ != nullptr && ndpi_ != nullptr && packets_ > 0 && flow_->state != NDPI_STATE_CLASSIFIED )
        result_ = ndpi_detection_giveup(ndpi_, flow_);

    SnapshotResult();
    ReleaseFlow();
}

void NdpiTap::SnapshotResult() {
    if ( ndpi_ != nullptr ) {
        master_ = NameOr(ndpi_get_proto_name(ndpi_, result_.proto.master_protocol), "Unknown");
        app_ = NameOr(ndpi_get_proto_name(ndpi_, result_.proto.app_protocol), "Unknown");
        category_ = NameOr(ndpi_category_get_name(ndpi_, result_.category), "Unspecified");
    }

    if ( flow_ != nullptr ) {
        confidence_ = NameOr(ndpi_confidence_get_name(flow_->confidence), "Unknown");
        guessed_ = flow_->protocol_was_guessed != 0;
    }

    SnapshotRisk();
    SnapshotTls();
}

void NdpiTap::SnapshotRisk() {
    if ( flow_ == nullptr || packets_ == 0 )
        return;

    risk_known_ = true;
    risk_ = static_cast<uint64_t>(flow_->risk);

    uint16_t client_score = 0;
    uint16_t server_score = 0;
    risk_score_ = ndpi_risk2score(flow_->risk, &client_score, &server_score);

    risk_names_ = RiskNames(flow_->risk);

    char info[kMaxFieldBytes + 1] = {};
    if ( ndpi_get_flow_risk_info(flow_, info, static_cast<u_int>(sizeof(info)), 0) != nullptr )
        risk_info_ = SanitizeString(info);
}

void NdpiTap::SnapshotTls() {
    if ( flow_ == nullptr || ! IsTlsLike(result_) )
        return;

    const auto& tls = flow_->protos.tls_quic;

    if ( tls.ssl_version != 0 ) {
        char version[32] = {};
        if ( ndpi_ssl_version2str(version, static_cast<int>(sizeof(version)), tls.ssl_version, nullptr) !=
             nullptr )
            tls_version_ = SanitizeString(version);
    }

    if ( tls.server_cipher != 0 ) {
        char unknown_cipher[8] = {};
        const char* cipher = ndpi_cipher2str(tls.server_cipher, unknown_cipher);
        if ( cipher != nullptr )
            tls_cipher_ = SanitizeString(cipher);
    }

    // host_server_name holds the TLS/QUIC SNI for these protocol families.
    sni_ = SanitizeString(flow_->host_server_name);

    if ( tls.subjectDN != nullptr )
        tls_subject_ = SanitizeString(tls.subjectDN);
    if ( tls.issuerDN != nullptr )
        tls_issuer_ = SanitizeString(tls.issuerDN);

    if ( tls.notBefore != 0 ) {
        tls_not_before_ = static_cast<double>(tls.notBefore);
        tls_not_before_known_ = true;
    }
    if ( tls.notAfter != 0 ) {
        tls_not_after_ = static_cast<double>(tls.notAfter);
        tls_not_after_known_ = true;
    }

    if ( tls.quic_version != 0 ) {
        char version[32] = {};
        if ( ndpi_quic_version2str(version, static_cast<int>(sizeof(version)), tls.quic_version) != nullptr )
            quic_version_ = SanitizeString(version);
    }

    // Server-side JA3 (JA3S). nDPI hashes the ServerHello itself and stores
    // the 32 lowercase hex digits; the buffer stays zero-filled when no
    // ServerHello was dissected (half-open flows, TLS 1.3 reshuffling), so an
    // empty string means "not observed".
    ja3s_ = SanitizeString(tls.ja3_server, sizeof(tls.ja3_server));

    // Client-side JA4 as rendered by nDPI (36 characters, see DESIGN.md).
    ja4c_ = SanitizeString(tls.ja4_client, sizeof(tls.ja4_client));

    // Client-side JA3 (JA3C) has no nDPI output field: rebuild the pre-image
    // from the structured ClientHello and hash it. nDPI only allocates
    // ja_client when tls.metadata.ja_data is enabled (Plugin::InitPostScript)
    // and only copies it after it computed JA4, which sorts the cipher and
    // extension lists in place (see DESIGN.md for the consequence).
    if ( tls.ja_client != nullptr ) {
        const ndpi_tls_client_info& ja = *tls.ja_client;

        // JA3 = SSLVersion,Ciphers,Extensions,EllipticCurves,PointFormats.
        // A zero version or an empty cipher list cannot form a usable
        // pre-image, so those flows keep the column unset instead of
        // exporting a hash of partial data.
        if ( ja.tls_handshake_version != 0 && ja.num_ciphers > 0 ) {
            std::string pre_image;
            pre_image.reserve(256);

            pre_image.append(std::to_string(ja.tls_handshake_version));
            pre_image.push_back(',');
            AppendDecimalList(pre_image, ja.cipher, ja.num_ciphers);
            pre_image.push_back(',');
            AppendDecimalList(pre_image, ja.tls_extension, ja.num_tls_extensions);
            pre_image.push_back(',');
            AppendDecimalList(pre_image, ja.elliptic_curve_group, ja.num_elliptic_curve_groups);
            pre_image.push_back(',');
            AppendDecimalList(pre_image, ja.elliptic_curve_point_format,
                              ja.num_elliptic_curve_point_format);

            unsigned char digest[16] = {};
            ndpi_md5(reinterpret_cast<const u_char*>(pre_image.data()), pre_image.size(), digest);
            ja3c_ = HexLower(digest, sizeof(digest));
        }
    }

    // SHA-1 of the first certificate in the Certificate message. nDPI keeps
    // the raw 20 bytes; an unparsed certificate leaves them zero-filled, and
    // a digest of all zeros is never exported (it is not a real fingerprint).
    bool sha1_set = false;
    for ( const auto byte : tls.sha1_certificate_fingerprint ) {
        if ( byte != 0 ) {
            sha1_set = true;
            break;
        }
    }

    if ( sha1_set )
        tls_cert_sha1_ = HexLower(tls.sha1_certificate_fingerprint,
                                 sizeof(tls.sha1_certificate_fingerprint));

    // negotiated_alpn is the ServerHello selection; advertised_alpns is the
    // ClientHello offer list, comma separated by nDPI ("h2,http/1.1"). Both
    // are heap buffers owned by nDPI and NULL when absent.
    tls_alpn_ = SanitizeString(tls.negotiated_alpn);
    tls_alpn_offered_ = SanitizeString(tls.advertised_alpns);
}

void NdpiTap::ReleaseFlow() {
    if ( flow_ != nullptr ) {
        ndpi_free_flow(flow_);
        flow_ = nullptr;
    }
}

void NdpiTap::UpdateConnVal(zeek::RecordVal* conn_val) {
    if ( conn_val == nullptr || ! zeek::id::connection )
        return;

    const auto assign_string = [conn_val](const char* field, const std::string& value) {
        if ( value.empty() )
            return;

        const int offset = zeek::id::connection->FieldOffset(field);
        if ( offset >= 0 )
            conn_val->Assign(offset, value);
    };

    const auto assign_count = [conn_val](const char* field, uint64_t value) {
        const int offset = zeek::id::connection->FieldOffset(field);
        if ( offset >= 0 )
            conn_val->Assign(offset, value);
    };

    const auto assign_time = [conn_val](const char* field, double value) {
        const int offset = zeek::id::connection->FieldOffset(field);
        if ( offset >= 0 )
            conn_val->AssignTime(offset, value);
    };

    assign_string("ndpi_master", master_);
    assign_string("ndpi_app", app_);
    assign_string("ndpi_category", category_);
    assign_string("ndpi_confidence", confidence_);

    const int guessed_offset = zeek::id::connection->FieldOffset("ndpi_guessed");
    if ( guessed_offset >= 0 )
        conn_val->Assign(guessed_offset, guessed_);

    if ( risk_known_ ) {
        assign_count("ndpi_risk", risk_);
        assign_count("ndpi_risk_score", static_cast<uint64_t>(risk_score_));
    }

    assign_string("ndpi_risk_names", risk_names_);
    assign_string("ndpi_risk_info", risk_info_);
    assign_string("ndpi_tls_version", tls_version_);
    assign_string("ndpi_tls_cipher", tls_cipher_);
    assign_string("ndpi_sni", sni_);
    assign_string("ndpi_tls_subject", tls_subject_);
    assign_string("ndpi_tls_issuer", tls_issuer_);
    assign_string("ndpi_quic_version", quic_version_);
    assign_string("ndpi_ja3s", ja3s_);
    assign_string("ndpi_ja3c", ja3c_);
    assign_string("ndpi_ja4c", ja4c_);
    assign_string("ndpi_tls_cert_sha1", tls_cert_sha1_);
    assign_string("ndpi_tls_alpn", tls_alpn_);
    assign_string("ndpi_tls_alpn_offered", tls_alpn_offered_);

    if ( tls_not_before_known_ )
        assign_time("ndpi_tls_not_before", tls_not_before_);
    if ( tls_not_after_known_ )
        assign_time("ndpi_tls_not_after", tls_not_after_);
}

}  // namespace ndpi_zeek
