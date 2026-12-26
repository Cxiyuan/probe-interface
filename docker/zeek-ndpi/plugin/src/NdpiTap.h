#pragma once

#include <cstdint>
#include <string>

#include <ndpi_api.h>

#include "zeek/Val.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace ndpi_zeek {

class NdpiTap final : public zeek::packet_analysis::TapAnalyzer {
public:
    explicit NdpiTap(ndpi_detection_module_struct* ndpi);
    ~NdpiTap() override;

    void Init() override;
    void TapPacket(const zeek::Packet& pkt, zeek::packet_analysis::PacketAction action,
                   zeek::packet_analysis::SkipReason skip_reason) override;
    void UpdateConnVal(zeek::RecordVal* conn_val) override;
    void Done() override;

private:
    void SnapshotResult();
    void SnapshotRisk();
    void SnapshotTls();
    void ReleaseFlow();

    ndpi_detection_module_struct* ndpi_ = nullptr;
    ndpi_flow_struct* flow_ = nullptr;
    ndpi_protocol result_{};
    bool done_ = false;
    uint64_t packets_ = 0;

    std::string master_ = "Unknown";
    std::string app_ = "Unknown";
    std::string category_ = "Unspecified";
    std::string confidence_ = "Unknown";
    bool guessed_ = false;

    // Flow-wide risk metadata (valid for every protocol family).
    uint64_t risk_ = 0;
    uint16_t risk_score_ = 0;
    bool risk_known_ = false;
    std::string risk_names_;
    std::string risk_info_;

    // TLS/DTLS/QUIC metadata. The nDPI flow struct stores these in a union
    // that is only valid for those protocol families, so they are populated
    // behind an explicit protocol-family check in SnapshotTls().
    std::string tls_version_;
    std::string tls_cipher_;
    std::string sni_;
    std::string tls_subject_;
    std::string tls_issuer_;
    std::string quic_version_;
    double tls_not_before_ = 0;
    double tls_not_after_ = 0;
    bool tls_not_before_known_ = false;
    bool tls_not_after_known_ = false;

    // TLS fingerprints and ALPN (W34). Every one of these values is a
    // non-empty token when it was observed, so an empty string doubles as the
    // "not observed" marker and no extra known flag is needed.
    std::string ja3s_;
    std::string ja3c_;
    std::string ja4c_;
    std::string tls_cert_sha1_;
    std::string tls_alpn_;
    std::string tls_alpn_offered_;
};

}  // namespace ndpi_zeek
