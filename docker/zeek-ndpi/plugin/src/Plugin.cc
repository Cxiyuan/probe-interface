#include "Plugin.h"

#include <cstdio>
#include <memory>

#include <ndpi_api.h>

#include "NdpiTap.h"
#include "zeek/Conn.h"
#include "zeek/Reporter.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace ndpi_zeek {

Plugin plugin;

zeek::plugin::Configuration Plugin::Configure() {
    EnableHook(zeek::plugin::HOOK_SETUP_ANALYZER_TREE);

    zeek::plugin::Configuration config;
    config.name = "NDPI::Zeek";
    config.description = "nDPI per-connection classification";
    config.version = {0, 3, 0};
    return config;
}

void Plugin::InitPostScript() {
    zeek::plugin::Plugin::InitPostScript();

    // The probe is deployed for self-use / non-commercial use. nDPI 6.0 only
    // loads the dual-licensed TLS, DNS and QUIC dissectors with this license
    // tier; the LGPL-only tier reduces those flows to port guessing.
    ndpi_module_ = ndpi_init_detection_module(nullptr, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);
    if ( ndpi_module_ == nullptr )
        zeek::reporter->FatalError("NDPI::Zeek: nDPI detection module initialization failed");

    // JA3C needs the structured ClientHello (ciphers, extensions, groups, point
    // formats). nDPI keeps it in flow->protos.tls_quic.ja_client, which is only
    // allocated when tls.metadata.ja_data is enabled; the default is "disable"
    // in nDPI 6.0. The buffer is per flow, owned and freed by nDPI
    // (ndpi_free_flow), and costs roughly sizeof(ndpi_tls_client_info) per
    // concurrently tracked TLS/DTLS/QUIC flow.
    //
    // Everything else the fingerprint columns need is on by default:
    // tls.metadata.ja3s_fingerprint, tls.metadata.ja4c_fingerprint,
    // tls.metadata.sha1_fingerprint, tls.metadata.alpn_negotiated.
    const ndpi_cfg_error ja_data_rc =
        ndpi_set_config(ndpi_module_, "tls", "metadata.ja_data", "enable");
    if ( ja_data_rc != NDPI_CFG_OK )
        zeek::reporter->Warning(
            "NDPI::Zeek: cannot enable tls.metadata.ja_data (rc=%d); ndpi_ja3c will stay unset",
            static_cast<int>(ja_data_rc));

    if ( ndpi_finalize_initialization(ndpi_module_) != 0 ) {
        ndpi_exit_detection_module(ndpi_module_);
        ndpi_module_ = nullptr;
        zeek::reporter->FatalError("NDPI::Zeek: nDPI finalization failed");
    }

    std::fprintf(stderr, "NDPI::Zeek plugin loaded (nDPI API %u, revision %s)\n",
                 static_cast<unsigned>(ndpi_get_api_version()), ndpi_revision());
}

void Plugin::Done() {
    if ( ndpi_module_ != nullptr ) {
        ndpi_exit_detection_module(ndpi_module_);
        ndpi_module_ = nullptr;
    }

    zeek::plugin::Plugin::Done();
}

void Plugin::HookSetupAnalyzerTree(zeek::Connection* conn) {
    (void)conn->GetVal();

    auto* adapter = conn->GetSessionAdapter();
    if ( adapter == nullptr || ndpi_module_ == nullptr )
        return;

    adapter->AddTapAnalyzer(std::make_unique<NdpiTap>(ndpi_module_));
}

}  // namespace ndpi_zeek
