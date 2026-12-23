#pragma once

#include "keel/net/addr.h"
#include "keel/net/poll.h"
#include "keel/net/tcp.h"
#include "keel/net/tls.h"

namespace keel::net::detail {

[[nodiscard]] Error ensure_net_initialized() noexcept;
[[nodiscard]] Error map_socket_os_error(i32 os_err) noexcept;

struct TlsBackendVtable {
    TlsBackendKind kind = TlsBackendKind::None;

    Result<SelfSignedCert> (*generate_self_signed)(StringRef common_name, Allocator* alloc) = nullptr;

    Result<TlsClientCtxImpl*> (*create_client_ctx)(const TlsClientConfig& cfg, Allocator* alloc) = nullptr;
    void (*destroy_client_ctx)(TlsClientCtxImpl* ctx, Allocator* alloc) noexcept = nullptr;

    Result<TlsServerCtxImpl*> (*create_server_ctx)(const TlsServerConfig& cfg, Allocator* alloc) = nullptr;
    void (*destroy_server_ctx)(TlsServerCtxImpl* ctx, Allocator* alloc) noexcept = nullptr;

    Result<TlsStreamImpl*> (*upgrade_client)(
        TcpStream&& tcp,
        const TlsClientCtxImpl* ctx,
        TlsClientCtxImpl* owned_ctx,
        StringRef server_name,
        const TlsSession* resume,
        Allocator* alloc
    ) = nullptr;

    Result<TlsStreamImpl*> (*upgrade_server)(
        TcpStream&& tcp,
        const TlsServerCtxImpl* ctx,
        Allocator* alloc
    ) = nullptr;

    void (*destroy_stream)(TlsStreamImpl* stream, Allocator* alloc) noexcept = nullptr;
    bool (*stream_is_open)(const TlsStreamImpl* stream) noexcept = nullptr;
    Result<usize> (*stream_read)(TlsStreamImpl* stream, MutByteRef buf) noexcept = nullptr;
    Result<usize> (*stream_write)(TlsStreamImpl* stream, ByteRef data) noexcept = nullptr;
    Error (*stream_close_notify)(TlsStreamImpl* stream) noexcept = nullptr;
    TcpStream (*stream_downgrade)(TlsStreamImpl* stream) noexcept = nullptr;
    Error (*stream_close)(TlsStreamImpl* stream) noexcept = nullptr;

    bool (*stream_session_reused)(const TlsStreamImpl* stream) noexcept = nullptr;
    bool (*stream_received_close_notify)(const TlsStreamImpl* stream) noexcept = nullptr;
    void (*stream_set_require_close_notify)(TlsStreamImpl* stream, bool required) noexcept = nullptr;
    Optional<TlsSession> (*stream_export_session)(const TlsStreamImpl* stream, Allocator* alloc) = nullptr;
    StringRef (*stream_alpn)(const TlsStreamImpl* stream) noexcept = nullptr;
    TcpStream& (*stream_tcp)(TlsStreamImpl* stream) noexcept = nullptr;
    const TcpStream& (*stream_tcp_const)(const TlsStreamImpl* stream) noexcept = nullptr;
};

[[nodiscard]] const TlsBackendVtable* select_tls_backend() noexcept;
[[nodiscard]] const TlsBackendVtable* native_tls_backend() noexcept;
[[nodiscard]] const TlsBackendVtable* openssl_tls_backend() noexcept;
[[nodiscard]] const TlsBackendVtable* schannel_tls_backend() noexcept;
[[nodiscard]] const TlsBackendVtable* apple_tls_backend() noexcept;

} // namespace keel::net::detail
