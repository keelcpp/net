#pragma once

#include "keel/array.h"
#include "keel/atomic.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/net/tcp.h"

namespace keel::net {

namespace detail {
struct TlsClientCtxImpl;
struct TlsServerCtxImpl;
struct TlsStreamImpl;
struct TlsBackendVtable;
} // namespace detail

enum class TlsBackendKind : u8 {
    None            = 0,
    OpenSsl         = 1,
    Schannel        = 2,
    SecureTransport = 3,
    Native          = 4,
};

enum class TlsVersion : u8 {
    Tls1_2 = 0,
    Tls1_3 = 1,
};

enum class TlsVerifyMode : u8 {
    Peer = 0, // Verify certificate chain and server hostname
    None = 1, // Skip certificate verification (testing / self-signed endpoints)
};

[[nodiscard]] bool tls_is_available() noexcept;
[[nodiscard]] TlsBackendKind tls_active_backend() noexcept;
[[nodiscard]] StringRef tls_backend_name(TlsBackendKind kind) noexcept;
// Overrides automatic TLS backend selection (`TlsBackendKind::None` restores default).
void set_preferred_tls_backend(TlsBackendKind kind) noexcept;

struct SelfSignedCert {
    String cert_pem;
    String private_key_pem;
    Array<u8> pkcs12_der;

    SelfSignedCert() noexcept = default;
    explicit SelfSignedCert(Allocator* alloc) noexcept
        : cert_pem(alloc), private_key_pem(alloc), pkcs12_der(alloc) {}
};

// Generates an ephemeral self-signed X.509v3 certificate + 2048-bit RSA / ECDSA key pair with SANs
// covering `common_name`, `localhost`, `127.0.0.1`, and `::1`. Ideal for embedded servers and tests.
[[nodiscard]] Result<SelfSignedCert> generate_self_signed_cert(
    StringRef common_name = "localhost",
    Allocator* alloc = nullptr
);

// Serialized TLS session ticket / state for client-side session resumption (e.g. FTPS PROT P data channels).
class TlsSession {
public:
    TlsSession() noexcept = default;
    explicit TlsSession(Array<u8>&& raw) noexcept : m_data(keel::move(raw)) {}

    [[nodiscard]] static TlsSession from_bytes(ByteRef bytes, Allocator* alloc = nullptr) {
        Array<u8> out(alloc);
        out.resize(bytes.size());
        if (!bytes.empty()) {
            mem_copy(out.data(), bytes.data(), bytes.size());
        }
        return TlsSession(keel::move(out));
    }

    [[nodiscard]] TlsSession clone(Allocator* alloc = nullptr) const { return TlsSession(m_data.clone(alloc)); }
    [[nodiscard]] bool empty() const noexcept { return m_data.empty(); }
    [[nodiscard]] ByteRef bytes() const noexcept KEEL_LIFETIMEBOUND { return m_data.as_ref(); }

private:
    Array<u8> m_data;
};

struct TlsClientConfig {
    TlsVerifyMode verify_mode = TlsVerifyMode::Peer;
    TlsVersion min_version = TlsVersion::Tls1_2;
    StringRef ca_cert_pem{};
    StringRef ca_cert_file{};
    StringRef client_cert_pem{};
    StringRef client_key_pem{};
    ArrayRef<StringRef> alpn_protocols{};
};

struct TlsServerConfig {
    TlsVersion min_version = TlsVersion::Tls1_2;
    StringRef cert_chain_pem{};
    StringRef cert_chain_file{};
    StringRef private_key_pem{};
    StringRef private_key_file{};
    ByteRef pkcs12_der{};
    StringRef pkcs12_password{};
    ArrayRef<StringRef> alpn_protocols{};
};

class TlsClientContext {
public:
    constexpr TlsClientContext() noexcept = default;
    ~TlsClientContext() noexcept;

    TlsClientContext(const TlsClientContext&) = delete;
    TlsClientContext& operator=(const TlsClientContext&) = delete;

    constexpr TlsClientContext(TlsClientContext&& other) noexcept
        : m_impl(other.m_impl), m_alloc(other.m_alloc), m_vt(other.m_vt) {
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
        other.m_vt = nullptr;
    }

    TlsClientContext& operator=(TlsClientContext&& other) noexcept;

    [[nodiscard]] static Result<TlsClientContext> create(const TlsClientConfig& cfg, Allocator* alloc = nullptr);
    [[nodiscard]] constexpr bool is_valid() const noexcept { return m_impl != nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] constexpr detail::TlsClientCtxImpl* impl() const noexcept { return m_impl; }
    [[nodiscard]] constexpr const detail::TlsBackendVtable* backend_vtable() const noexcept { return m_vt; }

private:
    constexpr TlsClientContext(detail::TlsClientCtxImpl* p, Allocator* a, const detail::TlsBackendVtable* vt) noexcept
        : m_impl(p), m_alloc(a), m_vt(vt) {}

    detail::TlsClientCtxImpl* m_impl = nullptr;
    Allocator* m_alloc = nullptr;
    const detail::TlsBackendVtable* m_vt = nullptr;
};

class TlsServerContext {
public:
    constexpr TlsServerContext() noexcept = default;
    ~TlsServerContext() noexcept;

    TlsServerContext(const TlsServerContext&) = delete;
    TlsServerContext& operator=(const TlsServerContext&) = delete;

    constexpr TlsServerContext(TlsServerContext&& other) noexcept
        : m_impl(other.m_impl), m_alloc(other.m_alloc), m_vt(other.m_vt) {
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
        other.m_vt = nullptr;
    }

    TlsServerContext& operator=(TlsServerContext&& other) noexcept;

    [[nodiscard]] static Result<TlsServerContext> create(const TlsServerConfig& cfg, Allocator* alloc = nullptr);
    [[nodiscard]] constexpr bool is_valid() const noexcept { return m_impl != nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_valid(); }
    [[nodiscard]] constexpr detail::TlsServerCtxImpl* impl() const noexcept { return m_impl; }
    [[nodiscard]] constexpr const detail::TlsBackendVtable* backend_vtable() const noexcept { return m_vt; }

private:
    constexpr TlsServerContext(detail::TlsServerCtxImpl* p, Allocator* a, const detail::TlsBackendVtable* vt) noexcept
        : m_impl(p), m_alloc(a), m_vt(vt) {}

    detail::TlsServerCtxImpl* m_impl = nullptr;
    Allocator* m_alloc = nullptr;
    const detail::TlsBackendVtable* m_vt = nullptr;
};

// Move-only TLS 1.2 / 1.3 encrypted stream supporting in-place STARTTLS upgrade, session resumption, SNI, and ALPN.
class TlsStream {
public:
    constexpr TlsStream() noexcept = default;
    ~TlsStream() noexcept { keel::discard(close()); }

    TlsStream(const TlsStream&) = delete;
    TlsStream& operator=(const TlsStream&) = delete;

    constexpr TlsStream(TlsStream&& other) noexcept
        : m_impl(other.m_impl), m_alloc(other.m_alloc), m_vt(other.m_vt) {
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
        other.m_vt = nullptr;
    }

    TlsStream& operator=(TlsStream&& other) noexcept;

    [[nodiscard]] static Result<TlsStream> connect(
        StringRef host,
        u16 port,
        const TlsClientConfig& tls_cfg,
        const TcpOptions& tcp_opts = {},
        const TlsSession* resume = nullptr,
        Allocator* alloc = nullptr
    );

    [[nodiscard]] static Result<TlsStream> upgrade_client(
        TcpStream&& tcp,
        StringRef server_name,
        const TlsClientConfig& tls_cfg,
        const TlsSession* resume = nullptr,
        Allocator* alloc = nullptr
    );

    [[nodiscard]] static Result<TlsStream> upgrade_client_ctx(
        TcpStream&& tcp,
        const TlsClientContext& ctx,
        StringRef server_name,
        const TlsSession* resume = nullptr,
        Allocator* alloc = nullptr
    );

    [[nodiscard]] static Result<TlsStream> upgrade_server(
        TcpStream&& tcp,
        const TlsServerContext& ctx,
        Allocator* alloc = nullptr
    );

    [[nodiscard]] bool is_open() const noexcept;
    [[nodiscard]] explicit operator bool() const noexcept { return is_open(); }

    [[nodiscard]] Result<usize> read(MutByteRef buf) noexcept;
    [[nodiscard]] Error read_exact(MutByteRef buf) noexcept;

    [[nodiscard]] Result<usize> write(ByteRef data) noexcept;
    [[nodiscard]] Error write_all(ByteRef data) noexcept;

    // Sends a clean TLS `close_notify` alert without tearing down the underlying TCP socket prematurely.
    [[nodiscard]] Error close_notify() noexcept;

    // Performs TLS `close_notify` and detaches the underlying plain `TcpStream` (e.g. RFC 4217 `CCC`).
    [[nodiscard]] TcpStream downgrade_to_tcp() noexcept;

    [[nodiscard]] Error close() noexcept;

    [[nodiscard]] bool is_session_reused() const noexcept;
    [[nodiscard]] bool received_close_notify() const noexcept;
    void set_require_close_notify(bool required) noexcept;
    [[nodiscard]] Optional<TlsSession> export_session(Allocator* alloc = nullptr) const;
    [[nodiscard]] StringRef negotiated_alpn() const noexcept KEEL_LIFETIMEBOUND;

    void set_io_timeout_ms(u64 timeout_ms) noexcept;
    [[nodiscard]] u64 io_timeout_ms() const noexcept;
    void set_cancel_flag(const Atomic<bool>* flag) noexcept;

    [[nodiscard]] Result<SocketAddr> local_addr() const noexcept;
    [[nodiscard]] Result<SocketAddr> peer_addr() const noexcept;

private:
    constexpr TlsStream(detail::TlsStreamImpl* p, Allocator* a, const detail::TlsBackendVtable* vt) noexcept
        : m_impl(p), m_alloc(a), m_vt(vt) {}

    detail::TlsStreamImpl* m_impl = nullptr;
    Allocator* m_alloc = nullptr;
    const detail::TlsBackendVtable* m_vt = nullptr;
};

} // namespace keel::net
