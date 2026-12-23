#include "keel/net/stream.h"
#include "keel/net/tls.h"

#include "net_internal.h"

namespace keel::net {

namespace detail {

namespace {
constinit Atomic<u8> g_preferred_tls_backend{0u};
} // namespace

const TlsBackendVtable* select_tls_backend() noexcept {
    const TlsBackendKind pref = from_underlying<TlsBackendKind>(g_preferred_tls_backend.load(MemoryOrder::Acquire));
    if (pref == TlsBackendKind::Native) {
        return native_tls_backend();
    }
    if (pref == TlsBackendKind::OpenSsl) {
        if (const TlsBackendVtable* vt = openssl_tls_backend()) return vt;
    } else if (pref == TlsBackendKind::Schannel) {
        if (const TlsBackendVtable* vt = schannel_tls_backend()) return vt;
    } else if (pref == TlsBackendKind::SecureTransport) {
        if (const TlsBackendVtable* vt = apple_tls_backend()) return vt;
    }

#if defined(KEEL_FREESTANDING)
    return native_tls_backend();
#elif defined(_WIN32)
    if (const TlsBackendVtable* vt = schannel_tls_backend()) return vt;
    if (const TlsBackendVtable* vt = openssl_tls_backend()) return vt;
    return native_tls_backend();
#elif defined(__APPLE__)
    if (const TlsBackendVtable* vt = openssl_tls_backend()) return vt;
    if (const TlsBackendVtable* vt = apple_tls_backend()) return vt;
    return native_tls_backend();
#elif !defined(__EMSCRIPTEN__)
    if (const TlsBackendVtable* vt = openssl_tls_backend()) return vt;
    return native_tls_backend();
#else
    return nullptr;
#endif
}

#if !defined(__EMSCRIPTEN__)
// Ensure linker visibility across translation units.
#endif

} // namespace detail

bool tls_is_available() noexcept { return detail::select_tls_backend() != nullptr; }

TlsBackendKind tls_active_backend() noexcept {
    const auto* vt = detail::select_tls_backend();
    return vt ? vt->kind : TlsBackendKind::None;
}

void set_preferred_tls_backend(TlsBackendKind kind) noexcept {
    detail::g_preferred_tls_backend.store(to_underlying(kind), MemoryOrder::Release);
}

StringRef tls_backend_name(TlsBackendKind kind) noexcept {
    switch (kind) {
    case TlsBackendKind::OpenSsl:
        return "openssl";
    case TlsBackendKind::Schannel:
        return "schannel";
    case TlsBackendKind::SecureTransport:
        return "secure_transport";
    case TlsBackendKind::Native:
        return "native";
    case TlsBackendKind::None:
    default:
        return "none";
    }
}

Result<SelfSignedCert> generate_self_signed_cert(StringRef common_name, Allocator* alloc) {
    const auto* vt = detail::select_tls_backend();
    if (!vt || !vt->generate_self_signed) {
        return Error{ErrorCode::NotSupported, 0};
    }
    return vt->generate_self_signed(common_name.empty() ? StringRef("localhost") : common_name,
                                    alloc ? alloc : default_allocator());
}

TlsClientContext::~TlsClientContext() noexcept {
    if (m_impl) {
        if (const auto* vt = m_vt ? m_vt : detail::select_tls_backend()) {
            vt->destroy_client_ctx(m_impl, m_alloc);
        }
        m_impl = nullptr;
        m_vt = nullptr;
    }
}

TlsClientContext& TlsClientContext::operator=(TlsClientContext&& other) noexcept {
    if (this != &other) {
        if (m_impl) {
            if (const auto* vt = m_vt ? m_vt : detail::select_tls_backend()) {
                vt->destroy_client_ctx(m_impl, m_alloc);
            }
        }
        m_impl = other.m_impl;
        m_alloc = other.m_alloc;
        m_vt = other.m_vt;
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
        other.m_vt = nullptr;
    }
    return *this;
}

Result<TlsClientContext> TlsClientContext::create(const TlsClientConfig& cfg, Allocator* alloc) {
    const auto* vt = detail::select_tls_backend();
    if (!vt || !vt->create_client_ctx) {
        return Error{ErrorCode::NotSupported, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    auto res = vt->create_client_ctx(cfg, a);
    if (res.is_err()) return res.error();
    return TlsClientContext(res.value(), a, vt);
}

TlsServerContext::~TlsServerContext() noexcept {
    if (m_impl) {
        if (const auto* vt = m_vt ? m_vt : detail::select_tls_backend()) {
            vt->destroy_server_ctx(m_impl, m_alloc);
        }
        m_impl = nullptr;
        m_vt = nullptr;
    }
}

TlsServerContext& TlsServerContext::operator=(TlsServerContext&& other) noexcept {
    if (this != &other) {
        if (m_impl) {
            if (const auto* vt = m_vt ? m_vt : detail::select_tls_backend()) {
                vt->destroy_server_ctx(m_impl, m_alloc);
            }
        }
        m_impl = other.m_impl;
        m_alloc = other.m_alloc;
        m_vt = other.m_vt;
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
        other.m_vt = nullptr;
    }
    return *this;
}

Result<TlsServerContext> TlsServerContext::create(const TlsServerConfig& cfg, Allocator* alloc) {
    const auto* vt = detail::select_tls_backend();
    if (!vt || !vt->create_server_ctx) {
        return Error{ErrorCode::NotSupported, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    auto res = vt->create_server_ctx(cfg, a);
    if (res.is_err() && vt->kind != TlsBackendKind::Native &&
        (!cfg.cert_chain_pem.empty() || !cfg.cert_chain_file.empty())) {
        if (const auto* nvt = detail::native_tls_backend()) {
            auto nres = nvt->create_server_ctx(cfg, a);
            if (nres.is_ok()) {
                return TlsServerContext(nres.value(), a, nvt);
            }
        }
    }
    if (res.is_err()) return res.error();
    return TlsServerContext(res.value(), a, vt);
}

TlsStream& TlsStream::operator=(TlsStream&& other) noexcept {
    if (this != &other) {
        keel::discard(close());
        m_impl = other.m_impl;
        m_alloc = other.m_alloc;
        m_vt = other.m_vt;
        other.m_impl = nullptr;
        other.m_alloc = nullptr;
        other.m_vt = nullptr;
    }
    return *this;
}

Result<TlsStream> TlsStream::connect(
    StringRef host,
    u16 port,
    const TlsClientConfig& tls_cfg,
    const TcpOptions& tcp_opts,
    const TlsSession* resume,
    Allocator* alloc
) {
    auto tcp_res = TcpStream::connect_host(host, port, tcp_opts);
    if (tcp_res.is_err()) return tcp_res.error();
    return upgrade_client(move(tcp_res.value()), host, tls_cfg, resume, alloc);
}

Result<TlsStream> TlsStream::upgrade_client(
    TcpStream&& tcp,
    StringRef server_name,
    const TlsClientConfig& tls_cfg,
    const TlsSession* resume,
    Allocator* alloc
) {
    const auto* vt = detail::select_tls_backend();
    if (!vt || !vt->create_client_ctx || !vt->upgrade_client) {
        return Error{ErrorCode::NotSupported, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    auto ctx_res = vt->create_client_ctx(tls_cfg, a);
    if (ctx_res.is_err()) return ctx_res.error();
    detail::TlsClientCtxImpl* owned_ctx = ctx_res.value();

    auto sres = vt->upgrade_client(move(tcp), owned_ctx, owned_ctx, server_name, resume, a);
    if (sres.is_err()) {
        vt->destroy_client_ctx(owned_ctx, a);
        return sres.error();
    }
    return TlsStream(sres.value(), a, vt);
}

Result<TlsStream> TlsStream::upgrade_client_ctx(
    TcpStream&& tcp,
    const TlsClientContext& ctx,
    StringRef server_name,
    const TlsSession* resume,
    Allocator* alloc
) {
    if (!ctx.is_valid()) return Error{ErrorCode::InvalidArgument, 0};
    const auto* vt = ctx.backend_vtable() ? ctx.backend_vtable() : detail::select_tls_backend();
    if (!vt || !vt->upgrade_client) {
        return Error{ErrorCode::NotSupported, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    auto sres = vt->upgrade_client(move(tcp), ctx.impl(), nullptr, server_name, resume, a);
    if (sres.is_err()) return sres.error();
    return TlsStream(sres.value(), a, vt);
}

Result<TlsStream> TlsStream::upgrade_server(
    TcpStream&& tcp,
    const TlsServerContext& ctx,
    Allocator* alloc
) {
    if (!ctx.is_valid()) return Error{ErrorCode::InvalidArgument, 0};
    const auto* vt = ctx.backend_vtable() ? ctx.backend_vtable() : detail::select_tls_backend();
    if (!vt || !vt->upgrade_server) {
        return Error{ErrorCode::NotSupported, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    auto sres = vt->upgrade_server(move(tcp), ctx.impl(), a);
    if (sres.is_err()) return sres.error();
    return TlsStream(sres.value(), a, vt);
}

bool TlsStream::is_open() const noexcept {
    const auto* vt = m_vt ? m_vt : detail::select_tls_backend();
    return m_impl && vt && vt->stream_is_open(m_impl);
}

Result<usize> TlsStream::read(MutByteRef buf) noexcept {
    if (!m_impl) return Error{ErrorCode::InvalidArgument, 0};
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_read(m_impl, buf);
}

Error TlsStream::read_exact(MutByteRef buf) noexcept {
    usize total = 0;
    while (total < buf.size()) {
        auto r = read(buf.slice(total));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) return Error{ErrorCode::EndOfFile, 0};
        total += r.value();
    }
    return Error::ok();
}

Result<usize> TlsStream::write(ByteRef data) noexcept {
    if (!m_impl) return Error{ErrorCode::InvalidArgument, 0};
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_write(m_impl, data);
}

Error TlsStream::write_all(ByteRef data) noexcept {
    usize sent = 0;
    while (sent < data.size()) {
        auto r = write(data.slice(sent));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) return Error{ErrorCode::IoError, 0};
        sent += r.value();
    }
    return Error::ok();
}

Error TlsStream::close_notify() noexcept {
    if (!m_impl) return Error::ok();
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_close_notify(m_impl);
}

TcpStream TlsStream::downgrade_to_tcp() noexcept {
    if (!m_impl) return TcpStream{};
    const auto* vt = m_vt ? m_vt : detail::select_tls_backend();
    TcpStream raw = vt->stream_downgrade(m_impl);
    vt->destroy_stream(m_impl, m_alloc);
    m_impl = nullptr;
    m_alloc = nullptr;
    m_vt = nullptr;
    return raw;
}

Error TlsStream::close() noexcept {
    if (!m_impl) return Error::ok();
    const auto* vt = m_vt ? m_vt : detail::select_tls_backend();
    const Error err = vt->stream_close(m_impl);
    vt->destroy_stream(m_impl, m_alloc);
    m_impl = nullptr;
    m_alloc = nullptr;
    m_vt = nullptr;
    return err;
}

bool TlsStream::is_session_reused() const noexcept {
    if (!m_impl) return false;
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_session_reused(m_impl);
}

bool TlsStream::received_close_notify() const noexcept {
    if (!m_impl) return false;
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_received_close_notify(m_impl);
}

void TlsStream::set_require_close_notify(bool required) noexcept {
    if (m_impl) {
        (m_vt ? m_vt : detail::select_tls_backend())->stream_set_require_close_notify(m_impl, required);
    }
}

Optional<TlsSession> TlsStream::export_session(Allocator* alloc) const {
    if (!m_impl) return kNullOpt;
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_export_session(m_impl, alloc ? alloc : default_allocator());
}

StringRef TlsStream::negotiated_alpn() const noexcept {
    if (!m_impl) return {};
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_alpn(m_impl);
}

void TlsStream::set_io_timeout_ms(u64 timeout_ms) noexcept {
    if (m_impl) (m_vt ? m_vt : detail::select_tls_backend())->stream_tcp(m_impl).set_io_timeout_ms(timeout_ms);
}

u64 TlsStream::io_timeout_ms() const noexcept {
    if (!m_impl) return 0u;
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_tcp_const(m_impl).io_timeout_ms();
}

void TlsStream::set_cancel_flag(const Atomic<bool>* flag) noexcept {
    if (m_impl) (m_vt ? m_vt : detail::select_tls_backend())->stream_tcp(m_impl).set_cancel_flag(flag);
}

Result<SocketAddr> TlsStream::local_addr() const noexcept {
    if (!m_impl) return Error{ErrorCode::InvalidArgument, 0};
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_tcp_const(m_impl).local_addr();
}

Result<SocketAddr> TlsStream::peer_addr() const noexcept {
    if (!m_impl) return Error{ErrorCode::InvalidArgument, 0};
    return (m_vt ? m_vt : detail::select_tls_backend())->stream_tcp_const(m_impl).peer_addr();
}

// ============================================================================
// NetStream & LineReader
// ============================================================================

bool NetStream::is_open() const noexcept {
    if (m_mode == Mode::Plain) return m_tcp.is_open();
    if (m_mode == Mode::Tls) return m_tls.is_open();
    return false;
}

Result<usize> NetStream::read(MutByteRef buf) noexcept {
    if (m_mode == Mode::Plain) return m_tcp.read(buf);
    if (m_mode == Mode::Tls) return m_tls.read(buf);
    return Error{ErrorCode::InvalidArgument, 0};
}

Error NetStream::read_exact(MutByteRef buf) noexcept {
    if (m_mode == Mode::Plain) return m_tcp.read_exact(buf);
    if (m_mode == Mode::Tls) return m_tls.read_exact(buf);
    return Error{ErrorCode::InvalidArgument, 0};
}

Result<usize> NetStream::write(ByteRef data) noexcept {
    if (m_mode == Mode::Plain) return m_tcp.write(data);
    if (m_mode == Mode::Tls) return m_tls.write(data);
    return Error{ErrorCode::InvalidArgument, 0};
}

Error NetStream::write_all(ByteRef data) noexcept {
    if (m_mode == Mode::Plain) return m_tcp.write_all(data);
    if (m_mode == Mode::Tls) return m_tls.write_all(data);
    return Error{ErrorCode::InvalidArgument, 0};
}

Error NetStream::upgrade_client(
    StringRef server_name,
    const TlsClientConfig& cfg,
    const TlsSession* resume,
    Allocator* alloc
) {
    if (m_mode != Mode::Plain || !m_tcp.is_open()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    auto res = TlsStream::upgrade_client(move(m_tcp), server_name, cfg, resume, alloc);
    if (res.is_err()) {
        m_mode = Mode::Closed;
        return res.error();
    }
    m_tls = move(res.value());
    m_mode = Mode::Tls;
    return Error::ok();
}

Error NetStream::upgrade_client_ctx(
    const TlsClientContext& ctx,
    StringRef server_name,
    const TlsSession* resume,
    Allocator* alloc
) {
    if (m_mode != Mode::Plain || !m_tcp.is_open()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    auto res = TlsStream::upgrade_client_ctx(move(m_tcp), ctx, server_name, resume, alloc);
    if (res.is_err()) {
        m_mode = Mode::Closed;
        return res.error();
    }
    m_tls = move(res.value());
    m_mode = Mode::Tls;
    return Error::ok();
}

Error NetStream::upgrade_server(const TlsServerContext& ctx, Allocator* alloc) {
    if (m_mode != Mode::Plain || !m_tcp.is_open()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    auto res = TlsStream::upgrade_server(move(m_tcp), ctx, alloc);
    if (res.is_err()) {
        m_mode = Mode::Closed;
        return res.error();
    }
    m_tls = move(res.value());
    m_mode = Mode::Tls;
    return Error::ok();
}

Error NetStream::downgrade_to_plain() noexcept {
    if (m_mode != Mode::Tls) return Error{ErrorCode::InvalidArgument, 0};
    m_tcp = m_tls.downgrade_to_tcp();
    m_mode = m_tcp.is_open() ? Mode::Plain : Mode::Closed;
    return m_tcp.is_open() ? Error::ok() : Error{ErrorCode::IoError, 0};
}

Error NetStream::close_notify() noexcept {
    if (m_mode == Mode::Tls) return m_tls.close_notify();
    return Error::ok();
}

Error NetStream::close() noexcept {
    Error err = Error::ok();
    if (m_mode == Mode::Tls) {
        err = m_tls.close();
    } else if (m_mode == Mode::Plain) {
        err = m_tcp.close();
    }
    m_mode = Mode::Closed;
    return err;
}

bool NetStream::is_session_reused() const noexcept {
    return (m_mode == Mode::Tls) ? m_tls.is_session_reused() : false;
}

bool NetStream::received_close_notify() const noexcept {
    return (m_mode == Mode::Tls) ? m_tls.received_close_notify() : false;
}

void NetStream::set_require_close_notify(bool required) noexcept {
    if (m_mode == Mode::Tls) {
        m_tls.set_require_close_notify(required);
    }
}

Optional<TlsSession> NetStream::export_tls_session(Allocator* alloc) const {
    if (m_mode != Mode::Tls) return kNullOpt;
    return m_tls.export_session(alloc);
}

StringRef NetStream::negotiated_alpn() const noexcept {
    if (m_mode != Mode::Tls) return {};
    return m_tls.negotiated_alpn();
}

void NetStream::set_io_timeout_ms(u64 timeout_ms) noexcept {
    if (m_mode == Mode::Plain) m_tcp.set_io_timeout_ms(timeout_ms);
    else if (m_mode == Mode::Tls) m_tls.set_io_timeout_ms(timeout_ms);
}

u64 NetStream::io_timeout_ms() const noexcept {
    if (m_mode == Mode::Plain) return m_tcp.io_timeout_ms();
    if (m_mode == Mode::Tls) return m_tls.io_timeout_ms();
    return 0u;
}

void NetStream::set_cancel_flag(const Atomic<bool>* flag) noexcept {
    if (m_mode == Mode::Plain) m_tcp.set_cancel_flag(flag);
    else if (m_mode == Mode::Tls) m_tls.set_cancel_flag(flag);
}

Result<SocketAddr> NetStream::local_addr() const noexcept {
    if (m_mode == Mode::Plain) return m_tcp.local_addr();
    if (m_mode == Mode::Tls) return m_tls.local_addr();
    return Error{ErrorCode::InvalidArgument, 0};
}

Result<SocketAddr> NetStream::peer_addr() const noexcept {
    if (m_mode == Mode::Plain) return m_tcp.peer_addr();
    if (m_mode == Mode::Tls) return m_tls.peer_addr();
    return Error{ErrorCode::InvalidArgument, 0};
}

LineReader::LineReader(usize chunk_capacity, Allocator* alloc) : m_buf(alloc) {
    const usize cap = (chunk_capacity < 512) ? 512 : chunk_capacity;
    m_buf.resize(cap);
}

Result<bool> LineReader::read_line(NetStream& stream, String& out_line, usize max_line_bytes) {
    out_line.clear();
    for (;;) {
        if (m_pos < m_len) {
            const u8* start = m_buf.data() + m_pos;
            const usize avail = m_len - m_pos;
            const void* nl = mem_chr(start, as<u8>('\n'), avail);
            if (nl != nullptr) {
                const usize take = as<usize>(static_cast<const u8*>(nl) - start);
                if (out_line.size() + take > max_line_bytes) {
                    return Error{ErrorCode::Overflow, 0};
                }
                out_line.append(StringRef(reinterpret_cast<const char*>(start), take));
                m_pos += take + 1;
                if (!out_line.empty() && out_line.back() == '\r') {
                    out_line.pop_back();
                }
                return true;
            }

            if (out_line.size() + avail > max_line_bytes) {
                return Error{ErrorCode::Overflow, 0};
            }
            out_line.append(StringRef(reinterpret_cast<const char*>(start), avail));
            m_pos = 0;
            m_len = 0;
        }

        auto n_res = stream.read(MutByteRef(m_buf.data(), m_buf.size()));
        if (n_res.is_err()) return n_res.error();
        if (n_res.value() == 0u) {
            if (out_line.empty()) return false;
            if (out_line.back() == '\r') out_line.pop_back();
            return true;
        }
        m_pos = 0;
        m_len = n_res.value();
    }
}

Result<usize> LineReader::read_some(NetStream& stream, MutByteRef buf) noexcept {
    if (buf.empty()) return usize{0};
    if (m_pos < m_len) {
        const usize avail = m_len - m_pos;
        const usize n = keel::min(avail, buf.size());
        mem_copy(buf.data(), m_buf.data() + m_pos, n);
        m_pos += n;
        if (m_pos == m_len) {
            m_pos = 0;
            m_len = 0;
        }
        return n;
    }
    return stream.read(buf);
}

Error LineReader::read_exact(NetStream& stream, MutByteRef buf) noexcept {
    usize total = 0;
    while (total < buf.size()) {
        auto r = read_some(stream, buf.slice(total));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) return Error{ErrorCode::EndOfFile, 0};
        total += r.value();
    }
    return Error::ok();
}

} // namespace keel::net
