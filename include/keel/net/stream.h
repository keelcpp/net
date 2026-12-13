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
#include "keel/net/tls.h"

namespace keel::net {

// Flat move-only stream unifying plain `TcpStream` and encrypted `TlsStream` without virtual dispatch chains.
// Supports in-place STARTTLS client/server upgrades (`AUTH TLS`, HTTP `CONNECT`) and `CCC` downgrades.
class NetStream {
public:
    constexpr NetStream() noexcept = default;
    explicit NetStream(TcpStream&& tcp) noexcept : m_tcp(keel::move(tcp)), m_mode(Mode::Plain) {
        if (!m_tcp.is_open()) m_mode = Mode::Closed;
    }
    explicit NetStream(TlsStream&& tls) noexcept : m_tls(keel::move(tls)), m_mode(Mode::Tls) {
        if (!m_tls.is_open()) m_mode = Mode::Closed;
    }

    ~NetStream() noexcept { keel::discard(close()); }

    NetStream(const NetStream&) = delete;
    NetStream& operator=(const NetStream&) = delete;

    NetStream(NetStream&& other) noexcept
        : m_tcp(keel::move(other.m_tcp)), m_tls(keel::move(other.m_tls)), m_mode(other.m_mode) {
        other.m_mode = Mode::Closed;
    }

    NetStream& operator=(NetStream&& other) noexcept {
        if (this != &other) {
            keel::discard(close());
            m_tcp = keel::move(other.m_tcp);
            m_tls = keel::move(other.m_tls);
            m_mode = other.m_mode;
            other.m_mode = Mode::Closed;
        }
        return *this;
    }

    [[nodiscard]] bool is_open() const noexcept;
    [[nodiscard]] explicit operator bool() const noexcept { return is_open(); }
    [[nodiscard]] constexpr bool is_tls() const noexcept { return m_mode == Mode::Tls; }

    [[nodiscard]] Result<usize> read(MutByteRef buf) noexcept;
    [[nodiscard]] Error read_exact(MutByteRef buf) noexcept;

    [[nodiscard]] Result<usize> write(ByteRef data) noexcept;
    [[nodiscard]] Error write_all(ByteRef data) noexcept;
    [[nodiscard]] Error write_str(StringRef text) noexcept {
        return write_all(ByteRef(reinterpret_cast<const u8*>(text.data()), text.size()));
    }

    [[nodiscard]] Error upgrade_client(
        StringRef server_name,
        const TlsClientConfig& cfg,
        const TlsSession* resume = nullptr,
        Allocator* alloc = nullptr
    );

    [[nodiscard]] Error upgrade_client_ctx(
        const TlsClientContext& ctx,
        StringRef server_name,
        const TlsSession* resume = nullptr,
        Allocator* alloc = nullptr
    );

    [[nodiscard]] Error upgrade_server(const TlsServerContext& ctx, Allocator* alloc = nullptr);

    [[nodiscard]] Error downgrade_to_plain() noexcept;
    [[nodiscard]] Error close_notify() noexcept;
    [[nodiscard]] Error close() noexcept;

    [[nodiscard]] bool is_session_reused() const noexcept;
    [[nodiscard]] bool received_close_notify() const noexcept;
    void set_require_close_notify(bool required) noexcept;
    [[nodiscard]] Optional<TlsSession> export_tls_session(Allocator* alloc = nullptr) const;
    [[nodiscard]] StringRef negotiated_alpn() const noexcept KEEL_LIFETIMEBOUND;

    void set_io_timeout_ms(u64 timeout_ms) noexcept;
    [[nodiscard]] u64 io_timeout_ms() const noexcept;
    void set_cancel_flag(const Atomic<bool>* flag) noexcept;

    [[nodiscard]] Result<SocketAddr> local_addr() const noexcept;
    [[nodiscard]] Result<SocketAddr> peer_addr() const noexcept;

private:
    enum class Mode : u8 {
        Closed = 0,
        Plain  = 1,
        Tls    = 2,
    };

    TcpStream m_tcp{};
    TlsStream m_tls{};
    Mode m_mode = Mode::Closed;
};

// Bounded read-ahead line and byte reader for text-framed protocols (FTP, HTTP/1.1, WebSocket Upgrade).
class LineReader {
public:
    explicit LineReader(usize chunk_capacity = 4096, Allocator* alloc = nullptr);

    LineReader(const LineReader&) = delete;
    LineReader& operator=(const LineReader&) = delete;
    LineReader(LineReader&&) noexcept = default;
    LineReader& operator=(LineReader&&) noexcept = default;

    // Reads one `\n`-terminated line (stripping trailing `\r\n` or `\n`) into `out_line`.
    // Returns `true` when a line was read, `false` on clean EOF before any bytes, or
    // `ErrorCode::Overflow` if a line exceeds `max_line_bytes` without a newline.
    [[nodiscard]] Result<bool> read_line(NetStream& stream, String& out_line, usize max_line_bytes = 8192);

    // Drains any already-buffered bytes first, otherwise reads directly from `stream`.
    [[nodiscard]] Result<usize> read_some(NetStream& stream, MutByteRef buf) noexcept;
    [[nodiscard]] Error read_exact(NetStream& stream, MutByteRef buf) noexcept;

    [[nodiscard]] bool has_buffered() const noexcept { return m_pos < m_len; }

    [[nodiscard]] ByteRef buffered_bytes() const noexcept KEEL_LIFETIMEBOUND {
        return ByteRef(m_buf.data() + m_pos, m_len - m_pos);
    }

    void consume_buffered(usize count) noexcept {
        KEEL_BOUNDS_ASSERT(count <= (m_len - m_pos));
        m_pos += count;
        if (m_pos == m_len) {
            m_pos = 0;
            m_len = 0;
        }
    }

    void clear() noexcept {
        m_pos = 0;
        m_len = 0;
    }

private:
    Array<u8> m_buf;
    usize m_pos = 0;
    usize m_len = 0;
};

} // namespace keel::net
