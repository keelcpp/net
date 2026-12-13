#pragma once

#include "keel/atomic.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/net/addr.h"
#include "keel/net/poll.h"

namespace keel::net {

enum class ShutdownMode : u8 {
    Read  = 0,
    Write = 1,
    Both  = 2,
};

struct TcpOptions {
    u64 connect_timeout_ms = 10000;
    u64 io_timeout_ms = 30000;
    ResolveFamily family = ResolveFamily::Any;
    Optional<SocketAddr> local_bind{};
    const Atomic<bool>* cancel_flag = nullptr;
    bool nodelay = true;
    bool keepalive = true;
    bool reuse_addr = false;
};

struct ListenOptions {
    i32 backlog = 128;
    bool reuse_addr = true;
    bool ipv6_only = false;
};

// Move-only cross-platform TCP byte stream with deadline timeouts and cooperative cancellation.
class TcpStream {
public:
    constexpr TcpStream() noexcept = default;
    ~TcpStream() noexcept { keel::discard(close()); }

    TcpStream(const TcpStream&) = delete;
    TcpStream& operator=(const TcpStream&) = delete;

    constexpr TcpStream(TcpStream&& other) noexcept
        : m_handle(other.m_handle),
          m_io_timeout_ms(other.m_io_timeout_ms),
          m_cancel_flag(other.m_cancel_flag) {
        other.m_handle = kInvalidSocket;
        other.m_cancel_flag = nullptr;
    }

    TcpStream& operator=(TcpStream&& other) noexcept {
        if (this != &other) {
            keel::discard(close());
            m_handle = other.m_handle;
            m_io_timeout_ms = other.m_io_timeout_ms;
            m_cancel_flag = other.m_cancel_flag;
            other.m_handle = kInvalidSocket;
            other.m_cancel_flag = nullptr;
        }
        return *this;
    }

    [[nodiscard]] static Result<TcpStream> connect(SocketAddr remote, const TcpOptions& opts = {}) noexcept;
    [[nodiscard]] static Result<TcpStream> connect_host(StringRef host, u16 port, const TcpOptions& opts = {});

    [[nodiscard]] static TcpStream from_native(
        NativeSocket handle,
        u64 io_timeout_ms = 30000,
        const Atomic<bool>* cancel_flag = nullptr
    ) noexcept {
        return TcpStream(handle, io_timeout_ms, cancel_flag);
    }

    [[nodiscard]] constexpr bool is_open() const noexcept { return m_handle != kInvalidSocket; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_open(); }

    // Reads up to `buf.size()` bytes; returns `0` on clean peer EOF.
    [[nodiscard]] Result<usize> read(MutByteRef buf) noexcept;
    [[nodiscard]] Error read_exact(MutByteRef buf) noexcept;

    // Writes up to `data.size()` bytes; `write_all` loops until all bytes are transmitted.
    [[nodiscard]] Result<usize> write(ByteRef data) noexcept;
    [[nodiscard]] Error write_all(ByteRef data) noexcept;

    [[nodiscard]] Error shutdown(ShutdownMode mode = ShutdownMode::Both) noexcept;
    [[nodiscard]] Error set_nodelay(bool enabled) noexcept;

    constexpr void set_io_timeout_ms(u64 timeout_ms) noexcept { m_io_timeout_ms = timeout_ms; }
    [[nodiscard]] constexpr u64 io_timeout_ms() const noexcept { return m_io_timeout_ms; }

    constexpr void set_cancel_flag(const Atomic<bool>* flag) noexcept { m_cancel_flag = flag; }
    [[nodiscard]] constexpr const Atomic<bool>* cancel_flag() const noexcept { return m_cancel_flag; }

    [[nodiscard]] Result<SocketAddr> local_addr() const noexcept;
    [[nodiscard]] Result<SocketAddr> peer_addr() const noexcept;

    [[nodiscard]] constexpr NativeSocket native_handle() const noexcept { return m_handle; }

    [[nodiscard]] constexpr NativeSocket release_handle() noexcept {
        const NativeSocket h = m_handle;
        m_handle = kInvalidSocket;
        return h;
    }

    [[nodiscard]] Error close() noexcept;

private:
    constexpr TcpStream(NativeSocket h, u64 timeout_ms, const Atomic<bool>* cancel) noexcept
        : m_handle(h), m_io_timeout_ms(timeout_ms), m_cancel_flag(cancel) {}

    NativeSocket m_handle = kInvalidSocket;
    u64 m_io_timeout_ms = 30000;
    const Atomic<bool>* m_cancel_flag = nullptr;
};

// Move-only cross-platform listening TCP socket.
class TcpListener {
public:
    constexpr TcpListener() noexcept = default;
    ~TcpListener() noexcept { keel::discard(close()); }

    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;

    constexpr TcpListener(TcpListener&& other) noexcept : m_handle(other.m_handle) {
        other.m_handle = kInvalidSocket;
    }

    TcpListener& operator=(TcpListener&& other) noexcept {
        if (this != &other) {
            keel::discard(close());
            m_handle = other.m_handle;
            other.m_handle = kInvalidSocket;
        }
        return *this;
    }

    [[nodiscard]] static Result<TcpListener> bind(SocketAddr local, const ListenOptions& opts = {}) noexcept;

    [[nodiscard]] constexpr bool is_open() const noexcept { return m_handle != kInvalidSocket; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_open(); }

    // Waits for an incoming connection. Returns `ErrorCode::TimedOut` if `timeout_ms` elapses, or
    // `ErrorCode::Cancelled` if `wake` is signaled or `cancel_flag` becomes true.
    [[nodiscard]] Result<TcpStream> accept(
        u64 timeout_ms = kInfiniteTimeoutMs,
        const WakePipe* wake = nullptr,
        const Atomic<bool>* cancel_flag = nullptr
    ) noexcept;

    [[nodiscard]] Result<SocketAddr> local_addr() const noexcept;
    [[nodiscard]] constexpr NativeSocket native_handle() const noexcept { return m_handle; }
    [[nodiscard]] Error close() noexcept;

private:
    explicit constexpr TcpListener(NativeSocket h) noexcept : m_handle(h) {}

    NativeSocket m_handle = kInvalidSocket;
};

} // namespace keel::net
