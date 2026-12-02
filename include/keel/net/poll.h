#pragma once

#include "keel/atomic.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/ref.h"
#include "keel/result.h"

namespace keel::net {

using NativeSocket = u64;
inline constexpr NativeSocket kInvalidSocket = 0xFFFFFFFFFFFFFFFFULL;
inline constexpr u64 kInfiniteTimeoutMs = 0xFFFFFFFFFFFFFFFFULL;

enum class PollEvents : u16 {
    None     = 0,
    Readable = 1u << 0,
    Writable = 1u << 1,
    Error    = 1u << 2,
    Hangup   = 1u << 3,
};

[[nodiscard]] constexpr PollEvents operator|(PollEvents a, PollEvents b) noexcept {
    return from_underlying<PollEvents>(to_underlying(a) | to_underlying(b));
}

[[nodiscard]] constexpr PollEvents operator&(PollEvents a, PollEvents b) noexcept {
    return from_underlying<PollEvents>(to_underlying(a) & to_underlying(b));
}

constexpr PollEvents& operator|=(PollEvents& a, PollEvents b) noexcept {
    a = a | b;
    return a;
}

[[nodiscard]] constexpr bool has_event(PollEvents events, PollEvents bit) noexcept {
    return (to_underlying(events) & to_underlying(bit)) != 0u;
}

struct PollItem {
    NativeSocket socket = kInvalidSocket;
    PollEvents requested = PollEvents::None;
    PollEvents revents = PollEvents::None;
};

// Cross-platform pollable wakeup primitive (`pipe` on POSIX, loopback socket pair on Win32).
// Allows interrupting blocking `poll_sockets` or `TcpListener::accept` immediately from another thread.
class WakePipe {
public:
    constexpr WakePipe() noexcept = default;
    ~WakePipe() noexcept { close(); }

    WakePipe(const WakePipe&) = delete;
    WakePipe& operator=(const WakePipe&) = delete;

    constexpr WakePipe(WakePipe&& other) noexcept
        : m_read_handle(other.m_read_handle), m_write_handle(other.m_write_handle) {
        other.m_read_handle = kInvalidSocket;
        other.m_write_handle = kInvalidSocket;
    }

    WakePipe& operator=(WakePipe&& other) noexcept {
        if (this != &other) {
            close();
            m_read_handle = other.m_read_handle;
            m_write_handle = other.m_write_handle;
            other.m_read_handle = kInvalidSocket;
            other.m_write_handle = kInvalidSocket;
        }
        return *this;
    }

    [[nodiscard]] static Result<WakePipe> create() noexcept;

    [[nodiscard]] constexpr bool is_open() const noexcept { return m_read_handle != kInvalidSocket; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return is_open(); }
    [[nodiscard]] constexpr NativeSocket poll_handle() const noexcept { return m_read_handle; }

    // Signals any thread waiting on `poll_handle()` to wake up immediately. Idempotent when already signaled.
    [[nodiscard]] Error notify() const noexcept;

    // Clears pending wakeup bytes after waking from `poll_sockets`.
    void drain() const noexcept;

    void close() noexcept;

private:
    constexpr WakePipe(NativeSocket r, NativeSocket w) noexcept : m_read_handle(r), m_write_handle(w) {}

    NativeSocket m_read_handle = kInvalidSocket;
    NativeSocket m_write_handle = kInvalidSocket;
};

// Waits for readiness across `items` up to `timeout_ms` (`0` = non-blocking check, `kInfiniteTimeoutMs` = wait forever).
// Returns the number of ready items (`0` when `timeout_ms == 0` and none are ready; `ErrorCode::TimedOut` only if
// the caller wraps it, whereas `poll_sockets` returns `0` on timeout like POSIX `poll`, and `ErrorCode::Cancelled`
// if `cancel_flag` becomes true).
[[nodiscard]] Result<u32> poll_sockets(
    MutArrayRef<PollItem> items,
    u64 timeout_ms,
    const Atomic<bool>* cancel_flag = nullptr
) noexcept;

} // namespace keel::net
