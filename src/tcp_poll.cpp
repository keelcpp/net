#include "keel/net/poll.h"
#include "keel/net/tcp.h"

#include "net_internal.h"

#include "keel/arena.h"
#include "keel/small_array.h"
#include "keel/thread.h"
#include "keel/time.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#elif !defined(__EMSCRIPTEN__)
#include <errno.h> // keel-lint: ignore
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace keel::net {

namespace detail {

#if defined(__EMSCRIPTEN__)

Error ensure_net_initialized() noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error map_socket_os_error(i32 os_err) noexcept { return Error{ErrorCode::NotSupported, os_err}; }

#elif defined(_WIN32)

namespace {
static Atomic<u32> g_wsa_state{0u};
} // namespace

Error ensure_net_initialized() noexcept {
    u32 st = g_wsa_state.load(MemoryOrder::Acquire);
    if (st == 2u) return Error::ok();
    u32 expected = 0u;
    if (g_wsa_state.compare_exchange_strong(expected, 1u, MemoryOrder::AcqRel, MemoryOrder::Acquire)) {
        WSADATA wsa{};
        const i32 rc = as<i32>(::WSAStartup(MAKEWORD(2, 2), &wsa)); // keel-lint: ignore
        if (rc != 0) {
            g_wsa_state.store(0u, MemoryOrder::Release);
            return Error{ErrorCode::IoError, rc};
        }
        g_wsa_state.store(2u, MemoryOrder::Release);
        return Error::ok();
    }
    while (g_wsa_state.load(MemoryOrder::Acquire) == 1u) {
        thread_yield();
    }
    return (g_wsa_state.load(MemoryOrder::Acquire) == 2u) ? Error::ok() : Error{ErrorCode::IoError, 0};
}

Error map_socket_os_error(i32 os_err) noexcept {
    switch (os_err) {
    case 0:
        return Error::ok();
    case WSAEWOULDBLOCK:
    case WSAEINPROGRESS:
        return Error{ErrorCode::WouldBlock, os_err};
    case WSAETIMEDOUT:
        return Error{ErrorCode::TimedOut, os_err};
    case WSAEACCES:
        return Error{ErrorCode::PermissionDenied, os_err};
    case WSAEADDRINUSE:
        return Error{ErrorCode::AlreadyExists, os_err};
    case WSAEINVAL:
    case WSAEFAULT:
    case WSAEAFNOSUPPORT:
        return Error{ErrorCode::InvalidArgument, os_err};
    case WSAEHOSTUNREACH:
    case WSAENETUNREACH:
    case WSAHOST_NOT_FOUND:
        return Error{ErrorCode::NotFound, os_err};
    default:
        return Error{ErrorCode::IoError, os_err};
    }
}

#else

Error ensure_net_initialized() noexcept { return Error::ok(); }

Error map_socket_os_error(i32 os_err) noexcept {
    if (os_err == 0) return Error::ok();
    if (os_err == EAGAIN || os_err == EWOULDBLOCK || os_err == EINPROGRESS) {
        return Error{ErrorCode::WouldBlock, os_err};
    }
    if (os_err == ETIMEDOUT) return Error{ErrorCode::TimedOut, os_err};
    if (os_err == EACCES || os_err == EPERM) return Error{ErrorCode::PermissionDenied, os_err};
    if (os_err == EADDRINUSE) return Error{ErrorCode::AlreadyExists, os_err};
    if (os_err == EINVAL || os_err == EAFNOSUPPORT) return Error{ErrorCode::InvalidArgument, os_err};
    if (os_err == ENETUNREACH || os_err == EHOSTUNREACH) return Error{ErrorCode::NotFound, os_err};
    return Error{ErrorCode::IoError, os_err};
}

#endif

} // namespace detail

#if defined(__EMSCRIPTEN__)

Result<WakePipe> WakePipe::create() noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error WakePipe::notify() const noexcept { return Error{ErrorCode::NotSupported, 0}; }
void WakePipe::drain() const noexcept {}
void WakePipe::close() noexcept {
    m_read_handle = kInvalidSocket;
    m_write_handle = kInvalidSocket;
}

Result<u32> poll_sockets(MutArrayRef<PollItem>, u64, const Atomic<bool>*) noexcept {
    return Error{ErrorCode::NotSupported, 0};
}

Result<TcpStream> TcpStream::connect(SocketAddr, const TcpOptions&) noexcept {
    return Error{ErrorCode::NotSupported, 0};
}
Result<TcpStream> TcpStream::connect_host(StringRef, u16, const TcpOptions&) {
    return Error{ErrorCode::NotSupported, 0};
}
Result<usize> TcpStream::read(MutByteRef) noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error TcpStream::read_exact(MutByteRef) noexcept { return Error{ErrorCode::NotSupported, 0}; }
Result<usize> TcpStream::write(ByteRef) noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error TcpStream::write_all(ByteRef) noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error TcpStream::shutdown(ShutdownMode) noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error TcpStream::set_nodelay(bool) noexcept { return Error{ErrorCode::NotSupported, 0}; }
Result<SocketAddr> TcpStream::local_addr() const noexcept { return Error{ErrorCode::NotSupported, 0}; }
Result<SocketAddr> TcpStream::peer_addr() const noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error TcpStream::close() noexcept {
    m_handle = kInvalidSocket;
    return Error::ok();
}

Result<TcpListener> TcpListener::bind(SocketAddr, const ListenOptions&) noexcept {
    return Error{ErrorCode::NotSupported, 0};
}
Result<TcpStream> TcpListener::accept(u64, const WakePipe*, const Atomic<bool>*) noexcept {
    return Error{ErrorCode::NotSupported, 0};
}
Result<SocketAddr> TcpListener::local_addr() const noexcept { return Error{ErrorCode::NotSupported, 0}; }
Error TcpListener::close() noexcept {
    m_handle = kInvalidSocket;
    return Error::ok();
}

#else

namespace {

#if defined(_WIN32)
using OsSocket = SOCKET;
static constexpr OsSocket kOsInvalid = INVALID_SOCKET;

[[nodiscard]] constexpr NativeSocket to_native(OsSocket s) noexcept {
    return (s == INVALID_SOCKET) ? kInvalidSocket : as<u64>(s);
}

[[nodiscard]] constexpr OsSocket to_os(NativeSocket h) noexcept {
    return (h == kInvalidSocket) ? INVALID_SOCKET : static_cast<SOCKET>(h);
}

[[nodiscard]] i32 last_sock_err() noexcept { return as<i32>(::WSAGetLastError()); }

void close_os_socket(OsSocket s) noexcept {
    if (s != INVALID_SOCKET) {
        keel::discard(::closesocket(s));
    }
}

[[nodiscard]] Error set_nonblocking_and_flags(OsSocket s) noexcept {
    u_long mode = 1; // keel-lint: ignore
    if (::ioctlsocket(s, FIONBIO, &mode) != 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
    return Error::ok();
}

#else
using OsSocket = int; // keel-lint: ignore
static constexpr OsSocket kOsInvalid = -1;

[[nodiscard]] constexpr NativeSocket to_native(OsSocket fd) noexcept {
    return (fd < 0) ? kInvalidSocket : as<u64>(fd);
}

[[nodiscard]] constexpr OsSocket to_os(NativeSocket h) noexcept {
    return (h == kInvalidSocket) ? -1 : as<i32>(h);
}

[[nodiscard]] i32 last_sock_err() noexcept { return as<i32>(errno); }

void close_os_socket(OsSocket fd) noexcept {
    if (fd >= 0) {
        keel::discard(::close(fd));
    }
}

[[nodiscard]] Error set_nonblocking_and_flags(OsSocket fd) noexcept {
    const int fd_flags = ::fcntl(fd, F_GETFD, 0); // keel-lint: ignore
    if (fd_flags >= 0) {
        keel::discard(::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC));
    }
    const int fl = ::fcntl(fd, F_GETFL, 0); // keel-lint: ignore
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
#if defined(SO_NOSIGPIPE)
    int one = 1; // keel-lint: ignore
    keel::discard(::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)));
#endif
    return Error::ok();
}
#endif

struct RawSockAddr {
    sockaddr_storage storage{};
#if defined(_WIN32)
    int len = 0; // keel-lint: ignore
#else
    socklen_t len = 0;
#endif
};

[[nodiscard]] RawSockAddr to_sockaddr(const SocketAddr& addr) noexcept {
    RawSockAddr out{};
    mem_zero(&out.storage, sizeof(out.storage));
    if (addr.ip.is_v4()) {
        sockaddr_in sin{};
        mem_zero(&sin, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(addr.port);
        const Ipv4Addr v4 = addr.ip.as_v4();
        mem_copy(&sin.sin_addr, v4.octets, 4);
        mem_copy(&out.storage, &sin, sizeof(sin));
        out.len = sizeof(sin);
    } else {
        sockaddr_in6 sin6{};
        mem_zero(&sin6, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(addr.port);
        sin6.sin6_scope_id = addr.ip.scope_id;
        const Ipv6Addr v6 = addr.ip.as_v6();
        mem_copy(&sin6.sin6_addr, v6.octets, 16);
        mem_copy(&out.storage, &sin6, sizeof(sin6));
        out.len = sizeof(sin6);
    }
    return out;
}

[[nodiscard]] Result<SocketAddr> from_sockaddr(const sockaddr_storage& ss, usize len) noexcept {
    if (ss.ss_family == AF_INET && len >= sizeof(sockaddr_in)) {
        sockaddr_in sin{};
        mem_copy(&sin, &ss, sizeof(sin));
        u8 b[4]{};
        mem_copy(b, &sin.sin_addr, 4);
        return SocketAddr(Ipv4Addr(b[0], b[1], b[2], b[3]), ntohs(sin.sin_port));
    }
    if (ss.ss_family == AF_INET6 && len >= sizeof(sockaddr_in6)) {
        sockaddr_in6 sin6{};
        mem_copy(&sin6, &ss, sizeof(sin6));
        u8 b[16]{};
        mem_copy(b, &sin6.sin6_addr, 16);
        return SocketAddr(Ipv6Addr(b), ntohs(sin6.sin6_port), as<u32>(sin6.sin6_scope_id));
    }
    return Error{ErrorCode::InvalidData, 0};
}

[[nodiscard]] Error wait_single_socket(
    NativeSocket sock,
    PollEvents ev,
    u64 timeout_ms,
    const Atomic<bool>* cancel_flag
) noexcept {
    PollItem item{sock, ev, PollEvents::None};
    auto res = poll_sockets(MutArrayRef<PollItem>(&item, 1), timeout_ms, cancel_flag);
    if (res.is_err()) return res.error();
    if (res.value() == 0u) return Error{ErrorCode::TimedOut, 0};
    return Error::ok();
}

} // namespace

Result<WakePipe> WakePipe::create() noexcept {
    KEEL_TRY(detail::ensure_net_initialized());
#if defined(_WIN32)
    // Loopback TCP pair on Win32 so `WSAPoll` can poll `m_read_handle` uniformly alongside sockets.
    auto listener_res = TcpListener::bind(SocketAddr(Ipv4Addr::loopback(), 0));
    if (listener_res.is_err()) return listener_res.error();
    TcpListener listener = move(listener_res.value());
    auto addr_res = listener.local_addr();
    if (addr_res.is_err()) return addr_res.error();

    TcpOptions opts{};
    opts.connect_timeout_ms = 2000;
    opts.io_timeout_ms = 2000;
    auto writer_res = TcpStream::connect(addr_res.value(), opts);
    if (writer_res.is_err()) return writer_res.error();
    auto reader_res = listener.accept(2000);
    if (reader_res.is_err()) return reader_res.error();

    return WakePipe(reader_res.value().release_handle(), writer_res.value().release_handle());
#else
    int fds[2]{-1, -1}; // keel-lint: ignore
    if (::pipe(fds) != 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
    for (usize i = 0; i < 2; ++i) {
        const Error err = set_nonblocking_and_flags(fds[i]);
        if (err.is_err()) {
            keel::discard(::close(fds[0]));
            keel::discard(::close(fds[1]));
            return err;
        }
    }
    return WakePipe(to_native(fds[0]), to_native(fds[1]));
#endif
}

Error WakePipe::notify() const noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
    const u8 byte = 1u;
#if defined(_WIN32)
    const int rc = ::send(to_os(m_write_handle), reinterpret_cast<const char*>(&byte), 1, 0); // keel-lint: ignore
    if (rc < 0) {
        const i32 err = last_sock_err();
        if (err != WSAEWOULDBLOCK) return detail::map_socket_os_error(err);
    }
#else
    const isize rc = as<isize>(::write(to_os(m_write_handle), &byte, 1));
    if (rc < 0) {
        const i32 err = last_sock_err();
        if (err != EAGAIN && err != EWOULDBLOCK && err != EINTR) {
            return detail::map_socket_os_error(err);
        }
    }
#endif
    return Error::ok();
}

void WakePipe::drain() const noexcept {
    if (!is_open()) return;
    u8 buf[64]{};
    for (;;) {
#if defined(_WIN32)
        const int n = ::recv(to_os(m_read_handle), reinterpret_cast<char*>(buf), sizeof(buf), 0); // keel-lint: ignore
        if (n <= 0) break;
#else
        const isize n = as<isize>(::read(to_os(m_read_handle), buf, sizeof(buf)));
        if (n <= 0) break;
#endif
    }
}

void WakePipe::close() noexcept {
    if (m_read_handle != kInvalidSocket) {
        close_os_socket(to_os(m_read_handle));
        m_read_handle = kInvalidSocket;
    }
    if (m_write_handle != kInvalidSocket) {
        close_os_socket(to_os(m_write_handle));
        m_write_handle = kInvalidSocket;
    }
}

Result<u32> poll_sockets(
    MutArrayRef<PollItem> items,
    u64 timeout_ms,
    const Atomic<bool>* cancel_flag
) noexcept {
    if (cancel_flag && cancel_flag->load(MemoryOrder::Acquire)) {
        return Error{ErrorCode::Cancelled, 0};
    }
    if (items.empty()) {
        if (timeout_ms == 0u) return u32{0};
        return Error{ErrorCode::InvalidArgument, 0};
    }

    KEEL_TRY(detail::ensure_net_initialized());

    ArenaTemp scratch = get_scratch();
#if defined(_WIN32)
    SmallArray<WSAPOLLFD, 16> pfds(scratch.allocator());
#else
    SmallArray<pollfd, 16> pfds(scratch.allocator());
#endif
    pfds.resize(items.size());

    const u64 start_ms = (timeout_ms != 0u && timeout_ms != kInfiniteTimeoutMs) ? monotonic_ms() : 0u;

    for (;;) {
        if (cancel_flag && cancel_flag->load(MemoryOrder::Acquire)) {
            return Error{ErrorCode::Cancelled, 0};
        }

        for (usize i = 0; i < items.size(); ++i) {
            items[i].revents = PollEvents::None;
            pfds[i].fd = to_os(items[i].socket);
            short ev = 0; // keel-lint: ignore
            if (has_event(items[i].requested, PollEvents::Readable)) ev |= POLLIN;
            if (has_event(items[i].requested, PollEvents::Writable)) ev |= POLLOUT;
            pfds[i].events = ev;
            pfds[i].revents = 0;
        }

        i32 wait_slice_ms = 0;
        if (timeout_ms == 0u) {
            wait_slice_ms = 0;
        } else if (timeout_ms == kInfiniteTimeoutMs) {
            wait_slice_ms = cancel_flag ? 50 : -1;
        } else {
            const u64 now_ms = monotonic_ms();
            const u64 elapsed = (now_ms >= start_ms) ? (now_ms - start_ms) : 0u;
            if (elapsed >= timeout_ms) {
                return u32{0};
            }
            u64 rem = timeout_ms - elapsed;
            if (cancel_flag && rem > 50u) rem = 50u;
            if (rem > 0x7FFFFFFFULL) rem = 0x7FFFFFFFULL;
            wait_slice_ms = as<i32>(rem);
        }

#if defined(_WIN32)
        const int rc = ::WSAPoll(pfds.data(), as<ULONG>(pfds.size()), wait_slice_ms); // keel-lint: ignore
#else
        const int rc = ::poll(pfds.data(), as<nfds_t>(pfds.size()), wait_slice_ms); // keel-lint: ignore
#endif
        if (rc > 0) {
            u32 ready_count = 0;
            for (usize i = 0; i < items.size(); ++i) {
                const short rev = pfds[i].revents; // keel-lint: ignore
                PollEvents out_ev = PollEvents::None;
                if ((rev & POLLIN) != 0) out_ev |= PollEvents::Readable;
                if ((rev & POLLOUT) != 0) out_ev |= PollEvents::Writable;
                if ((rev & POLLERR) != 0) out_ev |= PollEvents::Error;
                if ((rev & POLLHUP) != 0) out_ev |= PollEvents::Hangup;
                items[i].revents = out_ev;
                if (out_ev != PollEvents::None) {
                    ++ready_count;
                }
            }
            return ready_count;
        }

        if (rc == 0) {
            if (timeout_ms == 0u) return u32{0};
            if (timeout_ms != kInfiniteTimeoutMs) {
                const u64 now_ms = monotonic_ms();
                if (now_ms >= start_ms && (now_ms - start_ms) >= timeout_ms) {
                    return u32{0};
                }
            }
            continue;
        }

        const i32 err = last_sock_err();
#if !defined(_WIN32)
        if (err == EINTR) {
            continue;
        }
#endif
        return detail::map_socket_os_error(err);
    }
}

Result<TcpStream> TcpStream::connect(SocketAddr remote, const TcpOptions& opts) noexcept {
    if (opts.cancel_flag && opts.cancel_flag->load(MemoryOrder::Acquire)) {
        return Error{ErrorCode::Cancelled, 0};
    }
    KEEL_TRY(detail::ensure_net_initialized());

    const int domain = remote.ip.is_v6() ? AF_INET6 : AF_INET; // keel-lint: ignore
    const OsSocket sock = ::socket(domain, SOCK_STREAM, IPPROTO_TCP);
    if (sock == kOsInvalid) {
        return detail::map_socket_os_error(last_sock_err());
    }

    const Error nb_err = set_nonblocking_and_flags(sock);
    if (nb_err.is_err()) {
        close_os_socket(sock);
        return nb_err;
    }

    if (opts.nodelay) {
        int one = 1; // keel-lint: ignore
        keel::discard(::setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one)));
    }
    if (opts.keepalive) {
        int one = 1; // keel-lint: ignore
        keel::discard(::setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&one), sizeof(one)));
    }
    if (opts.reuse_addr) {
        int one = 1; // keel-lint: ignore
        keel::discard(::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one)));
    }

    if (opts.local_bind.has_value()) {
        const RawSockAddr bind_sa = to_sockaddr(opts.local_bind.value());
        if (::bind(sock, reinterpret_cast<const sockaddr*>(&bind_sa.storage), bind_sa.len) != 0) {
            const Error err = detail::map_socket_os_error(last_sock_err());
            close_os_socket(sock);
            return err;
        }
    }

    const RawSockAddr rem_sa = to_sockaddr(remote);
    const int rc = ::connect(sock, reinterpret_cast<const sockaddr*>(&rem_sa.storage), rem_sa.len); // keel-lint: ignore
    if (rc != 0) {
        const i32 err = last_sock_err();
#if defined(_WIN32)
        const bool in_progress = (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
        const bool in_progress = (err == EINPROGRESS || err == EINTR);
#endif
        if (!in_progress) {
            close_os_socket(sock);
            return detail::map_socket_os_error(err);
        }

        const u64 wait_ms = (opts.connect_timeout_ms == 0u) ? kInfiniteTimeoutMs : opts.connect_timeout_ms;
        PollItem item{to_native(sock), PollEvents::Writable, PollEvents::None};
        auto pres = poll_sockets(MutArrayRef<PollItem>(&item, 1), wait_ms, opts.cancel_flag);
        if (pres.is_err()) {
            close_os_socket(sock);
            return pres.error();
        }
        if (pres.value() == 0u) {
            close_os_socket(sock);
            return Error{ErrorCode::TimedOut, 0};
        }

        int so_err = 0; // keel-lint: ignore
#if defined(_WIN32)
        int so_len = sizeof(so_err); // keel-lint: ignore
        if (::getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &so_len) != 0) {
            so_err = last_sock_err();
        }
#else
        socklen_t so_len = sizeof(so_err);
        if (::getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
            so_err = last_sock_err();
        }
#endif
        if (so_err != 0) {
            close_os_socket(sock);
            return detail::map_socket_os_error(as<i32>(so_err));
        }
    }

    return TcpStream(to_native(sock), opts.io_timeout_ms, opts.cancel_flag);
}

Result<TcpStream> TcpStream::connect_host(StringRef host, u16 port, const TcpOptions& opts) {
    auto addrs_res = resolve_host(host, port, opts.family);
    if (addrs_res.is_err()) return addrs_res.error();
    const auto& addrs = addrs_res.value();

    const u64 start_ms = monotonic_ms();
    Error last_err{ErrorCode::NotFound, 0};

    for (usize i = 0; i < addrs.size(); ++i) {
        TcpOptions attempt_opts = opts;
        if (opts.connect_timeout_ms != 0u && opts.connect_timeout_ms != kInfiniteTimeoutMs) {
            const u64 elapsed = monotonic_ms() - start_ms;
            if (elapsed >= opts.connect_timeout_ms) {
                return Error{ErrorCode::TimedOut, 0};
            }
            attempt_opts.connect_timeout_ms = opts.connect_timeout_ms - elapsed;
        }
        auto sres = connect(addrs[i], attempt_opts);
        if (sres.is_ok()) {
            return move(sres.value());
        }
        last_err = sres.error();
        if (last_err.code == ErrorCode::Cancelled) {
            return last_err;
        }
    }
    return last_err;
}

Result<usize> TcpStream::read(MutByteRef buf) noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
    if (buf.empty()) return usize{0};

    const u64 wait_ms = (m_io_timeout_ms == 0u) ? kInfiniteTimeoutMs : m_io_timeout_ms;
    const u64 start_ms = (wait_ms != kInfiniteTimeoutMs) ? monotonic_ms() : 0u;

    for (;;) {
        if (m_cancel_flag && m_cancel_flag->load(MemoryOrder::Acquire)) {
            return Error{ErrorCode::Cancelled, 0};
        }

#if defined(_WIN32)
        const usize chunk = keel::min<usize>(buf.size(), 0x7FFFFFFFu);
        const int n = ::recv(to_os(m_handle), reinterpret_cast<char*>(buf.data()), as<i32>(chunk), 0); // keel-lint: ignore
#else
        const isize n = as<isize>(::recv(to_os(m_handle), buf.data(), buf.size(), 0));
#endif
        if (n >= 0) {
            return as<usize>(n);
        }

        const i32 err = last_sock_err();
#if defined(_WIN32)
        const bool retry_poll = (err == WSAEWOULDBLOCK);
#else
        if (err == EINTR) continue;
        const bool retry_poll = (err == EAGAIN || err == EWOULDBLOCK);
#endif
        if (!retry_poll) {
            return detail::map_socket_os_error(err);
        }

        u64 rem = wait_ms;
        if (wait_ms != kInfiniteTimeoutMs) {
            const u64 elapsed = monotonic_ms() - start_ms;
            if (elapsed >= wait_ms) return Error{ErrorCode::TimedOut, 0};
            rem = wait_ms - elapsed;
        }
        KEEL_TRY(wait_single_socket(m_handle, PollEvents::Readable, rem, m_cancel_flag));
    }
}

Error TcpStream::read_exact(MutByteRef buf) noexcept {
    usize total = 0;
    while (total < buf.size()) {
        auto r = read(buf.slice(total));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) return Error{ErrorCode::EndOfFile, 0};
        total += r.value();
    }
    return Error::ok();
}

Result<usize> TcpStream::write(ByteRef data) noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
    if (data.empty()) return usize{0};

    const u64 wait_ms = (m_io_timeout_ms == 0u) ? kInfiniteTimeoutMs : m_io_timeout_ms;
    const u64 start_ms = (wait_ms != kInfiniteTimeoutMs) ? monotonic_ms() : 0u;

    for (;;) {
        if (m_cancel_flag && m_cancel_flag->load(MemoryOrder::Acquire)) {
            return Error{ErrorCode::Cancelled, 0};
        }

#if defined(_WIN32)
        const usize chunk = keel::min<usize>(data.size(), 0x7FFFFFFFu);
        const int n = ::send(to_os(m_handle), reinterpret_cast<const char*>(data.data()), as<i32>(chunk), 0); // keel-lint: ignore
#else
        int send_flags = 0; // keel-lint: ignore
#if defined(MSG_NOSIGNAL)
        send_flags |= MSG_NOSIGNAL;
#endif
        const isize n = as<isize>(::send(to_os(m_handle), data.data(), data.size(), send_flags));
#endif
        if (n >= 0) {
            return as<usize>(n);
        }

        const i32 err = last_sock_err();
#if defined(_WIN32)
        const bool retry_poll = (err == WSAEWOULDBLOCK);
#else
        if (err == EINTR) continue;
        const bool retry_poll = (err == EAGAIN || err == EWOULDBLOCK);
#endif
        if (!retry_poll) {
            return detail::map_socket_os_error(err);
        }

        u64 rem = wait_ms;
        if (wait_ms != kInfiniteTimeoutMs) {
            const u64 elapsed = monotonic_ms() - start_ms;
            if (elapsed >= wait_ms) return Error{ErrorCode::TimedOut, 0};
            rem = wait_ms - elapsed;
        }
        KEEL_TRY(wait_single_socket(m_handle, PollEvents::Writable, rem, m_cancel_flag));
    }
}

Error TcpStream::write_all(ByteRef data) noexcept {
    usize sent = 0;
    while (sent < data.size()) {
        auto r = write(data.slice(sent));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) return Error{ErrorCode::IoError, 0};
        sent += r.value();
    }
    return Error::ok();
}

Error TcpStream::shutdown(ShutdownMode mode) noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
#if defined(_WIN32)
    int how = SD_BOTH; // keel-lint: ignore
    if (mode == ShutdownMode::Read) how = SD_RECEIVE;
    else if (mode == ShutdownMode::Write) how = SD_SEND;
#else
    int how = SHUT_RDWR; // keel-lint: ignore
    if (mode == ShutdownMode::Read) how = SHUT_RD;
    else if (mode == ShutdownMode::Write) how = SHUT_WR;
#endif
    if (::shutdown(to_os(m_handle), how) != 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
    return Error::ok();
}

Error TcpStream::set_nodelay(bool enabled) noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
    int flag = enabled ? 1 : 0; // keel-lint: ignore
    if (::setsockopt(to_os(m_handle), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&flag), sizeof(flag)) != 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
    return Error::ok();
}

Result<SocketAddr> TcpStream::local_addr() const noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
    sockaddr_storage ss{};
    mem_zero(&ss, sizeof(ss));
#if defined(_WIN32)
    int len = sizeof(ss); // keel-lint: ignore
#else
    socklen_t len = sizeof(ss);
#endif
    if (::getsockname(to_os(m_handle), reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
    return from_sockaddr(ss, as<usize>(len));
}

Result<SocketAddr> TcpStream::peer_addr() const noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
    sockaddr_storage ss{};
    mem_zero(&ss, sizeof(ss));
#if defined(_WIN32)
    int len = sizeof(ss); // keel-lint: ignore
#else
    socklen_t len = sizeof(ss);
#endif
    if (::getpeername(to_os(m_handle), reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
    return from_sockaddr(ss, as<usize>(len));
}

Error TcpStream::close() noexcept {
    if (m_handle != kInvalidSocket) {
        close_os_socket(to_os(m_handle));
        m_handle = kInvalidSocket;
    }
    return Error::ok();
}

Result<TcpListener> TcpListener::bind(SocketAddr local, const ListenOptions& opts) noexcept {
    KEEL_TRY(detail::ensure_net_initialized());

    const int domain = local.ip.is_v6() ? AF_INET6 : AF_INET; // keel-lint: ignore
    const OsSocket sock = ::socket(domain, SOCK_STREAM, IPPROTO_TCP);
    if (sock == kOsInvalid) {
        return detail::map_socket_os_error(last_sock_err());
    }

    const Error nb_err = set_nonblocking_and_flags(sock);
    if (nb_err.is_err()) {
        close_os_socket(sock);
        return nb_err;
    }

#if defined(_WIN32)
    if (!opts.reuse_addr) {
        int one = 1; // keel-lint: ignore
        keel::discard(::setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&one), sizeof(one)));
    }
#else
    if (opts.reuse_addr) {
        int one = 1; // keel-lint: ignore
        keel::discard(::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)));
    }
#endif

    if (local.ip.is_v6()) {
        int v6only = opts.ipv6_only ? 1 : 0; // keel-lint: ignore
        keel::discard(::setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only)));
    }

    const RawSockAddr sa = to_sockaddr(local);
    if (::bind(sock, reinterpret_cast<const sockaddr*>(&sa.storage), sa.len) != 0) {
        const Error err = detail::map_socket_os_error(last_sock_err());
        close_os_socket(sock);
        return err;
    }

    const int backlog = (opts.backlog > 0) ? opts.backlog : 128; // keel-lint: ignore
    if (::listen(sock, backlog) != 0) {
        const Error err = detail::map_socket_os_error(last_sock_err());
        close_os_socket(sock);
        return err;
    }

    return TcpListener(to_native(sock));
}

Result<TcpStream> TcpListener::accept(
    u64 timeout_ms,
    const WakePipe* wake,
    const Atomic<bool>* cancel_flag
) noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};

    const u64 start_ms = (timeout_ms != 0u && timeout_ms != kInfiniteTimeoutMs) ? monotonic_ms() : 0u;

    for (;;) {
        if (cancel_flag && cancel_flag->load(MemoryOrder::Acquire)) {
            return Error{ErrorCode::Cancelled, 0};
        }

        sockaddr_storage peer_ss{};
        mem_zero(&peer_ss, sizeof(peer_ss));
#if defined(_WIN32)
        int peer_len = sizeof(peer_ss); // keel-lint: ignore
#else
        socklen_t peer_len = sizeof(peer_ss);
#endif
        const OsSocket client = ::accept(to_os(m_handle), reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
        if (client != kOsInvalid) {
            const Error nb_err = set_nonblocking_and_flags(client);
            if (nb_err.is_err()) {
                close_os_socket(client);
                return nb_err;
            }
            int one = 1; // keel-lint: ignore
            keel::discard(::setsockopt(client, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one)));
            return TcpStream::from_native(to_native(client), 30000, cancel_flag);
        }

        const i32 err = last_sock_err();
#if defined(_WIN32)
        const bool would_block = (err == WSAEWOULDBLOCK);
#else
        if (err == EINTR) continue;
        const bool would_block = (err == EAGAIN || err == EWOULDBLOCK);
#endif
        if (!would_block) {
            return detail::map_socket_os_error(err);
        }

        if (timeout_ms == 0u) {
            return Error{ErrorCode::TimedOut, 0};
        }

        u64 rem = timeout_ms;
        if (timeout_ms != kInfiniteTimeoutMs) {
            const u64 elapsed = monotonic_ms() - start_ms;
            if (elapsed >= timeout_ms) return Error{ErrorCode::TimedOut, 0};
            rem = timeout_ms - elapsed;
        }

        PollItem items[2]{};
        usize item_count = 1;
        items[0] = PollItem{m_handle, PollEvents::Readable, PollEvents::None};
        if (wake && wake->is_open()) {
            items[1] = PollItem{wake->poll_handle(), PollEvents::Readable, PollEvents::None};
            item_count = 2;
        }

        auto pres = poll_sockets(MutArrayRef<PollItem>(items, item_count), rem, cancel_flag);
        if (pres.is_err()) return pres.error();
        if (pres.value() == 0u) return Error{ErrorCode::TimedOut, 0};
        if (item_count == 2 && has_event(items[1].revents, PollEvents::Readable)) {
            return Error{ErrorCode::Cancelled, 0};
        }
    }
}

Result<SocketAddr> TcpListener::local_addr() const noexcept {
    if (!is_open()) return Error{ErrorCode::InvalidArgument, 0};
    sockaddr_storage ss{};
    mem_zero(&ss, sizeof(ss));
#if defined(_WIN32)
    int len = sizeof(ss); // keel-lint: ignore
#else
    socklen_t len = sizeof(ss);
#endif
    if (::getsockname(to_os(m_handle), reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
        return detail::map_socket_os_error(last_sock_err());
    }
    return from_sockaddr(ss, as<usize>(len));
}

Error TcpListener::close() noexcept {
    if (m_handle != kInvalidSocket) {
        close_os_socket(to_os(m_handle));
        m_handle = kInvalidSocket;
    }
    return Error::ok();
}

#endif

} // namespace keel::net
