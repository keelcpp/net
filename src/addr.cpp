#include "keel/net/addr.h"

#include "net_internal.h"

#include "keel/arena.h"
#include "keel/bits.h"
#include "keel/number.h"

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
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#endif

namespace keel::net {

namespace {

[[nodiscard]] constexpr i32 hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return as<i32>(c - '0');
    if (c >= 'a' && c <= 'f') return as<i32>(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return as<i32>(c - 'A') + 10;
    return -1;
}

[[nodiscard]] usize write_char(MutStringRef buf, usize pos, char c) noexcept {
    if (pos < buf.size()) {
        buf[pos] = c;
    }
    return pos + 1;
}

[[nodiscard]] usize write_u16_dec(MutStringRef buf, usize pos, u16 val) noexcept {
    char tmp[8]{};
    const usize n = format_u64(as<u64>(val), tmp, sizeof(tmp));
    for (usize i = 0; i < n; ++i) {
        pos = write_char(buf, pos, tmp[i]);
    }
    return pos;
}

[[nodiscard]] usize write_u16_hex(MutStringRef buf, usize pos, u16 val) noexcept {
    char tmp[8]{};
    const usize n = format_u64(as<u64>(val), 16, false, tmp, sizeof(tmp));
    for (usize i = 0; i < n; ++i) {
        pos = write_char(buf, pos, tmp[i]);
    }
    return pos;
}

} // namespace

Result<Ipv4Addr, ParseError> Ipv4Addr::parse(StringRef text) noexcept {
    if (text.empty()) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    Ipv4Addr out{};
    usize pos = 0;
    for (usize part = 0; part < 4; ++part) {
        if (pos >= text.size()) {
            return ParseError{ErrorCode::InvalidData, pos};
        }
        const usize start = pos;
        u32 accum = 0;
        usize digits = 0;
        while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
            accum = accum * 10u + as<u32>(text[pos] - '0');
            ++digits;
            ++pos;
            if (digits > 3 || accum > 255u) {
                return ParseError{ErrorCode::InvalidData, start};
            }
        }
        if (digits == 0 || (digits > 1 && text[start] == '0')) {
            return ParseError{ErrorCode::InvalidData, start};
        }
        out.octets[part] = as<u8>(accum);

        if (part < 3) {
            if (pos >= text.size() || text[pos] != '.') {
                return ParseError{ErrorCode::InvalidData, pos};
            }
            ++pos;
        }
    }

    if (pos != text.size()) {
        return ParseError{ErrorCode::InvalidData, pos};
    }
    return out;
}

usize Ipv4Addr::format_to(MutStringRef buf) const noexcept {
    usize pos = 0;
    for (usize i = 0; i < 4; ++i) {
        if (i > 0) pos = write_char(buf, pos, '.');
        pos = write_u16_dec(buf, pos, as<u16>(octets[i]));
    }
    return keel::min(pos, buf.size());
}

FixedString<16> Ipv4Addr::to_string() const noexcept {
    FixedString<16> out{};
    const usize n = format_to(MutStringRef(out.inline_buffer(), out.capacity()));
    out.set_inline_size(n);
    return out;
}

Result<Ipv6Addr, ParseError> Ipv6Addr::parse(StringRef text) noexcept {
    if (text.size() < 2) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    u16 groups[8]{};
    usize head_count = 0;
    usize compress_at = kInvalidIndex;
    usize pos = 0;

    if (text[0] == ':') {
        if (text.size() < 2 || text[1] != ':') {
            return ParseError{ErrorCode::InvalidData, 0};
        }
        compress_at = 0;
        pos = 2;
        if (pos == text.size()) {
            return Ipv6Addr::any();
        }
    }

    while (pos < text.size()) {
        if (head_count >= 8) {
            return ParseError{ErrorCode::InvalidData, pos};
        }

        const usize group_start = pos;
        usize scan = pos;
        bool saw_dot = false;
        while (scan < text.size() && text[scan] != ':') {
            if (text[scan] == '.') saw_dot = true;
            ++scan;
        }

        if (saw_dot) {
            if (scan != text.size() || head_count > 6) {
                return ParseError{ErrorCode::InvalidData, group_start};
            }
            if (compress_at == kInvalidIndex && head_count != 6) {
                return ParseError{ErrorCode::InvalidData, group_start};
            }
            auto v4_res = Ipv4Addr::parse(text.substr(group_start, scan - group_start));
            if (v4_res.is_err()) {
                return ParseError{ErrorCode::InvalidData, group_start + v4_res.error().offset};
            }
            const Ipv4Addr v4 = v4_res.value();
            groups[head_count++] = as<u16>((as<u16>(v4.octets[0]) << 8u) | as<u16>(v4.octets[1]));
            groups[head_count++] = as<u16>((as<u16>(v4.octets[2]) << 8u) | as<u16>(v4.octets[3]));
            pos = scan;
            break;
        }

        u32 val = 0;
        usize digits = 0;
        while (pos < text.size() && text[pos] != ':') {
            const i32 hv = hex_val(text[pos]);
            if (hv < 0 || digits >= 4) {
                return ParseError{ErrorCode::InvalidData, pos};
            }
            val = (val << 4u) | as<u32>(hv);
            ++digits;
            ++pos;
        }
        if (digits == 0) {
            return ParseError{ErrorCode::InvalidData, group_start};
        }
        groups[head_count++] = as<u16>(val);

        if (pos == text.size()) {
            break;
        }
        // text[pos] == ':'
        ++pos;
        if (pos == text.size()) {
            return ParseError{ErrorCode::InvalidData, pos - 1};
        }
        if (text[pos] == ':') {
            if (compress_at != kInvalidIndex) {
                return ParseError{ErrorCode::InvalidData, pos - 1};
            }
            compress_at = head_count;
            ++pos;
            if (pos == text.size()) {
                break;
            }
        }
    }

    if (compress_at != kInvalidIndex) {
        if (head_count >= 8) {
            return ParseError{ErrorCode::InvalidData, 0};
        }
        const usize zeros = 8 - head_count;
        const usize tail = head_count - compress_at;
        for (usize i = tail; i > 0; --i) {
            groups[compress_at + zeros + i - 1] = groups[compress_at + i - 1];
        }
        for (usize i = 0; i < zeros; ++i) {
            groups[compress_at + i] = 0u;
        }
    } else if (head_count != 8) {
        return ParseError{ErrorCode::InvalidData, pos};
    }

    Ipv6Addr out{};
    for (usize i = 0; i < 8; ++i) {
        out.octets[i * 2] = as<u8>((groups[i] >> 8u) & 0xFFu);
        out.octets[i * 2 + 1] = as<u8>(groups[i] & 0xFFu);
    }
    return out;
}

usize Ipv6Addr::format_to(MutStringRef buf) const noexcept {
    usize pos = 0;
    const auto mapped = to_ipv4_mapped();
    if (mapped.has_value()) {
        const StringRef pfx = "::ffff:";
        for (usize i = 0; i < pfx.size(); ++i) {
            pos = write_char(buf, pos, pfx[i]);
        }
        FixedString<16> v4s = mapped.value().to_string();
        for (usize i = 0; i < v4s.size(); ++i) {
            pos = write_char(buf, pos, v4s[i]);
        }
        return keel::min(pos, buf.size());
    }

    u16 groups[8]{};
    for (usize i = 0; i < 8; ++i) {
        groups[i] = as<u16>((as<u16>(octets[i * 2]) << 8u) | as<u16>(octets[i * 2 + 1]));
    }

    // RFC 5952: find longest run of >= 2 consecutive zero 16-bit groups (first wins on tie).
    usize best_start = kInvalidIndex;
    usize best_len = 0;
    usize cur_start = kInvalidIndex;
    usize cur_len = 0;
    for (usize i = 0; i < 8; ++i) {
        if (groups[i] == 0u) {
            if (cur_start == kInvalidIndex) {
                cur_start = i;
                cur_len = 1;
            } else {
                ++cur_len;
            }
            if (cur_len >= 2 && cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = kInvalidIndex;
            cur_len = 0;
        }
    }

    usize i = 0;
    while (i < 8) {
        if (i == best_start) {
            pos = write_char(buf, pos, ':');
            pos = write_char(buf, pos, ':');
            i += best_len;
            continue;
        }
        if (i > 0 && (best_start == kInvalidIndex || i != best_start + best_len)) {
            pos = write_char(buf, pos, ':');
        }
        pos = write_u16_hex(buf, pos, groups[i]);
        ++i;
    }
    return keel::min(pos, buf.size());
}

FixedString<48> Ipv6Addr::to_string() const noexcept {
    FixedString<48> out{};
    const usize n = format_to(MutStringRef(out.inline_buffer(), out.capacity()));
    out.set_inline_size(n);
    return out;
}

Result<IpAddr, ParseError> IpAddr::parse(StringRef text) noexcept {
    if (text.empty()) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    if (text.find(':') != kInvalidIndex) {
        StringRef addr_part = text;
        u32 scope = 0;
        const usize pct = text.find('%');
        if (pct != kInvalidIndex) {
            addr_part = text.substr(0, pct);
            const StringRef scope_str = text.substr(pct + 1);
            auto sc_res = parse_u64(scope_str, 10);
            if (sc_res.is_err() || sc_res.value() > 0xFFFFFFFFULL) {
                return ParseError{ErrorCode::InvalidData, pct + 1};
            }
            scope = as<u32>(sc_res.value());
        }
        auto v6_res = Ipv6Addr::parse(addr_part);
        if (v6_res.is_err()) return v6_res.error();
        return IpAddr(v6_res.value(), scope);
    }

    auto v4_res = Ipv4Addr::parse(text);
    if (v4_res.is_err()) return v4_res.error();
    return IpAddr(v4_res.value());
}

usize IpAddr::format_to(MutStringRef buf) const noexcept {
    if (is_v4()) {
        return as_v4().format_to(buf);
    }
    FixedString<48> v6s = as_v6().to_string();
    usize pos = 0;
    for (usize i = 0; i < v6s.size(); ++i) {
        pos = write_char(buf, pos, v6s[i]);
    }
    if (scope_id != 0u) {
        pos = write_char(buf, pos, '%');
        char tmp[16]{};
        const usize n = format_u64(as<u64>(scope_id), tmp, sizeof(tmp));
        for (usize i = 0; i < n; ++i) {
            pos = write_char(buf, pos, tmp[i]);
        }
    }
    return keel::min(pos, buf.size());
}

FixedString<64> IpAddr::to_string() const noexcept {
    FixedString<64> out{};
    const usize n = format_to(MutStringRef(out.inline_buffer(), out.capacity()));
    out.set_inline_size(n);
    return out;
}

Result<SocketAddr, ParseError> SocketAddr::parse(StringRef text) noexcept {
    if (text.empty()) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    StringRef host_part{};
    StringRef port_part{};
    usize port_off = 0;

    if (text[0] == '[') {
        const usize close_br = text.find(']');
        if (close_br == kInvalidIndex || close_br + 2 > text.size() || text[close_br + 1] != ':') {
            return ParseError{ErrorCode::InvalidData, (close_br == kInvalidIndex) ? text.size() : close_br};
        }
        host_part = text.substr(1, close_br - 1);
        port_off = close_br + 2;
        port_part = text.substr(port_off);
        auto ip_res = IpAddr::parse(host_part);
        if (ip_res.is_err() || !ip_res.value().is_v6()) {
            return ParseError{ErrorCode::InvalidData, 1};
        }
        auto p_res = parse_u64(port_part, 10);
        if (p_res.is_err() || p_res.value() > 65535ULL) {
            return ParseError{ErrorCode::InvalidData, port_off};
        }
        return SocketAddr(ip_res.value(), as<u16>(p_res.value()));
    }

    const usize colon = text.rfind(':');
    if (colon == kInvalidIndex || text.find(':') != colon) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    host_part = text.substr(0, colon);
    port_off = colon + 1;
    port_part = text.substr(port_off);

    auto v4_res = Ipv4Addr::parse(host_part);
    if (v4_res.is_err()) return v4_res.error();

    auto p_res = parse_u64(port_part, 10);
    if (p_res.is_err() || p_res.value() > 65535ULL) {
        return ParseError{ErrorCode::InvalidData, port_off};
    }
    return SocketAddr(v4_res.value(), as<u16>(p_res.value()));
}

usize SocketAddr::format_to(MutStringRef buf) const noexcept {
    usize pos = 0;
    if (ip.is_v6()) {
        pos = write_char(buf, pos, '[');
        FixedString<64> ips = ip.to_string();
        for (usize i = 0; i < ips.size(); ++i) {
            pos = write_char(buf, pos, ips[i]);
        }
        pos = write_char(buf, pos, ']');
    } else {
        FixedString<16> ips = ip.as_v4().to_string();
        for (usize i = 0; i < ips.size(); ++i) {
            pos = write_char(buf, pos, ips[i]);
        }
    }
    pos = write_char(buf, pos, ':');
    pos = write_u16_dec(buf, pos, port);
    return keel::min(pos, buf.size());
}

FixedString<72> SocketAddr::to_string() const noexcept {
    FixedString<72> out{};
    const usize n = format_to(MutStringRef(out.inline_buffer(), out.capacity()));
    out.set_inline_size(n);
    return out;
}

Result<SmallArray<SocketAddr, 4>> resolve_host(
    StringRef host,
    u16 port,
    ResolveFamily family,
    Allocator* alloc
) {
    if (host.empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    StringRef clean_host = host;
    if (clean_host.size() >= 2 && clean_host.front() == '[' && clean_host.back() == ']') {
        clean_host = clean_host.substr(1, clean_host.size() - 2);
    }

    SmallArray<SocketAddr, 4> out(alloc);

    // Direct IP literal fast-path (avoids unnecessary DNS syscalls).
    auto literal = IpAddr::parse(clean_host);
    if (literal.is_ok()) {
        const IpAddr ip = literal.value();
        if (family == ResolveFamily::Ipv4Only && !ip.is_v4()) {
            return Error{ErrorCode::NotFound, 0};
        }
        if (family == ResolveFamily::Ipv6Only && !ip.is_v6()) {
            return Error{ErrorCode::NotFound, 0};
        }
        out.push_back(SocketAddr(ip, port));
        return out;
    }

#if defined(__EMSCRIPTEN__)
    keel::unused(family);
    return Error{ErrorCode::NotSupported, 0};
#else
    KEEL_TRY(detail::ensure_net_initialized());

    ArenaTemp scratch = get_scratch(alloc);
    SmallString<256> host_cstr(scratch.allocator());
    host_cstr.assign(clean_host);

    addrinfo hints{};
    mem_zero(&hints, sizeof(hints));
    if (family == ResolveFamily::Ipv4Only) {
        hints.ai_family = AF_INET;
    } else if (family == ResolveFamily::Ipv6Only) {
        hints.ai_family = AF_INET6;
    } else {
        hints.ai_family = AF_UNSPEC;
    }
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* list = nullptr;
    const i32 rc = as<i32>(::getaddrinfo(host_cstr.c_str(), nullptr, &hints, &list)); // keel-lint: ignore
    if (rc != 0 || !list) {
        return Error{ErrorCode::NotFound, rc};
    }

    for (const addrinfo* cur = list; cur != nullptr; cur = cur->ai_next) {
        SocketAddr cand{};
        cand.port = port;
        if (cur->ai_family == AF_INET && cur->ai_addr && as<usize>(cur->ai_addrlen) >= sizeof(sockaddr_in)) {
            sockaddr_in sin{};
            mem_copy(&sin, cur->ai_addr, sizeof(sockaddr_in));
            u8 b[4]{};
            mem_copy(b, &sin.sin_addr, 4);
            cand.ip = IpAddr(Ipv4Addr(b[0], b[1], b[2], b[3]));
        } else if (cur->ai_family == AF_INET6 && cur->ai_addr && as<usize>(cur->ai_addrlen) >= sizeof(sockaddr_in6)) {
            sockaddr_in6 sin6{};
            mem_copy(&sin6, cur->ai_addr, sizeof(sockaddr_in6));
            u8 b[16]{};
            mem_copy(b, &sin6.sin6_addr, 16);
            cand.ip = IpAddr(Ipv6Addr(b), as<u32>(sin6.sin6_scope_id));
        } else {
            continue;
        }

        bool dup = false;
        for (usize i = 0; i < out.size(); ++i) {
            if (out[i] == cand) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            out.push_back(cand);
        }
    }

    ::freeaddrinfo(list);

    if (out.empty()) {
        return Error{ErrorCode::NotFound, 0};
    }
    return out;
#endif
}

} // namespace keel::net
