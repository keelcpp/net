#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/small_array.h"
#include "keel/string.h"

namespace keel::net {

enum class IpVersion : u8 {
    V4 = 4,
    V6 = 6,
};

enum class ResolveFamily : u8 {
    Any = 0,
    Ipv4Only,
    Ipv6Only,
};

struct Ipv4Addr {
    u8 octets[4]{};

    constexpr Ipv4Addr() noexcept = default;
    constexpr Ipv4Addr(u8 a, u8 b, u8 c, u8 d) noexcept : octets{a, b, c, d} {}

    [[nodiscard]] static constexpr Ipv4Addr any() noexcept { return Ipv4Addr(0, 0, 0, 0); }
    [[nodiscard]] static constexpr Ipv4Addr loopback() noexcept { return Ipv4Addr(127, 0, 0, 1); }
    [[nodiscard]] static constexpr Ipv4Addr broadcast() noexcept { return Ipv4Addr(255, 255, 255, 255); }

    [[nodiscard]] static constexpr Ipv4Addr from_u32_host(u32 host_order) noexcept {
        return Ipv4Addr(
            as<u8>((host_order >> 24u) & 0xFFu),
            as<u8>((host_order >> 16u) & 0xFFu),
            as<u8>((host_order >> 8u) & 0xFFu),
            as<u8>(host_order & 0xFFu)
        );
    }

    [[nodiscard]] constexpr u32 to_u32_host() const noexcept {
        return (as<u32>(octets[0]) << 24u) | (as<u32>(octets[1]) << 16u) |
               (as<u32>(octets[2]) << 8u) | as<u32>(octets[3]);
    }

    [[nodiscard]] constexpr bool is_unspecified() const noexcept { return to_u32_host() == 0u; }
    [[nodiscard]] constexpr bool is_loopback() const noexcept { return octets[0] == 127u; }
    [[nodiscard]] constexpr bool is_link_local() const noexcept { return octets[0] == 169u && octets[1] == 254u; }
    [[nodiscard]] constexpr bool is_multicast() const noexcept { return (octets[0] & 0xF0u) == 224u; }

    [[nodiscard]] constexpr bool is_private() const noexcept {
        return octets[0] == 10u || (octets[0] == 172u && (octets[1] & 0xF0u) == 16u) ||
               (octets[0] == 192u && octets[1] == 168u);
    }

    [[nodiscard]] static Result<Ipv4Addr, ParseError> parse(StringRef text) noexcept;

    [[nodiscard]] usize format_to(MutStringRef buf) const noexcept;
    [[nodiscard]] FixedString<16> to_string() const noexcept;

    [[nodiscard]] constexpr bool operator==(const Ipv4Addr& other) const noexcept {
        return octets[0] == other.octets[0] && octets[1] == other.octets[1] &&
               octets[2] == other.octets[2] && octets[3] == other.octets[3];
    }
};

struct Ipv6Addr {
    u8 octets[16]{};

    constexpr Ipv6Addr() noexcept = default;
    explicit constexpr Ipv6Addr(const u8 (&bytes)[16]) noexcept {
        for (usize i = 0; i < 16; ++i) {
            octets[i] = bytes[i];
        }
    }

    [[nodiscard]] static constexpr Ipv6Addr any() noexcept { return Ipv6Addr{}; }

    [[nodiscard]] static constexpr Ipv6Addr loopback() noexcept {
        Ipv6Addr addr{};
        addr.octets[15] = 1u;
        return addr;
    }

    [[nodiscard]] static constexpr Ipv6Addr from_ipv4_mapped(Ipv4Addr v4) noexcept {
        Ipv6Addr addr{};
        addr.octets[10] = 0xFFu;
        addr.octets[11] = 0xFFu;
        addr.octets[12] = v4.octets[0];
        addr.octets[13] = v4.octets[1];
        addr.octets[14] = v4.octets[2];
        addr.octets[15] = v4.octets[3];
        return addr;
    }

    [[nodiscard]] constexpr bool is_unspecified() const noexcept {
        for (usize i = 0; i < 16; ++i) {
            if (octets[i] != 0u) return false;
        }
        return true;
    }

    [[nodiscard]] constexpr bool is_loopback() const noexcept {
        for (usize i = 0; i < 15; ++i) {
            if (octets[i] != 0u) return false;
        }
        return octets[15] == 1u;
    }

    [[nodiscard]] constexpr bool is_ipv4_mapped() const noexcept {
        for (usize i = 0; i < 10; ++i) {
            if (octets[i] != 0u) return false;
        }
        return octets[10] == 0xFFu && octets[11] == 0xFFu;
    }

    [[nodiscard]] constexpr bool is_link_local() const noexcept {
        return octets[0] == 0xFEu && (octets[1] & 0xC0u) == 0x80u;
    }

    [[nodiscard]] constexpr bool is_unique_local() const noexcept { return (octets[0] & 0xFEu) == 0xFCu; }
    [[nodiscard]] constexpr bool is_multicast() const noexcept { return octets[0] == 0xFFu; }

    [[nodiscard]] constexpr Optional<Ipv4Addr> to_ipv4_mapped() const noexcept {
        if (!is_ipv4_mapped()) return kNullOpt;
        return Ipv4Addr(octets[12], octets[13], octets[14], octets[15]);
    }

    [[nodiscard]] static Result<Ipv6Addr, ParseError> parse(StringRef text) noexcept;

    [[nodiscard]] usize format_to(MutStringRef buf) const noexcept;
    [[nodiscard]] FixedString<48> to_string() const noexcept;

    [[nodiscard]] constexpr bool operator==(const Ipv6Addr& other) const noexcept {
        for (usize i = 0; i < 16; ++i) {
            if (octets[i] != other.octets[i]) return false;
        }
        return true;
    }
};

struct IpAddr {
    IpVersion version = IpVersion::V4;
    u32 scope_id = 0;
    u8 bytes[16]{};

    constexpr IpAddr() noexcept = default;

    constexpr IpAddr(Ipv4Addr v4) noexcept : version(IpVersion::V4), scope_id(0) {
        bytes[0] = v4.octets[0];
        bytes[1] = v4.octets[1];
        bytes[2] = v4.octets[2];
        bytes[3] = v4.octets[3];
    }

    constexpr IpAddr(Ipv6Addr v6, u32 scope = 0) noexcept : version(IpVersion::V6), scope_id(scope) {
        for (usize i = 0; i < 16; ++i) {
            bytes[i] = v6.octets[i];
        }
    }

    [[nodiscard]] static constexpr IpAddr loopback_v4() noexcept { return IpAddr(Ipv4Addr::loopback()); }
    [[nodiscard]] static constexpr IpAddr loopback_v6() noexcept { return IpAddr(Ipv6Addr::loopback()); }
    [[nodiscard]] static constexpr IpAddr any_v4() noexcept { return IpAddr(Ipv4Addr::any()); }
    [[nodiscard]] static constexpr IpAddr any_v6() noexcept { return IpAddr(Ipv6Addr::any()); }

    [[nodiscard]] constexpr bool is_v4() const noexcept { return version == IpVersion::V4; }
    [[nodiscard]] constexpr bool is_v6() const noexcept { return version == IpVersion::V6; }

    [[nodiscard]] constexpr Ipv4Addr as_v4() const noexcept {
        KEEL_ASSERT(version == IpVersion::V4);
        return Ipv4Addr(bytes[0], bytes[1], bytes[2], bytes[3]);
    }

    [[nodiscard]] constexpr Ipv6Addr as_v6() const noexcept {
        KEEL_ASSERT(version == IpVersion::V6);
        return Ipv6Addr(bytes);
    }

    [[nodiscard]] constexpr IpAddr to_canonical() const noexcept {
        if (version == IpVersion::V6) {
            auto mapped = as_v6().to_ipv4_mapped();
            if (mapped.has_value()) {
                return IpAddr(mapped.value());
            }
        }
        return *this;
    }

    [[nodiscard]] constexpr bool is_unspecified() const noexcept {
        return is_v4() ? as_v4().is_unspecified() : as_v6().is_unspecified();
    }

    [[nodiscard]] constexpr bool is_loopback() const noexcept {
        IpAddr c = to_canonical();
        return c.is_v4() ? c.as_v4().is_loopback() : c.as_v6().is_loopback();
    }

    [[nodiscard]] static Result<IpAddr, ParseError> parse(StringRef text) noexcept;

    [[nodiscard]] usize format_to(MutStringRef buf) const noexcept;
    [[nodiscard]] FixedString<64> to_string() const noexcept;

    [[nodiscard]] constexpr bool operator==(const IpAddr& other) const noexcept {
        if (version != other.version) return false;
        if (version == IpVersion::V4) return as_v4() == other.as_v4();
        return scope_id == other.scope_id && as_v6() == other.as_v6();
    }
};

struct SocketAddr {
    IpAddr ip{};
    u16 port = 0;

    constexpr SocketAddr() noexcept = default;
    constexpr SocketAddr(IpAddr addr, u16 p) noexcept : ip(addr), port(p) {}
    constexpr SocketAddr(Ipv4Addr addr, u16 p) noexcept : ip(addr), port(p) {}
    constexpr SocketAddr(Ipv6Addr addr, u16 p, u32 scope_id = 0) noexcept : ip(addr, scope_id), port(p) {}

    [[nodiscard]] static Result<SocketAddr, ParseError> parse(StringRef text) noexcept;

    [[nodiscard]] usize format_to(MutStringRef buf) const noexcept;
    [[nodiscard]] FixedString<72> to_string() const noexcept;

    [[nodiscard]] constexpr bool operator==(const SocketAddr& other) const noexcept {
        return ip == other.ip && port == other.port;
    }
};

[[nodiscard]] Result<SmallArray<SocketAddr, 4>> resolve_host(
    StringRef host,
    u16 port,
    ResolveFamily family = ResolveFamily::Any,
    Allocator* alloc = nullptr
);

} // namespace keel::net
