#include "keel/net/uri.h"

#include "keel/number.h"
#include "keel/net/addr.h"

namespace keel::net {

namespace {

[[nodiscard]] constexpr bool is_alpha(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

[[nodiscard]] constexpr bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }

[[nodiscard]] constexpr bool is_scheme_char(char c) noexcept {
    return is_alpha(c) || is_digit(c) || c == '+' || c == '-' || c == '.';
}

[[nodiscard]] constexpr bool is_unreserved(char c) noexcept {
    return is_alpha(c) || is_digit(c) || c == '-' || c == '.' || c == '_' || c == '~';
}

[[nodiscard]] constexpr i32 hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return as<i32>(c - '0');
    if (c >= 'a' && c <= 'f') return as<i32>(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return as<i32>(c - 'A') + 10;
    return -1;
}

[[nodiscard]] constexpr bool eq_ascii_icase(StringRef a, StringRef b) noexcept {
    if (a.size() != b.size()) return false;
    for (usize i = 0; i < a.size(); ++i) {
        const char ca = (a[i] >= 'A' && a[i] <= 'Z') ? as<char>(a[i] + ('a' - 'A')) : a[i];
        const char cb = (b[i] >= 'A' && b[i] <= 'Z') ? as<char>(b[i] + ('a' - 'A')) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

} // namespace

u16 default_port_for_scheme(StringRef scheme) noexcept {
    if (eq_ascii_icase(scheme, "ftp")) return 21;
    if (eq_ascii_icase(scheme, "ftps")) return 990;
    if (eq_ascii_icase(scheme, "ftpes")) return 21;
    if (eq_ascii_icase(scheme, "http") || eq_ascii_icase(scheme, "ws")) return 80;
    if (eq_ascii_icase(scheme, "https") || eq_ascii_icase(scheme, "wss")) return 443;
    if (eq_ascii_icase(scheme, "ssh") || eq_ascii_icase(scheme, "sftp")) return 22;
    return 0;
}

Result<UriView, ParseError> parse_uri(StringRef raw) noexcept {
    if (raw.empty()) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    const usize scheme_end = raw.find("://");
    if (scheme_end == kInvalidIndex || scheme_end == 0) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    if (!is_alpha(raw[0])) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    for (usize i = 1; i < scheme_end; ++i) {
        if (!is_scheme_char(raw[i])) {
            return ParseError{ErrorCode::InvalidData, i};
        }
    }

    UriView out{};
    out.scheme = raw.substr(0, scheme_end);

    usize pos = scheme_end + 3;
    usize end = raw.size();

    const usize hash_pos = raw.find('#', pos);
    if (hash_pos != kInvalidIndex) {
        out.has_fragment = true;
        out.fragment = raw.substr(hash_pos + 1);
        end = hash_pos;
    }

    const StringRef without_frag = raw.substr(0, end);
    const usize q_pos = without_frag.find('?', pos);
    usize hier_end = end;
    if (q_pos != kInvalidIndex) {
        out.has_query = true;
        out.query = without_frag.substr(q_pos + 1);
        hier_end = q_pos;
    }

    const StringRef hier = without_frag.substr(pos, hier_end - pos);
    const usize slash_pos = hier.find('/');
    StringRef authority = hier;
    if (slash_pos != kInvalidIndex) {
        authority = hier.substr(0, slash_pos);
        out.path = hier.substr(slash_pos);
    }

    if (authority.empty()) {
        return ParseError{ErrorCode::InvalidData, pos};
    }

    usize hostport_rel = 0;
    const usize at_pos = authority.rfind('@');
    if (at_pos != kInvalidIndex) {
        out.has_userinfo = true;
        out.userinfo = authority.substr(0, at_pos);
        const usize colon_u = out.userinfo.find(':');
        if (colon_u != kInvalidIndex) {
            out.username = out.userinfo.substr(0, colon_u);
            out.password = out.userinfo.substr(colon_u + 1);
            out.has_password = true;
        } else {
            out.username = out.userinfo;
        }
        hostport_rel = at_pos + 1;
    }

    const StringRef hostport = authority.substr(hostport_rel);
    const usize hostport_abs = pos + hostport_rel;
    if (hostport.empty()) {
        return ParseError{ErrorCode::InvalidData, hostport_abs};
    }

    if (hostport[0] == '[') {
        const usize close_br = hostport.find(']');
        if (close_br == kInvalidIndex || close_br == 1) {
            return ParseError{ErrorCode::InvalidData, hostport_abs};
        }
        out.host = hostport.substr(1, close_br - 1);
        out.is_ipv6_literal = true;
        auto v6_chk = IpAddr::parse(out.host);
        if (v6_chk.is_err() || !v6_chk.value().is_v6()) {
            return ParseError{ErrorCode::InvalidData, hostport_abs + 1};
        }

        if (close_br + 1 < hostport.size()) {
            if (hostport[close_br + 1] != ':') {
                return ParseError{ErrorCode::InvalidData, hostport_abs + close_br + 1};
            }
            const StringRef port_str = hostport.substr(close_br + 2);
            if (!port_str.empty()) {
                auto p_res = parse_u64(port_str, 10);
                if (p_res.is_err() || p_res.value() > 65535ULL) {
                    return ParseError{ErrorCode::InvalidData, hostport_abs + close_br + 2};
                }
                out.port = as<u16>(p_res.value());
            }
        }
    } else {
        const usize colon = hostport.find(':');
        if (colon != kInvalidIndex) {
            if (hostport.find(':', colon + 1) != kInvalidIndex) {
                return ParseError{ErrorCode::InvalidData, hostport_abs + colon};
            }
            out.host = hostport.substr(0, colon);
            const StringRef port_str = hostport.substr(colon + 1);
            if (!port_str.empty()) {
                auto p_res = parse_u64(port_str, 10);
                if (p_res.is_err() || p_res.value() > 65535ULL) {
                    return ParseError{ErrorCode::InvalidData, hostport_abs + colon + 1};
                }
                out.port = as<u16>(p_res.value());
            }
        } else {
            out.host = hostport;
        }

        if (out.host.empty()) {
            return ParseError{ErrorCode::InvalidData, hostport_abs};
        }
        for (usize i = 0; i < out.host.size(); ++i) {
            const u8 ch = as<u8>(out.host[i]);
            if (ch <= 0x20u || out.host[i] == '[' || out.host[i] == ']') {
                return ParseError{ErrorCode::InvalidData, hostport_abs + i};
            }
        }
    }

    return out;
}

Result<String> percent_decode(StringRef encoded, Allocator* alloc) {
    String out = String::with_capacity(encoded.size(), alloc);
    for (usize i = 0; i < encoded.size(); ++i) {
        if (encoded[i] == '%') {
            if (i + 2 >= encoded.size()) {
                return Error{ErrorCode::InvalidData, 0};
            }
            const i32 hi = hex_nibble(encoded[i + 1]);
            const i32 lo = hex_nibble(encoded[i + 2]);
            if (hi < 0 || lo < 0) {
                return Error{ErrorCode::InvalidData, 0};
            }
            out.push_back(as<char>((as<u32>(hi) << 4u) | as<u32>(lo)));
            i += 2;
        } else {
            out.push_back(encoded[i]);
        }
    }
    return out;
}

String percent_encode(StringRef raw, bool encode_slash, Allocator* alloc) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    String out = String::with_capacity(raw.size(), alloc);
    for (usize i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (is_unreserved(c) || (!encode_slash && c == '/')) {
            out.push_back(c);
        } else {
            const u8 b = as<u8>(c);
            out.push_back('%');
            out.push_back(kHex[(b >> 4u) & 0x0Fu]);
            out.push_back(kHex[b & 0x0Fu]);
        }
    }
    return out;
}

} // namespace keel::net
