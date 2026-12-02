#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"

namespace keel::net {

// Returns well-known default port for standard schemes ("ftp"->21, "ftps"->990, "http"->80,
// "https"->443, "ws"->80, "wss"->443, "ssh"/"sftp"->22), or 0 if unknown.
[[nodiscard]] u16 default_port_for_scheme(StringRef scheme) noexcept;

// Non-owning parsed RFC 3986 URI view. Slices point directly into the input `StringRef`.
struct UriView {
    StringRef scheme{};
    StringRef userinfo{};
    StringRef username{};
    StringRef password{};
    StringRef host{};
    StringRef path{};
    StringRef query{};
    StringRef fragment{};
    Optional<u16> port{};
    bool has_userinfo = false;
    bool has_password = false;
    bool is_ipv6_literal = false;
    bool has_query = false;
    bool has_fragment = false;

    [[nodiscard]] u16 effective_port(u16 fallback = 0) const noexcept {
        if (port.has_value()) return port.value();
        const u16 def = default_port_for_scheme(scheme);
        return (def != 0u) ? def : fallback;
    }
};

// Parses an absolute URI (`scheme://[user[:pass]@]host[:port][/path][?query][#fragment]`).
[[nodiscard]] Result<UriView, ParseError> parse_uri(StringRef raw) noexcept;

// Decodes `%XX` percent-encoded sequences into UTF-8 bytes (`InvalidData` on truncated/non-hex `%`).
[[nodiscard]] Result<String> percent_decode(StringRef encoded, Allocator* alloc = nullptr);

// Percent-encodes non-unreserved bytes per RFC 3986. When `encode_slash` is false, `/` is preserved.
[[nodiscard]] String percent_encode(StringRef raw, bool encode_slash = true, Allocator* alloc = nullptr);

} // namespace keel::net
