#include "net_internal.h"

#if !defined(__APPLE__)

namespace keel::net::detail {
const TlsBackendVtable* apple_tls_backend() noexcept { return nullptr; }
} // namespace keel::net::detail

#else

#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecureTransport.h>
#include <Security/Security.h>

namespace keel::net::detail {

namespace {

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct AppleClientCtx {
    TlsVerifyMode verify_mode = TlsVerifyMode::Peer;
    TlsVersion min_version = TlsVersion::Tls1_2;
    CFArrayRef ca_anchors = nullptr;
};

struct AppleServerCtx {
    TlsVersion min_version = TlsVersion::Tls1_2;
    CFArrayRef cert_refs = nullptr;
};

struct AppleStream {
    TcpStream tcp;
    SSLContextRef ssl = nullptr;
    AppleClientCtx* owned_client_ctx = nullptr;
    Error last_io_err = Error::ok();
    SmallString<64> alpn_selected;
    bool open = false;
    bool sent_close_notify = false;
    bool got_close_notify = false;
    bool require_close_notify = false;

    AppleStream(TcpStream&& s, Allocator* a) noexcept : tcp(move(s)), alpn_selected(a) {}
};

OSStatus apple_io_read(SSLConnectionRef conn, void* data, size_t* data_len) { // keel-lint: ignore
    auto* s = static_cast<AppleStream*>(const_cast<void*>(conn));
    const usize wanted = as<usize>(*data_len);
    usize got = 0;
    while (got < wanted) {
        auto r = s->tcp.read(MutByteRef(static_cast<u8*>(data) + got, wanted - got));
        if (r.is_err()) {
            s->last_io_err = r.error();
            *data_len = got;
            return errSSLClosedAbort;
        }
        if (r.value() == 0u) {
            *data_len = got;
            return (got == 0u) ? errSSLClosedGraceful : errSSLWouldBlock;
        }
        got += r.value();
    }
    *data_len = got;
    return noErr;
}

OSStatus apple_io_write(SSLConnectionRef conn, const void* data, size_t* data_len) { // keel-lint: ignore
    auto* s = static_cast<AppleStream*>(const_cast<void*>(conn));
    const usize wanted = as<usize>(*data_len);
    const Error err = s->tcp.write_all(ByteRef(static_cast<const u8*>(data), wanted));
    if (err.is_err()) {
        s->last_io_err = err;
        *data_len = 0;
        return errSSLClosedAbort;
    }
    return noErr;
}

Result<SelfSignedCert> apple_generate_self_signed(StringRef, Allocator*) {
    return Error{ErrorCode::NotSupported, 0};
}

void apple_destroy_client_ctx(TlsClientCtxImpl* raw, Allocator* alloc) noexcept {
    if (!raw) return;
    auto* c = reinterpret_cast<AppleClientCtx*>(raw);
    if (c->ca_anchors) ::CFRelease(c->ca_anchors);
    c->~AppleClientCtx();
    alloc->free_bytes(c, sizeof(AppleClientCtx), alignof(AppleClientCtx));
}

Result<TlsClientCtxImpl*> apple_create_client_ctx(const TlsClientConfig& cfg, Allocator* alloc) {
    void* mem = alloc->alloc_bytes(sizeof(AppleClientCtx), alignof(AppleClientCtx));
    auto* c = ::new (mem) AppleClientCtx();
    c->verify_mode = cfg.verify_mode;
    c->min_version = cfg.min_version;
    return reinterpret_cast<TlsClientCtxImpl*>(c);
}

void apple_destroy_server_ctx(TlsServerCtxImpl* raw, Allocator* alloc) noexcept {
    if (!raw) return;
    auto* s = reinterpret_cast<AppleServerCtx*>(raw);
    if (s->cert_refs) ::CFRelease(s->cert_refs);
    s->~AppleServerCtx();
    alloc->free_bytes(s, sizeof(AppleServerCtx), alignof(AppleServerCtx));
}

Result<TlsServerCtxImpl*> apple_create_server_ctx(const TlsServerConfig& cfg, Allocator* alloc) {
    if (cfg.pkcs12_der.empty()) return Error{ErrorCode::InvalidArgument, 0};
    CFDataRef p12_data = ::CFDataCreate(kCFAllocatorDefault, cfg.pkcs12_der.data(), as<CFIndex>(cfg.pkcs12_der.size()));
    CFStringRef pwd = ::CFStringCreateWithBytes(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(cfg.pkcs12_password.data()),
        as<CFIndex>(cfg.pkcs12_password.size()),
        kCFStringEncodingUTF8,
        false
    );
    const void* keys[] = {kSecImportExportPassphrase};
    const void* vals[] = {pwd};
    CFDictionaryRef opts = ::CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFArrayRef items = nullptr;
    const OSStatus st = ::SecPKCS12Import(p12_data, opts, &items);
    ::CFRelease(opts);
    ::CFRelease(pwd);
    ::CFRelease(p12_data);
    if (st != errSecSuccess || !items || ::CFArrayGetCount(items) == 0) {
        if (items) ::CFRelease(items);
        return Error{ErrorCode::InvalidData, as<i32>(st)};
    }
    auto dict = static_cast<CFDictionaryRef>(::CFArrayGetValueAtIndex(items, 0));
    const void* ident = ::CFDictionaryGetValue(dict, kSecImportItemIdentity);
    CFArrayRef cert_arr = ::CFArrayCreate(kCFAllocatorDefault, &ident, 1, &kCFTypeArrayCallBacks);
    ::CFRelease(items);

    void* mem = alloc->alloc_bytes(sizeof(AppleServerCtx), alignof(AppleServerCtx));
    auto* s = ::new (mem) AppleServerCtx();
    s->min_version = cfg.min_version;
    s->cert_refs = cert_arr;
    return reinterpret_cast<TlsServerCtxImpl*>(s);
}

void apple_destroy_stream(TlsStreamImpl* raw, Allocator* alloc) noexcept {
    if (!raw) return;
    auto* s = reinterpret_cast<AppleStream*>(raw);
    if (s->ssl) ::CFRelease(s->ssl);
    if (s->owned_client_ctx) {
        apple_destroy_client_ctx(reinterpret_cast<TlsClientCtxImpl*>(s->owned_client_ctx), alloc);
    }
    s->~AppleStream();
    alloc->free_bytes(s, sizeof(AppleStream), alignof(AppleStream));
}

Result<TlsStreamImpl*> apple_upgrade_client(
    TcpStream&& tcp,
    const TlsClientCtxImpl* raw_ctx,
    TlsClientCtxImpl* owned_ctx,
    StringRef server_name,
    const TlsSession*,
    Allocator* alloc
) {
    const auto* ctx = reinterpret_cast<const AppleClientCtx*>(raw_ctx);
    void* mem = alloc->alloc_bytes(sizeof(AppleStream), alignof(AppleStream));
    auto* s = ::new (mem) AppleStream(move(tcp), alloc);
    s->owned_client_ctx = reinterpret_cast<AppleClientCtx*>(owned_ctx);
    s->ssl = ::SSLCreateContext(kCFAllocatorDefault, kSSLClientSide, kSSLStreamType);
    keel::discard(::SSLSetIOFuncs(s->ssl, apple_io_read, apple_io_write));
    keel::discard(::SSLSetConnection(s->ssl, s));
    keel::discard(::SSLSetProtocolVersionMin(s->ssl, (ctx->min_version == TlsVersion::Tls1_3) ? kTLSProtocol13 : kTLSProtocol12));
    if (!server_name.empty()) {
        keel::discard(::SSLSetPeerDomainName(s->ssl, server_name.data(), server_name.size()));
    }
    if (ctx->verify_mode == TlsVerifyMode::None) {
        keel::discard(::SSLSetSessionOption(s->ssl, kSSLSessionOptionBreakOnServerAuth, true));
    }

    for (;;) {
        const OSStatus st = ::SSLHandshake(s->ssl);
        if (st == noErr) {
            s->open = true;
            return reinterpret_cast<TlsStreamImpl*>(s);
        }
        if (st == errSSLServerAuthCompleted && ctx->verify_mode == TlsVerifyMode::None) {
            continue;
        }
        if (st == errSSLWouldBlock) {
            continue;
        }
        const Error io_err = s->last_io_err;
        s->owned_client_ctx = nullptr;
        apple_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
        return io_err.is_err() ? io_err : Error{ErrorCode::VerificationFailed, as<i32>(st)};
    }
}

Result<TlsStreamImpl*> apple_upgrade_server(TcpStream&& tcp, const TlsServerCtxImpl* raw_ctx, Allocator* alloc) {
    const auto* ctx = reinterpret_cast<const AppleServerCtx*>(raw_ctx);
    void* mem = alloc->alloc_bytes(sizeof(AppleStream), alignof(AppleStream));
    auto* s = ::new (mem) AppleStream(move(tcp), alloc);
    s->ssl = ::SSLCreateContext(kCFAllocatorDefault, kSSLServerSide, kSSLStreamType);
    keel::discard(::SSLSetIOFuncs(s->ssl, apple_io_read, apple_io_write));
    keel::discard(::SSLSetConnection(s->ssl, s));
    keel::discard(::SSLSetProtocolVersionMin(s->ssl, (ctx->min_version == TlsVersion::Tls1_3) ? kTLSProtocol13 : kTLSProtocol12));
    keel::discard(::SSLSetCertificate(s->ssl, ctx->cert_refs));

    for (;;) {
        const OSStatus st = ::SSLHandshake(s->ssl);
        if (st == noErr) {
            s->open = true;
            return reinterpret_cast<TlsStreamImpl*>(s);
        }
        if (st == errSSLWouldBlock) continue;
        const Error io_err = s->last_io_err;
        apple_destroy_stream(reinterpret_cast<TlsStreamImpl*>(s), alloc);
        return io_err.is_err() ? io_err : Error{ErrorCode::PermissionDenied, as<i32>(st)};
    }
}

bool apple_stream_is_open(const TlsStreamImpl* raw) noexcept {
    const auto* s = reinterpret_cast<const AppleStream*>(raw);
    return s && s->open && s->tcp.is_open();
}

Result<usize> apple_stream_read(TlsStreamImpl* raw, MutByteRef buf) noexcept {
    auto* s = reinterpret_cast<AppleStream*>(raw);
    if (!apple_stream_is_open(raw)) return Error{ErrorCode::InvalidArgument, 0};
    if (buf.empty()) return usize{0};
    size_t processed = 0; // keel-lint: ignore
    const OSStatus st = ::SSLRead(s->ssl, buf.data(), buf.size(), &processed);
    if (st == noErr || st == errSSLWouldBlock) return as<usize>(processed);
    if (st == errSSLClosedGraceful) {
        s->got_close_notify = true;
        return as<usize>(processed);
    }
    if (st == errSSLClosedNoNotify) {
        if (processed > 0) return as<usize>(processed);
        if (s->require_close_notify) return Error{ErrorCode::EndOfFile, 0};
        return usize{0};
    }
    return s->last_io_err.is_err() ? s->last_io_err : Error{ErrorCode::IoError, as<i32>(st)};
}

Result<usize> apple_stream_write(TlsStreamImpl* raw, ByteRef data) noexcept {
    auto* s = reinterpret_cast<AppleStream*>(raw);
    if (!apple_stream_is_open(raw)) return Error{ErrorCode::InvalidArgument, 0};
    if (data.empty()) return usize{0};
    size_t processed = 0; // keel-lint: ignore
    const OSStatus st = ::SSLWrite(s->ssl, data.data(), data.size(), &processed);
    if (st == noErr || (st == errSSLWouldBlock && processed > 0)) return as<usize>(processed);
    return s->last_io_err.is_err() ? s->last_io_err : Error{ErrorCode::IoError, as<i32>(st)};
}

Error apple_stream_close_notify(TlsStreamImpl* raw) noexcept {
    auto* s = reinterpret_cast<AppleStream*>(raw);
    if (!s || !s->open || s->sent_close_notify || !s->tcp.is_open()) return Error::ok();
    s->sent_close_notify = true;
    keel::discard(::SSLClose(s->ssl));
    return Error::ok();
}

TcpStream apple_stream_downgrade(TlsStreamImpl* raw) noexcept {
    auto* s = reinterpret_cast<AppleStream*>(raw);
    if (!s) return TcpStream{};
    keel::discard(apple_stream_close_notify(raw));
    s->open = false;
    return move(s->tcp);
}

Error apple_stream_close(TlsStreamImpl* raw) noexcept {
    auto* s = reinterpret_cast<AppleStream*>(raw);
    if (!s) return Error::ok();
    keel::discard(apple_stream_close_notify(raw));
    s->open = false;
    return s->tcp.close();
}

bool apple_stream_session_reused(const TlsStreamImpl*) noexcept { return false; }
bool apple_stream_received_close_notify(const TlsStreamImpl* raw) noexcept {
    const auto* s = reinterpret_cast<const AppleStream*>(raw);
    return s ? s->got_close_notify : false;
}
void apple_stream_set_require_close_notify(TlsStreamImpl* raw, bool required) noexcept {
    auto* s = reinterpret_cast<AppleStream*>(raw);
    if (s) s->require_close_notify = required;
}
Optional<TlsSession> apple_stream_export_session(const TlsStreamImpl*, Allocator*) { return kNullOpt; }
StringRef apple_stream_alpn(const TlsStreamImpl* raw) noexcept {
    const auto* s = reinterpret_cast<const AppleStream*>(raw);
    return s ? s->alpn_selected.as_ref() : StringRef{};
}
TcpStream& apple_stream_tcp(TlsStreamImpl* raw) noexcept { return reinterpret_cast<AppleStream*>(raw)->tcp; }
const TcpStream& apple_stream_tcp_const(const TlsStreamImpl* raw) noexcept {
    return reinterpret_cast<const AppleStream*>(raw)->tcp;
}

#pragma clang diagnostic pop

static constexpr TlsBackendVtable kAppleVtable{
    TlsBackendKind::SecureTransport,
    apple_generate_self_signed,
    apple_create_client_ctx,
    apple_destroy_client_ctx,
    apple_create_server_ctx,
    apple_destroy_server_ctx,
    apple_upgrade_client,
    apple_upgrade_server,
    apple_destroy_stream,
    apple_stream_is_open,
    apple_stream_read,
    apple_stream_write,
    apple_stream_close_notify,
    apple_stream_downgrade,
    apple_stream_close,
    apple_stream_session_reused,
    apple_stream_received_close_notify,
    apple_stream_set_require_close_notify,
    apple_stream_export_session,
    apple_stream_alpn,
    apple_stream_tcp,
    apple_stream_tcp_const,
};

} // namespace

const TlsBackendVtable* apple_tls_backend() noexcept { return &kAppleVtable; }

} // namespace keel::net::detail

#endif
